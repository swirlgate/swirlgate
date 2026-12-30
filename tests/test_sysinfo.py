"""sysinfo.py reads /proc and /sys through a root prefix, so a fake tree works in tests."""
import logging
import shutil
import time
from pathlib import Path

from swirlgate import sysinfo


def write(root: Path, path: str, text: str):
    p = root / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def set_net(root: Path, name: str, rx: int, tx: int):
    write(root, f"sys/class/net/{name}/statistics/rx_bytes", f"{rx}\n")
    write(root, f"sys/class/net/{name}/statistics/tx_bytes", f"{tx}\n")


def coretemp_box(root: Path):
    """A box with coretemp, acpitz and nvme sensors, numbered in a different hwmon order."""
    write(root, "proc/meminfo", "MemTotal:       16312204 kB\nMemFree:         1000480 kB\n"
                                "Buffers:          120000 kB\nMemAvailable:    9216512 kB\n")
    write(root, "proc/loadavg", "0.42 0.31 0.25 2/143 977\n")
    write(root, "proc/uptime", "123456.78 400000.00\n")
    write(root, "proc/stat", "cpu  100 20 30 400 50 6 7 8 0 0\ncpu0 50 5 10 200 20 1 2 3 0 0\n")
    write(root, "sys/class/hwmon/hwmon2/name", "coretemp\n")
    for n, (label, value) in enumerate([("Package id 0", 47000), ("Core 0", 51000), ("Core 1", 53000),
                                        ("Core 2", 55000), ("Core 3", 50000)], start=1):
        write(root, f"sys/class/hwmon/hwmon2/temp{n}_label", label + "\n")
        write(root, f"sys/class/hwmon/hwmon2/temp{n}_input", f"{value}\n")
    write(root, "sys/class/hwmon/hwmon0/name", "acpitz\n")
    write(root, "sys/class/hwmon/hwmon0/temp1_input", "45000\n")
    write(root, "sys/class/hwmon/hwmon1/name", "nvme\n")
    write(root, "sys/class/hwmon/hwmon1/temp1_label", "Composite\n")
    write(root, "sys/class/hwmon/hwmon1/temp1_input", "36000\n")


def test_meminfo_is_in_bytes(tmp_path):
    coretemp_box(tmp_path)
    mem = sysinfo.meminfo(tmp_path)
    assert mem is not None
    assert mem == sysinfo.Mem(total=16312204 * 1024, available=9216512 * 1024)
    assert mem.used == mem.total - mem.available


def test_meminfo_needs_both_numbers(tmp_path):
    write(tmp_path, "proc/meminfo", "MemTotal:  1000 kB\nMemFree:   500 kB\n")
    assert sysinfo.meminfo(tmp_path) is None
    assert sysinfo.meminfo(tmp_path / "nothing") is None


def test_loadavg_and_uptime(tmp_path):
    coretemp_box(tmp_path)
    assert sysinfo.loadavg(tmp_path) == (0.42, 0.31, 0.25)
    assert sysinfo.uptime(tmp_path) == 123456


def test_nothing_to_read_is_nothing(tmp_path):
    assert sysinfo.meminfo(tmp_path) is None
    assert sysinfo.loadavg(tmp_path) is None
    assert sysinfo.uptime(tmp_path) is None
    assert sysinfo.cpu_times(tmp_path) is None
    assert sysinfo.temperatures(tmp_path) == []
    assert sysinfo.summary_temps([]) == {}


def test_cpu_times_busy_excludes_idle_and_iowait(tmp_path):
    coretemp_box(tmp_path)
    # cpu  100 20 30 400 50 6 7 8 0 0: total 621, idle 400+50, busy 171. The cpu0 line is not the total.
    assert sysinfo.cpu_times(tmp_path) == sysinfo.CpuTimes(busy=171, total=621)


def test_malformed_stat_is_nothing(tmp_path):
    for body in ("cpu  100 20 thirty 400 5\n", "intr 12345 6\n", "cpu  100 20 30\n", ""):
        write(tmp_path, "proc/stat", body)
        assert sysinfo.cpu_times(tmp_path) is None, body


def test_guest_ticks_are_not_counted_twice(tmp_path):
    # cpu  user nice system idle iowait irq softirq steal guest guest_nice — and guest/guest_nice
    # are already inside user/nice, so they must not join the total.
    write(tmp_path, "proc/stat", "cpu  100 20 30 400 50 6 7 8 1000 2000\n")
    assert sysinfo.cpu_times(tmp_path) == sysinfo.CpuTimes(busy=171, total=621)
    write(tmp_path, "proc/stat", "cpu  100 20 30 400 50 6 7 8\n")     # no guest columns at all
    assert sysinfo.cpu_times(tmp_path) == sysinfo.CpuTimes(busy=171, total=621)


def test_short_or_malformed_loadavg_is_nothing(tmp_path):
    for body in ("0.42\n", "not a load\n", ""):
        write(tmp_path, "proc/loadavg", body)
        assert sysinfo.loadavg(tmp_path) is None, body


def test_a_value_that_is_not_a_number_is_skipped(tmp_path):
    core = "sys/class/hwmon/hwmon0"
    write(tmp_path, f"{core}/name", "coretemp\n")
    write(tmp_path, f"{core}/temp1_label", "Package id 0\n")
    write(tmp_path, f"{core}/temp1_input", "47000\n")
    write(tmp_path, f"{core}/temp2_input", "--\n")
    (tmp_path / core / "temp3_input").write_bytes(b"\xff\xfe not text")
    assert sysinfo.temperatures(tmp_path) == [sysinfo.Temp("coretemp", "Package id 0", 47.0)]


def test_cpu_percent_needs_two_different_samples():
    prev = sysinfo.CpuTimes(busy=100, total=1000)
    cur = sysinfo.CpuTimes(busy=150, total=1200)
    assert sysinfo.cpu_percent(prev, cur) == 25.0
    assert sysinfo.cpu_percent(cur, cur) is None        # no ticks went by
    assert sysinfo.cpu_percent(cur, prev) is None       # the counters went backwards
    assert sysinfo.cpu_percent(None, cur) is None


def test_temperatures_are_named_and_sorted(tmp_path):
    coretemp_box(tmp_path)
    assert sysinfo.temperatures(tmp_path) == [
        sysinfo.Temp("acpitz", "temp1", 45.0),          # no label file: the number is the label
        sysinfo.Temp("coretemp", "Package id 0", 47.0),
        sysinfo.Temp("coretemp", "Core 0", 51.0),
        sysinfo.Temp("coretemp", "Core 1", 53.0),
        sysinfo.Temp("coretemp", "Core 2", 55.0),
        sysinfo.Temp("coretemp", "Core 3", 50.0),
        sysinfo.Temp("nvme", "Composite", 36.0),
    ]


def test_temp_numbers_sort_numerically(tmp_path):
    write(tmp_path, "sys/class/hwmon/hwmon0/name", "w83781d\n")
    for n in (2, 10, 1):
        write(tmp_path, f"sys/class/hwmon/hwmon0/temp{n}_input", f"{n * 1000}\n")
    assert [t.label for t in sysinfo.temperatures(tmp_path)] == ["temp1", "temp2", "temp10"]


def test_a_sensor_that_cannot_be_read_is_skipped(tmp_path):
    coretemp_box(tmp_path)
    unreadable = tmp_path / "sys/class/hwmon/hwmon1/temp1_input"
    unreadable.unlink()
    unreadable.mkdir()                                  # reading it raises IsADirectoryError
    temps = sysinfo.temperatures(tmp_path)
    assert [t.sensor for t in temps] == ["acpitz"] + ["coretemp"] * 5
    assert "nvme" not in sysinfo.summary_temps(temps)


def test_an_hwmon_without_a_name_is_skipped(tmp_path):
    write(tmp_path, "sys/class/hwmon/hwmon3/temp1_input", "40000\n")
    assert sysinfo.temperatures(tmp_path) == []


def test_summary_of_the_coretemp_box(tmp_path):
    coretemp_box(tmp_path)
    assert sysinfo.summary_temps(sysinfo.temperatures(tmp_path)) == {
        "cpu": 47.0, "cpu_core_max": 55.0, "nvme": 36.0}      # acpitz is not the CPU figure


def test_summary_without_a_package_label(tmp_path):
    write(tmp_path, "sys/class/hwmon/hwmon0/name", "k10temp\n")
    write(tmp_path, "sys/class/hwmon/hwmon0/temp1_label", "Tctl\n")
    write(tmp_path, "sys/class/hwmon/hwmon0/temp1_input", "61000\n")
    write(tmp_path, "sys/class/hwmon/hwmon0/temp2_label", "Tdie\n")
    write(tmp_path, "sys/class/hwmon/hwmon0/temp2_input", "58000\n")
    assert sysinfo.summary_temps(sysinfo.temperatures(tmp_path)) == {"cpu": 61.0}


def test_two_disks_show_the_hottest(tmp_path):
    for hw, value in (("hwmon0", 36000), ("hwmon5", 41000)):
        write(tmp_path, f"sys/class/hwmon/{hw}/name", "nvme\n")
        write(tmp_path, f"sys/class/hwmon/{hw}/temp1_input", f"{value}\n")
    assert sysinfo.summary_temps(sysinfo.temperatures(tmp_path)) == {"nvme": 41.0}


def test_the_card_colour_comes_from_the_thresholds():
    assert sysinfo.THRESHOLDS == {"cpu": (80.0, 95.0), "cpu_temp": (80.0, 90.0),
                                  "nvme": (65.0, 75.0), "memory": (80.0, 95.0),
                                  "disk": (85.0, 95.0), "tracked": (80.0, 95.0)}
    assert sysinfo.level("cpu_temp", 79.9) == "" and sysinfo.level("cpu_temp", 80.0) == "warn"
    assert sysinfo.level("nvme", 74.9) == "warn" and sysinfo.level("nvme", 75.0) == "crit"
    assert sysinfo.level("cpu", 94.9) == "warn" and sysinfo.level("memory", 95.0) == "crit"
    assert sysinfo.level("cpu", None) == ""                      # a missing figure has no colour


def test_fans_are_named_sorted_and_in_rpm(tmp_path):
    write(tmp_path, "sys/class/hwmon/hwmon3/name", "nct6798\n")
    write(tmp_path, "sys/class/hwmon/hwmon3/fan10_input", "0\n")
    write(tmp_path, "sys/class/hwmon/hwmon3/fan2_input", "1180\n")
    write(tmp_path, "sys/class/hwmon/hwmon3/fan2_label", "CPU fan\n")
    write(tmp_path, "sys/class/hwmon/hwmon3/fan1_min", "300\n")       # not a reading
    write(tmp_path, "sys/class/hwmon/hwmon0/name", "dell_smm\n")
    write(tmp_path, "sys/class/hwmon/hwmon0/fan1_input", "2100\n")
    assert sysinfo.fans(tmp_path) == [sysinfo.Fan("dell_smm", "fan1", 2100), sysinfo.Fan("nct6798", "CPU fan", 1180),
                                      sysinfo.Fan("nct6798", "fan10", 0)]


def test_a_fan_that_cannot_be_read_is_skipped(tmp_path):
    write(tmp_path, "sys/class/hwmon/hwmon0/name", "nct6798\n")
    write(tmp_path, "sys/class/hwmon/hwmon0/fan1_input", "fast\n")
    write(tmp_path, "sys/class/hwmon/hwmon0/fan2_input", "-1\n")
    (tmp_path / "sys/class/hwmon/hwmon0/fan3_input").mkdir()
    write(tmp_path, "sys/class/hwmon/hwmon1/fan1_input", "900\n")     # an hwmon without a name
    assert sysinfo.fans(tmp_path) == []
    assert sysinfo.fans(tmp_path / "absent") == []


def test_disk_space_is_counted_as_df_counts_it(tmp_path, monkeypatch):
    class St:
        f_frsize, f_blocks, f_bfree, f_bavail = 4096, 1000, 400, 200   # 200 blocks are kept for root
    monkeypatch.setattr(sysinfo.os, "statvfs", lambda path: St)
    d = sysinfo.disk(tmp_path)
    assert d == sysinfo.Disk(total=800 * 4096, used=600 * 4096) and d.percent == 75.0


def test_a_filesystem_that_cannot_be_asked_has_no_disk_figure(tmp_path, monkeypatch):
    assert sysinfo.disk(tmp_path / "absent") is None

    class Empty:
        f_frsize, f_blocks, f_bfree, f_bavail = 4096, 0, 0, 0
    monkeypatch.setattr(sysinfo.os, "statvfs", lambda path: Empty)
    assert sysinfo.disk(tmp_path) is None


def test_tracked_connections_need_both_numbers(tmp_path):
    assert sysinfo.tracked(tmp_path) is None                         # the kernel tracks nothing: no files
    write(tmp_path, "proc/sys/net/netfilter/nf_conntrack_count", "131072\n")
    assert sysinfo.tracked(tmp_path) is None
    write(tmp_path, "proc/sys/net/netfilter/nf_conntrack_max", "262144\n")
    t = sysinfo.tracked(tmp_path)
    assert t == sysinfo.Tracked(count=131072, limit=262144) and t.percent == 50.0
    write(tmp_path, "proc/sys/net/netfilter/nf_conntrack_max", "0\n")
    assert sysinfo.tracked(tmp_path) is None


def test_used_percent_is_a_share_of_the_total():
    assert sysinfo.used_percent(sysinfo.Mem(total=1000, available=250)) == 75.0
    assert sysinfo.used_percent(sysinfo.Mem(total=0, available=0)) is None
    assert sysinfo.used_percent(None) is None


def test_a_vm_with_no_hwmon_at_all(tmp_path):
    coretemp_box(tmp_path)
    shutil.rmtree(tmp_path / "sys/class/hwmon")
    assert sysinfo.temperatures(tmp_path) == []
    assert sysinfo.summary_temps(sysinfo.temperatures(tmp_path)) == {}
    assert sysinfo.meminfo(tmp_path) is not None


def test_net_counters_skips_lo_and_interfaces_without_counters(tmp_path):
    set_net(tmp_path, "wan0", 10, 20)
    set_net(tmp_path, "lo", 1, 1)
    (tmp_path / "sys/class/net/br-lan").mkdir(parents=True)      # no statistics directory at all
    assert sysinfo.net_counters(tmp_path) == {"wan0": (10, 20)}
    assert sysinfo.net_counters(tmp_path / "nothing") == {}


def test_two_samples_give_a_cpu_percent_and_rates(tmp_path):
    write(tmp_path, "proc/stat", "cpu  100 0 0 400 0 0 0 0\n")   # busy 100 of 500
    set_net(tmp_path, "wan0", 1000, 500)
    set_net(tmp_path, "lo", 9999, 9999)
    s = sysinfo.Sampler(tmp_path)
    s.sample(0.0)
    write(tmp_path, "proc/stat", "cpu  160 0 0 440 0 0 0 0\n")   # busy 160 of 600
    set_net(tmp_path, "wan0", 2000, 750)
    s.sample(5.0)
    assert s.cpu_now() == 60.0                                   # 60 busy ticks of 100
    assert s.rates("wan0") == [(5.0, 1600.0, 400.0)]             # bits per second, not bytes
    assert s.rate_now("wan0") == (5.0, 1600.0, 400.0)
    assert s.rates("lo") == []


def test_cpu_now_needs_two_different_samples(tmp_path):
    coretemp_box(tmp_path)
    s = sysinfo.Sampler(tmp_path)
    assert s.cpu_now() is None
    s.sample(0.0)
    assert s.cpu_now() is None
    s.sample(5.0)
    assert s.cpu_now() is None                                   # the same ticks twice


def test_a_counter_that_went_down_has_no_rate(tmp_path):
    set_net(tmp_path, "wan0", 5000, 5000)
    s = sysinfo.Sampler(tmp_path)
    s.sample(0.0)
    set_net(tmp_path, "wan0", 20, 20)                            # an interface recreated: a redial
    s.sample(5.0)
    assert s.rates("wan0") == [] and s.rate_now("wan0") is None
    set_net(tmp_path, "wan0", 120, 120)
    s.sample(10.0)
    assert [r[1:] for r in s.rates("wan0")] == [(160.0, 160.0)]   # the next pair counts again


def test_an_interface_that_vanishes_is_skipped_for_that_pair(tmp_path):
    set_net(tmp_path, "wan0", 1000, 1000)
    s = sysinfo.Sampler(tmp_path)
    s.sample(0.0)
    shutil.rmtree(tmp_path / "sys/class/net/wan0")
    s.sample(5.0)
    assert s.rates("wan0") == []
    set_net(tmp_path, "wan0", 2000, 2000)
    s.sample(10.0)
    set_net(tmp_path, "wan0", 3000, 3000)
    s.sample(15.0)
    assert [r[1:] for r in s.rates("wan0")] == [(1600.0, 1600.0)]  # only the pair that saw both


def test_two_samples_at_the_same_time_have_no_rate(tmp_path):
    set_net(tmp_path, "wan0", 100, 100)
    s = sysinfo.Sampler(tmp_path)
    s.sample(5.0)
    set_net(tmp_path, "wan0", 200, 200)
    s.sample(5.0)                                          # no time passed: nothing to divide by
    assert s.rates("wan0") == [] and s.rate_now("wan0") is None


def test_the_buffer_keeps_only_the_last_keep_samples(tmp_path):
    s = sysinfo.Sampler(tmp_path, keep=3)
    for i in range(5):
        s.sample(float(i))
    assert [x.t for x in s.snapshot()] == [2.0, 3.0, 4.0]


def test_start_samples_on_a_daemon_thread(tmp_path):
    set_net(tmp_path, "wan0", 100, 100)
    s = sysinfo.Sampler(tmp_path, interval=0.5)     # slow: this daemon outlives the test on purpose,
    s.start()                                       # and keeps reading a tree that is going away
    first = s._thread
    s.start()                                                    # twice does not start two threads
    assert first is not None and s._thread is first and first.daemon
    for _ in range(40):
        if len(s.snapshot()) >= 2:
            break
        time.sleep(0.05)
    assert len(s.snapshot()) >= 2 and first.is_alive()


def test_a_failing_sample_is_logged_once_and_the_loop_goes_on(tmp_path, caplog):
    class Flaky(sysinfo.Sampler):
        def __init__(self, root: Path):
            super().__init__(root)
            self.failing = True

        def sample(self, now: float) -> None:
            if self.failing:
                raise OSError("the fake tree fell over")
            super().sample(now)

    s = Flaky(tmp_path)
    with caplog.at_level(logging.ERROR, logger="swirlgate.sampler"):
        s._tick()                    # the thread would have died here if the error got out
        s.failing = False
        s._tick()
        s._tick()
    assert len(s.snapshot()) == 2 and len(caplog.records) == 1
    assert caplog.records[0].exc_info

    with caplog.at_level(logging.ERROR, logger="swirlgate.sampler"):
        s.failing = True
        s._tick()                    # it failed once before, but it worked in between: say so
        s._tick()                    # the same message again: one line per problem, not per interval
    assert len(s.snapshot()) == 2 and len(caplog.records) == 2


def test_a_sparkline_needs_two_points():
    assert sysinfo.sparkline([]) == ""
    assert sysinfo.sparkline([42.0]) == ""


def test_a_sparkline_fills_the_box_it_was_given():
    assert sysinfo.sparkline([0.0, 100.0], top=100.0) == "0.0,24.0 120.0,0.0"
    assert sysinfo.sparkline([50.0, 50.0], top=100.0) == "0.0,12.0 120.0,12.0"
    assert sysinfo.sparkline([0.0, 50.0, 100.0], top=100.0) == "0.0,24.0 60.0,12.0 120.0,0.0"
    assert sysinfo.sparkline([0.0, 100.0], width=10, height=5, top=100.0) == "0.0,5.0 10.0,0.0"


def test_a_rate_scale_never_falls_below_one_kilobit():
    assert sysinfo.sparkline([0.0, 500.0]) == "0.0,24.0 120.0,12.0"      # 500 on a 1 kb/s scale
    assert sysinfo.sparkline([0.0, 4000.0]) == "0.0,24.0 120.0,0.0"      # the window decides
    assert sysinfo.rate_top([], []) == 1000.0
    assert sysinfo.rate_top([2500.0], [10.0]) == 2500.0


def test_a_sparkline_stays_inside_the_box():
    assert sysinfo.sparkline([150.0, -5.0], top=100.0) == "0.0,0.0 120.0,24.0"


def test_the_series_behind_the_sparklines(tmp_path):
    write(tmp_path, "proc/stat", "cpu  100 0 0 400 0 0 0 0\n")
    set_net(tmp_path, "wan0", 1000, 100)
    s = sysinfo.Sampler(tmp_path)
    s.sample(0.0)
    write(tmp_path, "proc/stat", "cpu  160 0 0 440 0 0 0 0\n")
    set_net(tmp_path, "wan0", 2000, 300)
    s.sample(5.0)
    assert s.cpu_series() == [60.0]
    assert s.rx_series("wan0") == [1600.0] and s.tx_series("wan0") == [320.0]
    assert s.rx_series("nope") == []
    set_net(tmp_path, "wan0", 50, 50)                      # the counter went down: no point
    write(tmp_path, "proc/stat", "cpu  10 0 0 40 0 0 0 0\n")
    s.sample(10.0)
    assert s.rx_series("wan0") == [1600.0] and s.cpu_series() == [60.0]


def test_a_sparkline_ignores_numbers_that_are_not_numbers():
    assert sysinfo.sparkline([0.0, float("nan"), 100.0], top=100.0) == "0.0,24.0 120.0,0.0"
    assert sysinfo.sparkline([float("inf"), 0.0]) == ""              # one point is no shape
    assert sysinfo.sparkline([0.0, 0.0], top=0.0) == "0.0,24.0 120.0,24.0"
