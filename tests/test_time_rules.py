"""Time windows on [[rule]] (start_time/stop_time/weekdays) in the firewall module.
nft cannot express a range that crosses midnight ("Range negative size"), so such a rule becomes two lines."""
from swirlgate import config
from swirlgate.modules import firewall
from tests.golden_util import chain_body
from tests.test_render_firewall import BASE, NFT


def lines(extra, chain="forward_lan"):
    cfg, errors = config.loads(BASE + extra)
    assert errors == [], errors
    body = chain_body(firewall.MODULE.render(cfg)[NFT], f"{chain}")
    return [l.strip() for l in body.strip().splitlines()]


R = '[[rule]]\nname = "{name}"\nsrc = "lan"\ndest = "wan"\ntarget = "reject"\n'


def test_same_day_window():
    out = lines(R.format(name="work") + 'start_time = "08:00"\nstop_time = "17:30"\n')
    assert 'oifname "up" meta hour >= "08:00" meta hour < "17:30" jump reject_any comment "work"' in out


def test_window_across_midnight_is_two_lines():
    out = lines(R.format(name="night") + 'start_time = "22:00"\nstop_time = "07:00"\n')
    assert out[:2] == ['oifname "up" meta hour >= "22:00" jump reject_any comment "night"',
                       'oifname "up" meta hour < "07:00" jump reject_any comment "night"']


def test_weekdays():
    out = lines(R.format(name="school") + 'start_time = "22:00"\nstop_time = "07:00"\nweekdays = ["sun", "mon"]\n')
    assert out[0] == 'oifname "up" meta day { "Sunday", "Monday" } meta hour >= "22:00" jump reject_any comment "night"'.replace("night", "school")
    assert out[1] == 'oifname "up" meta day { "Sunday", "Monday" } meta hour < "07:00" jump reject_any comment "school"'


def test_weekdays_without_hours():
    out = lines(R.format(name="weekend") + 'weekdays = ["sat"]\n')
    assert 'oifname "up" meta day "Saturday" jump reject_any comment "weekend"' in out


def test_matches_keep_their_order_before_time():
    out = lines('[[rule]]\nname = "kid"\nsrc = "lan"\ndest = "wan"\ntarget = "drop"\nsrc_ip = "192.168.10.50"\n'
                'proto = "tcp"\ndest_port = "443"\nstart_time = "21:00"\nstop_time = "23:00"\n')
    assert 'oifname "up" ip saddr 192.168.10.50 tcp dport 443 meta hour >= "21:00" meta hour < "23:00" drop comment "kid"' in out


def test_input_rule_with_time():
    out = lines('[[rule]]\nname = "ssh-day"\nsrc = "lan"\ntarget = "accept"\nproto = "tcp"\ndest_port = "22"\n'
                'start_time = "09:00"\nstop_time = "18:00"\n', chain="input_lan")
    assert 'tcp dport 22 meta hour >= "09:00" meta hour < "18:00" accept comment "ssh-day"' in out
