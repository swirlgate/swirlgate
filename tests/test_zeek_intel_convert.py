"""What becomes of a feed's text (swirlgate/zeek_intel.py): the two formats, and lines that try to be more than an indicator."""
import ipaddress

import pytest

from swirlgate import zeek_intel
from swirlgate.zeek_intel import ADDR, DOMAIN, FILE_HASH, SUBNET, URL, convert

OWN = [ipaddress.ip_network("192.168.50.0/24")]
MD5, SHA1, SHA256 = "a1" * 16, "B2" * 20, "c3" * 32

PLAIN = f"""# a comment
; another
// and another

198.51.100.7
198.51.100.8/32
203.0.113.9/24 ; SBL1234
2001:DB8::0001
2001:db8:5::/48
::ffff:198.51.100.9
198.51.100.10,seen yesterday
Bad.Example.
sub_1.bad.example   # remark
xn--bcher-kva.example#remark
https://Bad.Example/a;b,c?d=1#part
http://bad.example:80
http://bad.example:8080?x
bad.example/drop.exe
198.51.100.7:8080/x
http://[2001:DB8::1]/y
{MD5}
{SHA1}
{SHA256}  file.exe
"""


def test_a_plain_list_by_the_shape_of_each_line():
    rows, dropped = convert(PLAIN.replace("\n", "\r\n"), OWN)
    assert dropped == 0
    assert rows == {
        ("198.51.100.7", ADDR), ("198.51.100.8", ADDR), ("203.0.113.0/24", SUBNET), ("2001:db8::1", ADDR),
        ("2001:db8:5::/48", SUBNET), ("198.51.100.9", ADDR), ("198.51.100.10", ADDR),
        ("bad.example", DOMAIN), ("sub_1.bad.example", DOMAIN), ("xn--bcher-kva.example", DOMAIN),
        ("bad.example/a;b,c?d=1", URL), ("bad.example/", URL), ("bad.example:8080/?x", URL), ("bad.example/drop.exe", URL),
        ("198.51.100.7:8080/x", URL), ("[2001:db8::1]/y", URL),
        (MD5, FILE_HASH), (SHA1.lower(), FILE_HASH), (SHA256, FILE_HASH)}


@pytest.mark.parametrize("line", [
    "hello", "localhost", "*.bad.example", "bad..example", "-bad.example", "bad.example:443", "198.51.100.7:443",
    "198.51.100.999", "198.51.100.0/33", "198.51.100", "0x7f.1.2.3", "a" * 31, "g" * 32, "a" * 64 + "0",
    "0.0.0.0 bad.example", "127.0.0.1", "0.0.0.0/0", "::/0", "::1", "fe80::1", "224.0.0.1", "192.168.50.4", "192.168.0.0/16",
    "2001:db8::1%eth0", "ftp://bad.example/x", "javascript:alert(1)", "https://user:pw@bad.example/x",
    "https://bad.example:0/x", "https://bad.example:70000/x", "https://bad.example/\\x0aevil", "https://bad.example/\u00e9",
    "https://[bad]/x", "https://2001:db8::1/x", "b\u00fccher.example", "bad\x00.example", "\x1b[31mbad.example",
    "<script>alert(1)</script>", '"198.51.100.7"', "a." * 200 + "example",
    "bad.example/" + "a" * 3000, "@load policy/x", "redef x = T;", "-", "(empty)"])
def test_a_line_that_is_no_indicator_is_counted_and_dropped(line):
    assert convert(line + "\n", OWN) == (set(), 1)


def test_a_hosts_file_gives_nothing():
    assert convert("127.0.0.1 localhost\n0.0.0.0 ads.example\n", OWN) == (set(), 2)


ZEEK = "\n".join([
    "#separator \\x09",
    "#fields\tindicator_type\tmeta.desc\tindicator\tmeta.source\tmeta.do_notice\tmeta.if_in",
    "Intel::ADDR\tevil\t198.51.100.7\tother-source\tF\tConn::IN_ORIG",
    "Intel::SUBNET\t-\t203.0.113.0/24\ts\tF\t-",
    "Intel::DOMAIN\t-\tBad.example\ts\tF\t-",
    "Intel::URL\t-\tbad.example/a?b\ts\tF\t-",
    f"Intel::FILE_HASH\t-\t{SHA1}\ts\tF\t-",
    f"Intel::CERT_HASH\t-\t{SHA1}\ts\tF\t-",
    "Intel::EMAIL\t-\tme+x@bad.example\ts\tF\t-",
    "Intel::PUBKEY_HASH\t-\t" + ":".join(["ab"] * 16) + "\ts\tF\t-",
    "# a comment", "",
    # from here on: not what the type says, a type that is free text or none, too few columns
    "Intel::ADDR\t-\tbad.example\ts\tF\t-", "Intel::ADDR\t-\t203.0.113.0/24\ts\tF\t-",
    "Intel::DOMAIN\t-\t198.51.100.7\ts\tF\t-", "Intel::FILE_NAME\t-\tx.exe\ts\tF\t-",
    "Intel::DOMAIN\\x0aT\t-\tbad.example\ts\tF\t-", "Notice::Type\t-\tbad.example\ts\tF\t-",
    "Intel::DOMAIN\t-\tbad.example T\ts\tF\t-", "Intel::ADDR"])


def test_a_list_in_zeeks_format_is_checked_by_its_types():
    rows, dropped = convert(ZEEK, OWN)
    assert rows == {("198.51.100.7", ADDR), ("203.0.113.0/24", SUBNET), ("bad.example", DOMAIN), ("bad.example/a?b", URL),
                    (SHA1.lower(), FILE_HASH), (SHA1.lower(), "Intel::CERT_HASH"), ("me+x@bad.example", "Intel::EMAIL"),
                    (":".join(["ab"] * 16), "Intel::PUBKEY_HASH")}
    assert dropped == 8


def test_a_header_without_the_two_columns_is_a_comment():
    assert convert("#fields\tindicator\tnote\nbad.example\tx\n", OWN) == ({("bad.example", DOMAIN)}, 0)


def test_the_file_for_zeek_holds_checked_text_and_the_feeds_name_only():
    text = zeek_intel.render("vendor", convert(ZEEK + "\n", OWN)[0], {("old.example", DOMAIN)})
    header, *lines = text.splitlines()
    assert header == "#fields\tindicator\tindicator_type\tmeta.source\tmeta.do_notice\tmeta.remove"
    assert len(lines) == 9 and lines[-1] == "old.example\tIntel::DOMAIN\tvendor\tF\tT"
    assert all(line.split("\t")[2:] == ["vendor", "T", "F"] for line in lines[:-1])
    assert "other-source" not in text and "evil" not in text and "Conn::" not in text


def test_more_than_the_cap_is_refused_not_cut(monkeypatch):
    monkeypatch.setattr(zeek_intel, "MAX_ENTRIES", 3)
    assert len(convert("a.example\nb.example\nc.example\na.example\n", [])[0]) == 3
    with pytest.raises(ValueError, match="more than 3 indicators"):
        convert("a.example\nb.example\nc.example\nd.example\n", [])


def test_a_hostile_list_takes_no_longer_than_an_honest_one():
    import time
    began = time.monotonic()
    convert("\n".join(["a-" * 2000, "a." * 2000, "http://" + "a." * 1500 + "/", "1" * 4000, "a" * 1_000_000] * 50), [])
    assert time.monotonic() - began < 5
