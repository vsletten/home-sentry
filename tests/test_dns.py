"""DNS resolver watch: lease parsers per OS, classification, baseline/finding logic, the
timeline event, and the privacy line (no address in a title). Addresses are synthetic
(10.99.0.0/24 LAN; 185.12.64.x stands in for "some public resolver nobody has heard of")."""

from __future__ import annotations

import json
import sqlite3

import pytest

from homesentry import dns, netinfo, threat, watch, wizard
from homesentry.store import Store

GW, CIDR = "10.99.0.1", "10.99.0.0/24"
ODD = ["185.12.64.1", "185.12.64.2"]  # routable, in no resolver table: the alarming case

NMCLI = """GENERAL.DEVICE:eth0
DHCP4.OPTION[1]:dhcp_lease_time = 86400
DHCP4.OPTION[2]:dhcp_server_identifier = 10.99.0.1
DHCP4.OPTION[5]:domain_name_servers = 10.99.0.1 75.75.75.75
DHCP4.OPTION[6]:routers = 10.99.0.1
DHCP6.OPTION[1]:dhcp6_name_servers = 2001\\:558\\:feed\\:\\:1 2001\\:558\\:feed\\:\\:2
"""
RESOLVECTL = """Global:
Link 2 (eth0): 10.99.0.1 2001:558:feed::1
Link 3 (wlan0): 1.1.1.1
Link 5 (tailscale0): 100.100.100.100
"""
RESOLV_STUB = (
    "# This is /run/systemd/resolve/stub-resolv.conf\nnameserver 127.0.0.53\noptions edns0\n"
)
RESOLV_REAL = "search lan\nnameserver 10.99.0.1\nnameserver 75.75.75.75\n"
IPCONFIG = """op = BOOTREPLY
htype = 1
yiaddr = 10.99.0.52
siaddr = 10.99.0.1
Options count is 8
dhcp_message_type (uint8): ACK 0x5
server_identifier (ip): 10.99.0.1
lease_time (uint32): 0x15180
subnet_mask (ip): 255.255.255.0
router (ip_mult): {10.99.0.1}
domain_name_server (ip_mult): {10.99.0.1, 75.75.75.75}
domain_name (string): hsd1.xx.example.net
end (none):
"""
SCUTIL = """DNS configuration

resolver #1
  search domain[0] : hsd1.xx.example.net
  nameserver[0] : 10.99.0.1
  nameserver[1] : 75.75.75.75
  if_index : 14 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 9.9.9.9
  if_index : 14 (en0)
"""


def test_parsers_per_os_tool():
    assert dns.parse_nmcli(NMCLI) == [
        "10.99.0.1",
        "75.75.75.75",
        "2001:558:feed::1",
        "2001:558:feed::2",
    ]
    assert dns.parse_resolvectl(RESOLVECTL, "eth0") == ["10.99.0.1", "2001:558:feed::1"]
    # another link's resolver (a VPN, a second NIC) is never this LAN's
    assert dns.parse_resolvectl(RESOLVECTL, "nope") == []
    # no per-link servers: the global ones, unless the caller is a secondary LAN
    glob = "Global: 10.99.0.1 75.75.75.75\nLink 2 (eth0):\nLink 3 (wg0): 10.200.0.1\n"
    assert dns.parse_resolvectl(glob, "eth0") == ["10.99.0.1", "75.75.75.75"]
    assert dns.parse_resolvectl(glob, "eth0", global_ok=False) == []
    assert dns.parse_resolv_conf(RESOLV_STUB) == []  # stub => ask resolvectl instead
    assert dns.parse_resolv_conf(RESOLV_REAL) == ["10.99.0.1", "75.75.75.75"]
    assert dns.parse_ipconfig_packet(IPCONFIG) == ["10.99.0.1", "75.75.75.75"]
    assert dns.parse_scutil(SCUTIL) == ["10.99.0.1", "75.75.75.75"]  # resolver #1 only
    assert dns.parse_nmcli("") == [] and dns.parse_scutil("") == []


def test_collect_prefers_the_lease_itself_then_falls_back(monkeypatch):
    calls = []

    nmcli_eth0 = ["nmcli", "-t", "-f", "DHCP4.OPTION,DHCP6.OPTION", "device", "show", "eth0"]

    def linux_run(cmd, timeout=30):
        calls.append(cmd[0])
        assert cmd in (nmcli_eth0, ["resolvectl", "dns"]), cmd  # this interface, exactly
        return {"nmcli": "", "resolvectl": RESOLVECTL}.get(cmd[0])

    monkeypatch.setattr(netinfo, "platform", lambda: "linux")
    got = dns.collect({"iface": "eth0"}, run=linux_run)
    assert got == {"servers": ["10.99.0.1", "2001:558:feed::1"], "via": "resolvectl"}
    assert calls == ["nmcli", "resolvectl"]
    # the lease itself wins and nothing else is asked
    calls.clear()

    def lease_run(cmd, timeout=30):
        calls.append(cmd[0])
        return NMCLI if cmd == nmcli_eth0 else None  # a wrong interface gets no lease

    got = dns.collect({"iface": "eth0"}, run=lease_run)
    assert got["via"] == "dhcp (nmcli)" and got["servers"][:2] == ["10.99.0.1", "75.75.75.75"]
    assert calls == ["nmcli"]

    monkeypatch.setattr(netinfo, "platform", lambda: "darwin")
    got = dns.collect({"iface": "en0"}, run=lambda cmd, timeout=30: IPCONFIG)
    assert got == {"servers": ["10.99.0.1", "75.75.75.75"], "via": "dhcp (ipconfig)"}
    assert dns.collect({"iface": "en0"}, run=lambda cmd, timeout=30: None) is None


def test_classification_and_wording():
    cls = {ip: dns.classify(ip, GW, CIDR)[0] for ip in (GW, "10.99.0.53", "75.75.75.75")}
    assert cls == {GW: "gateway", "10.99.0.53": "lan", "75.75.75.75": "known"}
    assert dns.classify("2001:558:feed::1")[1] == "Comcast/Xfinity"
    assert dns.classify("45.90.28.200")[1] == "NextDNS"  # per-account address in a known block
    assert dns.classify("100.100.100.100")[0] == "tailscale"
    assert dns.classify("127.0.0.53")[0] == "loopback"
    assert dns.classify("203.0.113.9")[0] == "reserved"  # documentation range is not routable
    assert dns.classify("bogus")[0] == "invalid"
    assert all(dns.classify(ip)[0] == "public" for ip in ODD)
    assert dns.describe([GW, "75.75.75.75", "75.75.76.76"], GW, CIDR) == (
        "your gateway + Comcast/Xfinity (2)"
    )
    assert dns.describe([], GW, CIDR) == "none"
    assert dns.fingerprint(["b", "a"]) == dns.fingerprint(["a", "b"]) != dns.fingerprint(["a"])
    # the parts are kept apart: moving an address from DHCP to upstream is a new state
    assert dns.fingerprint(["a"], ["b"]) != dns.fingerprint(["b"], ["a"])
    assert dns.fingerprint(["a", "b"]) != dns.fingerprint(["a"], ["b"])


def test_one_spelling_per_address_and_empty_fields_are_not_resolvers():
    assert dns.classify("2001:4860:4860:0:0:0:0:8888")[1] == "Google"
    assert dns.classify("2001:4860:4860::8888".upper())[1] == "Google"
    assert dns.classify("fd00:0::1", "FD00::1")[0] == "gateway"
    assert dns.classify("::")[0] == dns.classify("0.0.0.0")[0] == "invalid"
    assert dns._clean(["2001:558:FEED::1", "2001:558:feed:0::1", "::", "fe80::1%en0"]) == [
        "2001:558:feed::1",
        "fe80::1",
    ]
    # a stored set re-read in another spelling is the same set: no change, no finding
    cur = {"dhcp": [GW], "upstream": ["2001:558:feed::1"], "via": "x"}
    assert dns.findings(cur, {"dhcp": [GW], "upstream": ["2001:558:feed::1"]}, GW, CIDR) == []


def test_normal_house_has_no_finding_and_unknown_resolver_alarms_on_first_sight():
    normal = {"dhcp": [GW], "upstream": ["75.75.75.75", "75.75.76.76"], "via": "dhcp (nmcli)"}
    assert dns.findings(normal, normal, GW, CIDR) == []
    assert dns.findings(normal, None, GW, CIDR) == []  # first scan: baseline, no noise
    hijacked = {"dhcp": [GW], "upstream": ODD, "via": "dhcp (nmcli)"}
    (f,) = dns.findings(hijacked, hijacked, GW, CIDR)  # baseline == current: still flagged
    assert f["severity"] == "high" and f["kind"] == "config"
    assert f["title"].startswith("DNS points at an unrecognized resolver (set ")
    assert "gateway forwards" in f["detail"] and ODD[0] in f["detail"]
    assert "DHCP tells" not in f["detail"]  # only the part that has the stranger is named
    both = {"dhcp": [ODD[0]], "upstream": [ODD[1]], "via": "dhcp (nmcli)"}
    (b,) = dns.findings(both, None, GW, CIDR)
    assert "resolve names at 1 address." in b["detail"]
    assert "forwards every DNS query to 1 address." in b["detail"]
    assert f"Unrecognized in DHCP's list: {ODD[0]}." in b["detail"]
    assert f"Unrecognized upstream: {ODD[1]}." in b["detail"]
    # read from this machine's own resolver config (not the lease): not blamed on DHCP and
    # not a household alarm, since a manual or VPN resolver looks the same
    (m,) = dns.findings({"dhcp": [ODD[0]], "upstream": [], "via": "resolv.conf"}, None, GW, CIDR)
    assert m["severity"] == "medium" and "DHCP tells" not in m["detail"]
    assert "This machine is set to resolve names at 1 address" in m["detail"]
    assert "Resolver list read via resolv.conf." in m["detail"]
    (u,) = dns.findings({"dhcp": [ODD[0]], "upstream": [ODD[1]], "via": "scutil"}, None, GW, CIDR)
    assert u["severity"] == "high"  # the gateway's own upstream is the house's, wherever read
    # private but outside this LAN (IPv4): unrecognized; a ULA stays the router's own
    assert dns.classify("10.250.0.53", GW, CIDR)[0] == "public"
    assert dns.classify("10.250.0.53")[0] == "lan"  # no LAN known: can't tell
    assert dns.classify("fd00::1", GW, CIDR)[0] == "lan"
    assert not any(ip in f["title"] for ip in ODD + [GW])
    via_dhcp = {"dhcp": [ODD[0]], "upstream": [], "via": "dhcp (nmcli)"}
    (g,) = dns.findings(via_dhcp, None, GW, CIDR)
    assert "every device" in g["detail"] and g["title"] != f["title"]  # per-set fingerprint
    # same stranger, but the rest of the state moved: a new finding, not the accepted one
    moved = dict(hijacked, dhcp=["1.1.1.1"])
    assert dns.findings(moved, hijacked, GW, CIDR)[0]["title"] != f["title"]


def test_change_to_recognized_resolvers_is_medium_and_keyed_per_set():
    base = {"dhcp": [GW], "upstream": ["75.75.75.75", "75.75.76.76"]}
    cur = {"dhcp": [GW], "upstream": ["1.1.1.1", "1.0.0.1"], "via": "dhcp (nmcli)"}
    (f,) = dns.findings(cur, base, GW, CIDR)
    assert f["severity"] == "medium"
    assert f["title"].startswith("DNS resolvers changed from the baseline (set ")
    assert "Cloudflare (2)" in f["detail"] and "Comcast/Xfinity (2)" in f["detail"]
    assert f["data"]["changed"] == ["upstream"]
    other = dict(cur, upstream=["9.9.9.9"])
    assert dns.findings(other, base, GW, CIDR)[0]["title"] != f["title"]
    # order changes and a part the baseline never had are not changes
    assert dns.findings(dict(cur, upstream=["75.75.76.76", "75.75.75.75"]), base, GW, CIDR) == []
    assert dns.findings(cur, {"dhcp": [GW]}, GW, CIDR) == []
    assert dns.is_dns_fkey(watch.finding_key(f)) and not dns.is_dns_fkey("config:UPnP is enabled")


def test_record_keeps_unread_parts_and_baselines_each_part_once(tmp_path):
    st = Store(tmp_path / "t.db")
    did = st.upsert_seen("00:11:22:00:00:01", GW, None, "Technicolor", network=CIDR)
    cur = dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=None)
    assert cur == {"dhcp": [GW], "upstream": [], "via": "dhcp (nmcli)"}
    assert dns.stored(st.evidence(did), "baseline") == {"dhcp": [GW]}
    # the gateway was read this time: upstream appears and gets its own first-sight baseline
    cur = dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=["75.75.75.75"])
    assert dns.stored(st.evidence(did), "baseline") == {"dhcp": [GW], "upstream": ["75.75.75.75"]}
    # a scan that couldn't read either part changes nothing
    cur = dns.record(st, did, dhcp=None, via=None, upstream=None)
    assert cur == {"dhcp": [GW], "upstream": ["75.75.75.75"], "via": "dhcp (nmcli)"}
    # an actual change is stored, the baseline is not
    dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=["1.1.1.1"])
    assert dns.stored(st.evidence(did))["upstream"] == ["1.1.1.1"]
    assert dns.stored(st.evidence(did), "baseline")["upstream"] == ["75.75.75.75"]
    assert len([e for e in st.evidence(did) if e["source"] == "dns"]) == 2  # one row per key
    dns.rebaseline(st, did)
    assert dns.stored(st.evidence(did), "baseline") == {"dhcp": [GW], "upstream": ["1.1.1.1"]}


def test_rebaseline_only_blesses_the_set_the_owner_saw(tmp_path):
    st = Store(tmp_path / "t.db")
    did = st.upsert_seen("00:11:22:00:00:01", GW, None, "Technicolor", network=CIDR)
    dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=["75.75.75.75"])
    dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=[ODD[0]])  # page drawn now
    seen = dns.findings(
        dns.stored(st.evidence(did)), dns.stored(st.evidence(did), "baseline"), GW, CIDR
    )
    fk = watch.finding_key(seen[0])
    dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=[ODD[1]])  # scan in between
    assert dns.rebaseline(st, did, fk, GW, CIDR) is False  # the click was for the old set
    assert dns.stored(st.evidence(did), "baseline")["upstream"] == ["75.75.75.75"]
    now = dns.findings(
        dns.stored(st.evidence(did)), dns.stored(st.evidence(did), "baseline"), GW, CIDR
    )
    assert dns.rebaseline(st, did, watch.finding_key(now[0]), GW, CIDR) is True
    assert dns.stored(st.evidence(did), "baseline")["upstream"] == [ODD[1]]


def test_stale_accept_click_accepts_nothing(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from homesentry.web.app import create_app

    monkeypatch.setenv("HOMESENTRY_HOME", str(tmp_path))
    st = Store(tmp_path / "t.db")
    did = st.upsert_seen("00:11:22:00:00:01", GW, None, "Technicolor", network=CIDR)
    dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=["75.75.75.75"])
    dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=[ODD[0]])  # the page shows A
    ev = st.evidence(did)
    stale = watch.finding_key(dns.findings(dns.stored(ev), dns.stored(ev, "baseline"), GW, CIDR)[0])
    dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=[ODD[1]])  # a scan stores B
    client = TestClient(create_app(st))
    r = client.post(f"/device/{did}/accept", data={"fkey": stale}, follow_redirects=False)
    assert r.status_code == 303
    assert (did, stale) not in st.accepted()  # A's key is not kept to hide A if it returns
    assert dns.stored(st.evidence(did), "baseline")["upstream"] == ["75.75.75.75"]


def test_evidence_update_is_one_transaction(tmp_path):
    st = Store(tmp_path / "t.db")
    did = st.upsert_seen("00:11:22:00:00:01", GW, None, "Technicolor", network=CIDR)
    dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=None)
    before = st.evidence(did)

    def boom(ev):
        # baseline is replaced, servers deleted, then its insert fails: a crash mid-write
        return {"baseline": json.dumps({"dhcp": ["1.1.1.1"]}), "servers": object()}

    with pytest.raises(sqlite3.Error):
        st.update_evidence(did, "dns", boom)
    assert st.evidence(did) == before  # nothing half-written: both keys rolled back
    assert st.update_evidence(did, "dns", lambda ev: None) is None
    assert st.evidence(did) == before
    mem = Store(":memory:")  # a private in-memory store still works (shared connection)
    mid = mem.upsert_seen("00:11:22:00:00:01", GW, None, "Technicolor", network=CIDR)
    assert dns.record(mem, mid, dhcp=[GW], via="x", upstream=None)["dhcp"] == [GW]
    assert dns.stored(mem.evidence(mid), "baseline") == {"dhcp": [GW]}


def test_secondary_lan_reads_only_its_own_interface(monkeypatch):
    from homesentry import scan

    calls = []

    def run(cmd, timeout=30):
        calls.append(cmd[0])
        return {"nmcli": "", "resolvectl": "Global: 1.1.1.1\nLink 4 (eth1):\n"}.get(cmd[0])

    monkeypatch.setattr(netinfo, "platform", lambda: "linux")
    assert dns.collect({"iface": "eth1"}, run=run, global_ok=False) is None
    assert calls == ["nmcli", "resolvectl"]  # and never /etc/resolv.conf
    assert dns.collect({"iface": "eth1"}, run=run)["servers"] == ["1.1.1.1"]

    seen = []
    monkeypatch.setattr(
        dns, "collect", lambda ctx, run=None, global_ok=True: seen.append((ctx["iface"], global_ok))
    )

    class St:
        def evidence(self, did):
            return []

        def devices(self):
            return [
                {"id": 1, "ip": GW, "mac": "m", "network": CIDR},
                {"id": 2, "ip": "10.98.0.1", "mac": "n", "network": "10.98.0.0/24"},
            ]

    scan._dns_pass(St(), {"iface": "eth0", "gateway": GW, "cidr": CIDR}, None, print)
    scan._dns_pass(
        St(),
        {"iface": "eth1", "gateway": "10.98.0.1", "cidr": "10.98.0.0/24"},
        None,
        print,
        primary=False,
    )
    assert seen == [("eth0", True), ("eth1", False)]

    # two LANs whose gateways share an address: each lease lands on its own LAN's gateway
    class Twin(St):
        def devices(self):
            return [
                {"id": 7, "ip": GW, "mac": "p", "network": "10.97.0.0/24"},
                {"id": 1, "ip": GW, "mac": "m", "network": CIDR},
            ]

    wrote = []
    monkeypatch.setattr(
        dns, "collect", lambda ctx, run=None, global_ok=True: {"servers": [GW], "via": "x"}
    )
    monkeypatch.setattr(
        dns,
        "record",
        lambda store, did, **kw: wrote.append(did) or {"dhcp": [GW], "upstream": [], "via": "x"},
    )
    scan._dns_pass(Twin(), {"iface": "eth0", "gateway": GW, "cidr": CIDR}, None, print)
    scan._dns_pass(Twin(), {"iface": "eth2", "gateway": GW, "cidr": "10.97.0.0/24"}, None, print)
    assert wrote == [1, 7]


def test_threat_pass_reads_the_evidence_and_wizard_never_sees_it(tmp_path):
    st = Store(tmp_path / "t.db")
    did = st.upsert_seen("00:11:22:00:00:01", GW, None, "Technicolor", network=CIDR)
    st.set_identity(did, {"device_type": "gateway"}, "auto", 0.9)
    dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=ODD)
    fs = threat.assess_device(st.device(did), st.evidence(did), {}, {}, [])
    assert [f["severity"] for f in fs if "DNS" in f["title"]] == ["high"]
    st.add_evidence(did, "dns", "ptr", "router.example.lan")
    brief = wizard.evidence_brief(st.device(did), st.evidence(did))
    assert "dns.servers" not in brief and "dns.baseline" not in brief and ODD[0] not in brief
    assert "dns.ptr: router.example.lan" in brief  # reverse DNS still helps identify it


def test_timeline_event_on_change_with_severity_by_what_it_changed_to():
    dev = {
        "mac": "m",
        "ip": GW,
        "online": 1,
        "firmware": None,
        "retired": None,
        "device_type": "gateway",
        "confirmed": 0,
        "network": CIDR,
        "vendor": "V",
    }
    empty = {"devices": {1: dev}, "ports": {}, "port_scanned": {}, "findings": {}}
    before = empty | {"dns": {1: {"dhcp": [GW], "upstream": ["75.75.75.75"]}}}
    # first sight: no "dns" in before -> no event (baseline), like the first port scan
    assert watch.diff(empty | {"dns": {}}, before, ports_scanned=False) == []
    tame = empty | {"dns": {1: {"dhcp": [GW], "upstream": ["1.1.1.1", "1.0.0.1"]}}}
    (e,) = watch.diff(before, tame, ports_scanned=False)
    assert (e["kind"], e["severity"]) == ("dns_changed", "medium")
    assert e["title"] == "Gateway now forwards DNS to different servers"
    assert "Comcast/Xfinity" in e["detail"] and "Cloudflare (2)" in e["detail"]
    assert e["data"] == {
        "old": ["75.75.75.75"],
        "new": ["1.1.1.1", "1.0.0.1"],
        "which": "upstream",
        "network": CIDR,
    }
    bad = empty | {"dns": {1: {"dhcp": [ODD[0]], "upstream": ["75.75.75.75"]}}}
    (e,) = watch.diff(before, bad, ports_scanned=False)
    assert (e["kind"], e["severity"]) == ("dns_changed", "high")
    assert e["title"] == "DHCP now hands out different DNS servers"
    assert ODD[0] not in e["title"] and "doesn't recognize" in e["detail"]
    # unknown this scan (gateway not read) keeps the old value upstream: nothing to diff
    same_order = empty | {"dns": {1: {"dhcp": [GW], "upstream": ["75.75.75.75"]}}}
    assert watch.diff(before, same_order, ports_scanned=False) == []


def test_event_and_finding_titles_never_carry_addresses():
    cur = {"dhcp": [GW, ODD[0]], "upstream": ["2001:558:feed::1", ODD[1]], "via": "scutil"}
    titles = [f["title"] for f in dns.findings(cur, {"dhcp": ["1.1.1.1"]}, GW, CIDR)]
    titles += [
        f["title"]
        for f in dns.findings(
            {"dhcp": ["1.1.1.1"], "upstream": [], "via": "x"}, {"dhcp": [GW]}, GW, CIDR
        )
    ]
    assert titles
    import re

    for t in titles:
        assert not re.search(r"\d+\.\d+\.\d+\.\d+", t) and "::" not in t, t


# ---- end to end: a scan records it, a change raises event + finding, accept re-baselines ----
@pytest.fixture
def house(tmp_path, monkeypatch):
    from homesentry import discover, intel

    monkeypatch.setenv("HOMESENTRY_HOME", str(tmp_path))
    ctx = {
        "cidr": CIDR,
        "iface": "eth9",
        "gateway": GW,
        "local_ip": "10.99.0.30",
        "mac": "00:11:22:00:00:30",
    }
    macs = {GW: "00:11:22:00:00:01", "10.99.0.30": "00:11:22:00:00:30"}
    monkeypatch.setattr(discover, "lan_contexts", lambda: [ctx])
    monkeypatch.setattr(discover, "lan_context", lambda: ctx)
    monkeypatch.setattr(discover, "arp_sweep", lambda c, i: dict(macs))
    monkeypatch.setattr(discover, "reverse_dns", lambda ips: {})
    monkeypatch.setattr(discover, "mdns", lambda iface, seconds=8, local_ip=None: {})
    monkeypatch.setattr(discover, "ssdp", lambda seconds=4.0, local_ip=None: {})
    monkeypatch.setattr(discover, "tailscale_peers", lambda: {})
    monkeypatch.setattr(discover, "oui_vendor", lambda mac: "TestCo")
    monkeypatch.setattr(intel, "kev", lambda: {})
    monkeypatch.setattr(intel, "nvd_product", lambda *a, **k: [])
    monkeypatch.setattr(intel, "eol_cycles", lambda p: [])
    lease = {"servers": [GW], "via": "dhcp (nmcli)"}
    monkeypatch.setattr(dns, "collect", lambda ctx, run=None, global_ok=True: lease)
    return Store(tmp_path / "inventory.db"), lease


def test_scan_records_baseline_then_change_then_accept_rebaselines(house):
    from fastapi.testclient import TestClient

    from homesentry.scan import run_scan
    from homesentry.web.app import create_app

    st, lease = house
    quiet = lambda m: None  # noqa: E731
    s1 = run_scan(st, gateway=False, log=quiet)
    assert s1["dns"] == {"dhcp": "your gateway", "upstream": None, "via": "dhcp (nmcli)"}
    gw = next(d for d in st.devices() if d["ip"] == GW)
    assert dns.stored(st.evidence(gw["id"]), "baseline") == {"dhcp": [GW]}
    assert not [e for e in s1["event_list"] if e["kind"] == "dns_changed"]

    lease["servers"] = [ODD[0]]  # the gateway starts handing out a stranger's resolver
    s2 = run_scan(st, gateway=False, log=quiet)
    kinds = {e["kind"]: e for e in s2["event_list"]}
    assert kinds["dns_changed"]["severity"] == "high"
    assert kinds["finding_new"]["title"].startswith("New finding: DNS points at an unrecognized")
    assert s2["score"] < s1["score"]
    fk = watch.finding_key(st.findings(gw["id"])[0])

    # the owner says "that's my resolver": accepted, and the current set is the new baseline
    client = TestClient(create_app(st))
    r = client.post(
        f"/device/{gw['id']}/accept",
        data={"fkey": fk, "note": "my own resolver"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert dns.stored(st.evidence(gw["id"]), "baseline") == {"dhcp": [ODD[0]]}
    assert (gw["id"], fk) in st.accepted()
    s3 = run_scan(st, gateway=False, log=quiet)
    assert s3["score"] >= s1["score"] - 1  # accepted risks don't count
    assert not [e for e in s3["event_list"] if e["kind"] == "dns_changed"]

    lease["servers"] = [ODD[1]]  # ...but a *different* stranger alarms again
    s4 = run_scan(st, gateway=False, log=quiet)
    new = [f for f in st.findings(gw["id"]) if "DNS" in f["title"]]
    assert new and (gw["id"], watch.finding_key(new[0])) not in st.accepted()
    assert any(e["kind"] == "dns_changed" and e["severity"] == "high" for e in s4["event_list"])

    # the plan maps it to the DNS playbook, not to a generic review
    from homesentry import plan

    acts = [a for a in plan.build(st)["actions"] if a["playbook"] == "dns-resolvers"]
    assert acts and gw["id"] in acts[0]["device_ids"]
    # and the gateway page shows the finding, the Ask snapshot scrubs the addresses
    assert client.get(f"/device/{gw['id']}").status_code == 200
    from homesentry import agent

    snap = json.dumps(agent.snapshot(st))
    assert ODD[1] not in snap and "DNS points at" in snap


@pytest.mark.parametrize("ingestion", ["scan", "manual"])
def test_sensor_dns_baseline_change_and_unread_lease(house, monkeypatch, ingestion):
    from concurrent.futures import Future

    from homesentry import discover, scan, sensors

    st, _ = house
    monkeypatch.setattr(discover, "lan_contexts", lambda: [])
    lease = {"servers": [GW], "via": "dhcp (ipconfig)"}
    net = {
        "cidr": CIDR,
        "iface": "en0",
        "gateway": GW,
        "local_ip": "10.99.0.30",
        "mac": "00:11:22:00:00:30",
        "hosts": {GW: {"mac": "00:11:22:00:00:01"}},
        "dns": lease,
    }
    # A second interface on the same LAN must not overwrite its authoritative first view.
    duplicate = dict(net, iface="en1", dns={"servers": ["1.1.1.1"], "via": "scutil"})
    probe = {"networks": [net, duplicate]}

    def pending(**kwargs):
        fut = Future()
        fut.set_result({"host": "test-sensor", "probe": probe})
        return [fut]

    monkeypatch.setattr(sensors, "start", pending)
    did = st.upsert_seen("00:11:22:00:00:01", GW, None, "TestCo", network=CIDR)
    upstream = ["75.75.75.75"]
    dns.record(st, did, dhcp=None, via=None, upstream=upstream, network=CIDR)

    def ingest():
        if ingestion == "manual":
            return scan.ingest_probe(st, probe, "test-sensor", log=lambda m: None)
        return scan.run_scan(st, gateway=False, log=lambda m: None)

    ingest()
    gw = next(d for d in st.devices() if d["ip"] == GW and d["network"] == CIDR)
    did = gw["id"]
    baseline = {"dhcp": [GW], "upstream": upstream}
    assert dns.stored(st.evidence(did), "baseline") == baseline
    assert dns.stored(st.evidence(did)) == {
        "dhcp": [GW],
        "upstream": upstream,
        "via": "dhcp (ipconfig)",
        "network": CIDR,
        "gateway": GW,
    }
    assert not [e for e in st.events() if e["kind"] == "dns_changed"]

    lease["servers"] = [ODD[0]]
    ingest()
    changed = [e for e in st.events() if e["kind"] == "dns_changed"]
    assert len(changed) == 1 and changed[0]["device_id"] == did
    assert changed[0]["severity"] == "high"
    assert any("DNS points at an unrecognized" in f["title"] for f in st.findings(did))
    assert dns.stored(st.evidence(did), "baseline") == baseline
    assert dns.stored(st.evidence(did))["upstream"] == upstream
    previous = [e for e in st.evidence(did) if e["source"] == "dns"]

    net["dns"] = None  # a failed remote read is not an empty resolver set
    ingest()
    assert [e for e in st.evidence(did) if e["source"] == "dns"] == previous
    del net["dns"]  # probes from older sensors remain compatible too
    ingest()
    assert [e for e in st.evidence(did) if e["source"] == "dns"] == previous
    assert len([e for e in st.events() if e["kind"] == "dns_changed"]) == 1


@pytest.mark.parametrize("scope", ["unknown", "os-error", "local", "remote"])
def test_manual_sensor_dns_requires_known_remote_scope(house, monkeypatch, scope):
    from homesentry import discover, scan

    st, _ = house
    mac = "00:11:22:00:00:01"
    did = st.upsert_seen(mac, GW, None, "TestCo", network=CIDR)
    dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=None, network=CIDR)
    previous = [e for e in st.evidence(did) if e["source"] == "dns"]

    def local_contexts():
        if scope == "unknown":
            raise RuntimeError("local discovery failed")
        if scope == "os-error":
            raise OSError("interface disappeared")
        return [{"cidr": CIDR}] if scope == "local" else []

    monkeypatch.setattr(discover, "lan_contexts", local_contexts)
    net = {
        "cidr": CIDR,
        "iface": "en0",
        "gateway": GW,
        "local_ip": "10.99.0.30",
        "hosts": {GW: {"mac": mac}},
        "dns": {"servers": [ODD[0]], "via": "dhcp (ipconfig)"},
    }
    logs = []
    result = scan.ingest_probe(st, {"networks": [net]}, "test-sensor", log=logs.append)
    changed = [e for e in st.events() if e["kind"] == "dns_changed"]
    if scope == "remote":
        assert dns.stored(st.evidence(did))["dhcp"] == [ODD[0]]
        assert len(changed) == 1 and changed[0]["device_id"] == did
    else:
        assert [e for e in st.evidence(did) if e["source"] == "dns"] == previous
        assert not changed
    if scope in ("unknown", "os-error"):
        # Legacy best-effort inventory still imports; only DNS authority fails closed.
        assert result["networks"][0]["hosts"] == 1
        assert any("local network scope is unknown" in msg for msg in logs)
    elif scope == "local":
        assert result["networks"] == []


@pytest.mark.parametrize("via", ["", "   ", "\t\n", None, " resolv.conf "])
def test_sensor_dns_requires_nonblank_source(house, monkeypatch, via):
    from homesentry import discover, scan

    st, _ = house
    monkeypatch.setattr(discover, "lan_contexts", lambda: [])
    mac = "00:11:22:00:00:01"
    did = st.upsert_seen(mac, GW, None, "TestCo", network=CIDR)
    dns.record(st, did, dhcp=[GW], via="dhcp (nmcli)", upstream=None, network=CIDR)
    previous = [e for e in st.evidence(did) if e["source"] == "dns"]
    baseline = dns.stored(previous, "baseline")
    net = {
        "cidr": CIDR,
        "iface": "en0",
        "gateway": GW,
        "local_ip": "10.99.0.30",
        "hosts": {GW: {"mac": mac}},
        "dns": {"servers": [ODD[0]], "via": via},
    }
    scan.ingest_probe(st, {"networks": [net]}, "test-sensor", log=lambda m: None)
    changed = [e for e in st.events() if e["kind"] == "dns_changed"]
    assert dns.stored(st.evidence(did), "baseline") == baseline
    if via and via.strip():
        cur = dns.stored(st.evidence(did))
        assert cur["via"] == via  # validate without normalizing valid source evidence
        assert cur["dhcp"] == [ODD[0]]
        assert len(changed) == 1
    else:
        assert [e for e in st.evidence(did) if e["source"] == "dns"] == previous
        assert not changed


@pytest.mark.parametrize(
    "lease",
    [
        False,
        [],
        {},
        {"servers": [GW]},
        {"servers": GW, "via": "x"},
        {"servers": [None], "via": "x"},
        {"servers": [GW], "via": {}},
        {"servers": [], "via": "x"},
        {"servers": ["not-an-ip"], "via": "x"},
        {"servers": [GW], "via": "x", "lease_servers": GW},
        {"servers": [GW], "via": "x", "lease_servers": [None]},
        {"servers": [GW], "via": "x", "lease_servers": ["not-an-ip"]},
    ],
)
def test_sensor_dns_ignores_malformed_lease(house, monkeypatch, lease):
    from homesentry import scan

    st, _ = house
    did = st.upsert_seen("00:11:22:00:00:01", GW, None, "TestCo", network=CIDR)
    dns.record(st, did, dhcp=[GW], via="dhcp (ipconfig)", upstream=None)
    previous = st.evidence(did)
    logs = []
    scan._sensor_dns_pass(
        st,
        {"ctx": {"gateway": GW, "cidr": CIDR}, "neigh": {GW: "00:11:22:00:00:01"}, "dns": lease},
        logs.append,
    )
    assert st.evidence(did) == previous
    assert any("keeping previous evidence" in msg for msg in logs)


@pytest.mark.parametrize("cidr", ["", None, "not-a-network", GW, "10.99.0.1/24"])
def test_sensor_dns_requires_valid_network_before_baselining(house, cidr):
    from homesentry import scan

    st, _ = house
    mac = "00:11:22:00:00:01"
    did = st.upsert_seen(mac, GW, None, "TestCo", network=cidr)
    before = watch.snapshot(st)
    scan._sensor_dns_pass(
        st,
        {
            "ctx": {"gateway": GW, "cidr": cidr},
            "neigh": {GW: mac},
            "dns": {"servers": [ODD[0]], "via": "dhcp (ipconfig)"},
        },
        log=lambda m: None,
    )
    assert dns.stored(st.evidence(did)) is None
    assert dns.stored(st.evidence(did), "baseline") is None
    assert watch.diff(before, watch.snapshot(st), ports_scanned=False) == []


def test_sensor_dns_fresh_source_replaces_stale_lease_attribution(house):
    from homesentry import scan

    st, _ = house
    mac = "00:11:22:00:00:01"
    did = st.upsert_seen(mac, GW, None, "TestCo", network=CIDR)
    dns.record(
        st,
        did,
        dhcp=[GW, ODD[0]],
        via="ipconfig + scutil (interface)",
        upstream=None,
        lease_servers=[GW],
        network=CIDR,
    )
    net = {
        "ctx": {"gateway": GW, "cidr": CIDR},
        "neigh": {GW: mac},
        "dns": {"servers": [ODD[0]], "via": "dhcp (nmcli)"},
    }
    scan._sensor_dns_pass(st, net, log=lambda m: None)
    cur = dns.stored(st.evidence(did))
    assert "lease_servers" not in cur
    assert cur["via"] == "dhcp (nmcli)"
    assert (
        dns.findings(cur, dns.stored(st.evidence(did), "baseline"), GW, CIDR)[0]["severity"]
        == "high"
    )


def test_sensor_dns_selects_newest_gateway_on_exact_network(monkeypatch):
    from homesentry import scan

    class St:
        def evidence(self, did):
            return []

        def devices(self):
            return [
                {"id": 1, "ip": GW, "mac": "old", "network": CIDR, "last_seen": 1},
                {"id": 2, "ip": GW, "mac": "new", "network": CIDR, "last_seen": 2},
                {"id": 3, "ip": GW, "mac": "other", "network": "10.98.0.0/24", "last_seen": 3},
                {"id": 4, "ip": GW, "mac": None, "network": CIDR, "last_seen": 4},
            ]

    wrote = []
    monkeypatch.setattr(dns, "record", lambda store, did, **kw: wrote.append((did, kw)))
    net = {
        "ctx": {"gateway": GW, "cidr": CIDR},
        "neigh": {GW: "new"},
        "dns": {"servers": [GW], "via": "remote"},
    }
    scan._sensor_dns_pass(St(), net)
    assert wrote == [
        (
            2,
            {
                "dhcp": [GW],
                "via": "remote",
                "upstream": None,
                "lease_servers": None,
                "network": CIDR,
                "gateway": GW,
            },
        )
    ]
    # No matching gateway (including a missing network) means no speculative attribution.
    for ctx in ({"gateway": GW, "cidr": "10.97.0.0/24"}, {"gateway": GW}, {}):
        scan._sensor_dns_pass(St(), dict(net, ctx=ctx))
    assert len(wrote) == 1
    # A missed/replaced gateway must not inherit a lease on the stale stored device.
    scan._sensor_dns_pass(St(), dict(net, neigh={}))
    scan._sensor_dns_pass(St(), dict(net, neigh={GW: "replacement"}))
    assert len(wrote) == 1


def test_sensor_dns_preserves_mixed_lease_attribution_and_network_pin(house, monkeypatch):
    from homesentry import scan

    st, _ = house
    mac = "00:11:22:00:00:01"
    did = st.upsert_seen(mac, GW, None, "TestCo", network=CIDR)
    net = {
        "ctx": {"gateway": GW, "cidr": CIDR},
        "neigh": {GW: mac},
        "dns": {
            "servers": [ODD[0], "2001:4860:4860::8888"],
            "via": "ipconfig + scutil (interface)",
            "lease_servers": [ODD[0]],
        },
    }
    scan._sensor_dns_pass(st, net)
    ev = st.evidence(did)
    cur = dns.stored(ev)
    assert cur["lease_servers"] == [ODD[0]] and cur["network"] == CIDR
    assert dns.findings(cur, dns.stored(ev, "baseline"), GW, CIDR)[0]["severity"] == "high"
    # A same-MAC sighting moves its current network; the first LAN's DNS evidence stays
    # pinned and the other LAN gets its own record pair instead of overwriting it.
    other = "10.98.0.0/24"
    st.upsert_seen(mac, GW, None, "TestCo", network=other)
    first = {(e["key"], e["value"]) for e in ev if e["source"] == "dns"}
    scan._sensor_dns_pass(st, dict(net, ctx={"gateway": GW, "cidr": other}))
    after = st.evidence(did)
    assert first <= {(e["key"], e["value"]) for e in after if e["source"] == "dns"}
    assert dns.stored(after, f"servers@{other}")["network"] == other
    assert dns.stored(after, f"baseline@{other}") == {"dhcp": [ODD[0], "2001:4860:4860::8888"]}
    # The local pass writes that LAN's own pair too, never the sensor-established one.
    monkeypatch.setattr(dns, "collect", lambda ctx, global_ok=True: {"servers": [GW], "via": "x"})
    scan._dns_pass(st, {"gateway": GW, "cidr": other}, None, lambda m: None)
    final = st.evidence(did)
    assert first <= {(e["key"], e["value"]) for e in final if e["source"] == "dns"}
    assert dns.stored(final, f"servers@{other}")["dhcp"] == [GW]
    # both LANs are still judged, each against its own network
    nets = {f["data"]["network"] for f in dns.device_findings(final, GW, other)}
    assert CIDR in nets


def test_ask_scrubber_redacts_compressed_ipv6():
    from homesentry import agent

    for ip in ("2606:4700:4700::1111", "2001:db8::1", "::ffff:192.0.2.1", "fe80::1%en0", "::1"):
        out = agent.scrub(f"Unrecognized: {ip}. DHCP list read via x")
        assert ip.split("%")[0] not in out and "[ipv6]. DHCP" in out, out
    assert agent.scrub("at 2001:db8::1, then") == "at [ipv6], then"
    assert agent.scrub("at 10:30:45 the port 8080 opened") == "at 10:30:45 the port 8080 opened"


def test_gateway_pass_feeds_upstream_into_the_dns_record(house, monkeypatch):
    from homesentry import gateway
    from homesentry.scan import run_scan

    st, lease = house
    cfgp = __import__("homesentry").config_dir()
    cfgp.mkdir(parents=True, exist_ok=True)
    env = cfgp / "gateway.env"
    env.write_text("GATEWAY_USER=admin\nGATEWAY_PASS=pw\n")
    env.chmod(0o600)
    cfg = {
        "model": "CGA0000COM",
        "vendor": "Technicolor",
        "firmware": "fw1",
        "clients": [],
        "wifi": [],
        "port_forwarding": {"enabled": False, "rules": []},
        "wan_dns": ["75.75.75.75", "75.75.76.76"],
    }

    class FakeReader:
        def __init__(self, host, client=None):
            pass

        def read(self, user, password):
            return dict(cfg)

    monkeypatch.setattr(gateway, "RdkbReader", FakeReader)
    s = run_scan(st, gateway=True, log=lambda m: None)
    assert s["dns"]["upstream"] == "Comcast/Xfinity (2)" and "wan_dns" not in s["gateway"]
    gw = next(d for d in st.devices() if d["ip"] == GW)
    assert dns.stored(st.evidence(gw["id"]))["upstream"] == ["75.75.75.75", "75.75.76.76"]
    # the next scan without a gateway read keeps the upstream set; nothing is "changed"
    s2 = run_scan(st, gateway=False, log=lambda m: None)
    assert s2["dns"]["upstream"] == "Comcast/Xfinity (2)"
    assert not [e for e in s2["event_list"] if e["kind"] == "dns_changed"]
    assert st.findings(gw["id"]) == []
