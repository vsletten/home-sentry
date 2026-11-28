"""Regressions for the bounded DNS round-5 follow-ups; no live network writes."""

import pytest
from fastapi.testclient import TestClient

from homesentry import dns, netinfo, scan, threat, watch
from homesentry.store import Store
from homesentry.web.app import create_app

V4 = "domain_name_server (ip_mult): {10.99.0.1, 75.75.75.75}"
V6 = """DHCPv6 REPLY (7) Transaction ID 0x123456
DNS_SERVERS (23) Length 32: 2001:558:feed::1, 2001:558:feed::2
UNICAST (12) Length 16: 2001:db8::99
"""
SCOPED = """DNS configuration
resolver #1
  nameserver[0] : 8.8.8.8
  if_index : 5 (utun0)
resolver #2
  nameserver[0] : 2001:db8::53
  if_index : 15 (en1)
DNS configuration (for scoped queries)
resolver #1
  nameserver[0] : 75.75.75.75
  nameserver[1] : 2001:558:feed::1
  nameserver[2] : fe80::1%en0
  if_index : 14 (en0)
"""
NOTICE = (
    "Accepting a DNS finding re-baselines the current resolver set. "
    "Undo accept removes the acceptance only; it does not restore the old DNS baseline."
)


def test_macos_dhcpv6_parser():
    assert dns.parse_ipconfig_v6packet(V6) == ["2001:558:feed::1", "2001:558:feed::2"]
    assert dns.parse_ipconfig_v6packet("DNS_SERVERS (23) Length 0: \n") == []
    assert dns.parse_ipconfig_v6packet("") == []


@pytest.mark.parametrize("global_ok", [True, False])
def test_macos_merges_both_leases_and_interface_ra(monkeypatch, global_ok):
    monkeypatch.setattr(netinfo, "platform", lambda: "darwin")
    calls = []
    outputs = {
        ("ipconfig", "getpacket", "en0"): V4,
        ("ipconfig", "getv6packet", "en0"): V6,
        ("scutil", "--dns"): SCOPED,
    }

    def run(cmd):
        calls.append(tuple(cmd))
        return outputs[tuple(cmd)]

    got = dns.collect({"iface": "en0"}, run=run, global_ok=global_ok)
    assert got == {
        "servers": ["10.99.0.1", "75.75.75.75", "2001:558:feed::1", "2001:558:feed::2", "fe80::1"],
        "via": "ipconfig + scutil (interface)",
        "lease_servers": ["10.99.0.1", "75.75.75.75", "2001:558:feed::1", "2001:558:feed::2"],
    }
    assert calls == list(outputs)


def test_macos_v6_only_and_scoped_fallback(monkeypatch):
    monkeypatch.setattr(netinfo, "platform", lambda: "darwin")
    assert dns.collect(
        {"iface": "en0"},
        run=lambda cmd: V6 if cmd[1] == "getv6packet" else None,
        global_ok=False,
    ) == {"servers": ["2001:558:feed::1", "2001:558:feed::2"], "via": "dhcp (ipconfig)"}
    # Unsupported/empty getv6packet: RA/OS data remains scoped, including secondary LANs.
    got = dns.collect(
        {"iface": "en0"}, run=lambda cmd: SCOPED if cmd[0] == "scutil" else None, global_ok=False
    )
    assert got == {"servers": ["75.75.75.75", "2001:558:feed::1", "fe80::1"], "via": "scutil"}
    # A default resolver bound to a VPN/other interface is not a global fallback.
    for ok in (True, False):
        assert (
            dns.collect(
                {"iface": "en9"},
                run=lambda cmd: SCOPED if cmd[0] == "scutil" else None,
                global_ok=ok,
            )
            is None
        )
    unscoped = "resolver #1\n nameserver[0] : 1.1.1.1\n"
    assert dns.collect({"iface": "en9"}, run=lambda cmd: unscoped if cmd[0] == "scutil" else None)[
        "servers"
    ] == ["1.1.1.1"]
    assert (
        dns.collect(
            {"iface": "en9"},
            run=lambda cmd: unscoped if cmd[0] == "scutil" else None,
            global_ok=False,
        )
        is None
    )


def test_shared_gateway_mac_keeps_one_record_per_lan(tmp_path, monkeypatch):
    st = Store(tmp_path / "t.db")
    mac = "00:11:22:00:00:01"
    first = {"gateway": "10.99.0.1", "cidr": "10.99.0.0/24", "iface": "eth0"}
    second = {"gateway": "10.98.0.1", "cidr": "10.98.0.0/24", "iface": "eth1"}
    did = st.upsert_seen(mac, first["gateway"], None, "V", network=first["cidr"])
    assert st.upsert_seen(mac, second["gateway"], None, "V", network=second["cidr"]) == did
    calls, logs = [], []

    def collect(ctx, global_ok=True):
        calls.append((ctx["iface"], global_ok))
        return {"servers": [ctx["gateway"]], "via": "x"}

    monkeypatch.setattr(dns, "collect", collect)
    assert scan._dns_pass(st, first, ["8.8.8.8"], logs.append) is None
    assert scan._dns_pass(st, second, None, logs.append, primary=False)
    assert calls == [("eth1", False)]
    assert any("skipping" in log and first["cidr"] in log for log in logs)
    assert dns.stored(st.evidence(did)) == {
        "dhcp": [second["gateway"]],
        "upstream": [],
        "via": "x",
        "network": second["cidr"],
        "gateway": second["gateway"],
    }
    # The pinned evidence pair is never repurposed when sightings later retain another LAN:
    # that LAN gets its own pair, and both stay watched whatever the device's network is.
    before = st.evidence(did)
    pinned = {(e["key"], e["value"]) for e in before if e["source"] == "dns"}
    st.upsert_seen(mac, first["gateway"], None, "V", network=first["cidr"])
    assert scan._dns_pass(st, first, ["8.8.8.8"], logs.append)
    assert calls == [("eth1", False), ("eth0", True)]
    ev = st.evidence(did)
    assert pinned <= {(e["key"], e["value"]) for e in ev if e["source"] == "dns"}
    assert dns.stored(ev, f"servers@{first['cidr']}") == {
        "dhcp": [first["gateway"]],
        "upstream": ["8.8.8.8"],
        "via": "x",
        "network": first["cidr"],
        "gateway": first["gateway"],
    }
    snap = watch.snapshot(st)["dns"]
    assert {(v["device_id"], v["network"]) for v in snap.values()} == {
        (did, first["cidr"]),
        (did, second["cidr"]),
    }
    # Returning to the pinned LAN reuses its own unchanged baseline, not the other LAN's.
    st.upsert_seen(mac, second["gateway"], None, "V", network=second["cidr"])
    assert scan._dns_pass(st, second, None, logs.append, primary=False)
    assert dns.stored(st.evidence(did), "baseline") == {"dhcp": [second["gateway"]]}
    assert dns.stored(st.evidence(did), f"baseline@{first['cidr']}") == {
        "dhcp": [first["gateway"]],
        "upstream": ["8.8.8.8"],
    }


def test_dns_acceptance_does_not_hide_same_set_household_escalation(tmp_path):
    st = Store(tmp_path / "t.db")
    did = st.upsert_seen("00:11:22:00:00:01", "10.99.0.1", None, "V", network="10.99.0.0/24")
    ips = ["1.1.1.1", "2606:4701::53"]
    cur = dns.record(st, did, ips, "ipconfig + scutil (interface)", None, lease_servers=["1.1.1.1"])
    medium = dns.findings(cur, None, None, None)[0]
    assert medium["severity"] == "medium"
    fk = watch.finding_key(medium)
    st.accept_risk(did, fk, "only this machine")
    for via, leases in [("ipconfig + scutil (interface)", ips), ("dhcp (ipconfig)", None)]:
        cur = dns.record(st, did, ips, via, None, lease_servers=leases)
        high = dns.findings(cur, None, None, None)[0]
        assert high["severity"] == "high"
        assert (did, watch.finding_key(high)) not in st.accepted()


def test_mixed_macos_sources_keep_dhcp_alarm_and_os_config_wording(tmp_path):
    st = Store(tmp_path / "t.db")
    did = st.upsert_seen("00:11:22:00:00:01", "10.99.0.1", None, "V", network="10.99.0.0/24")
    via = "ipconfig + scutil (interface)"
    cur = dns.record(st, did, ["185.12.64.1", "fe80::1"], via, None, lease_servers=["185.12.64.1"])
    assert dns.findings(cur, None, None, None)[0]["severity"] == "high"
    assert "DHCP tells every device" not in dns.findings(cur, None, None, None)[0]["detail"]
    assert dns.record(st, did, None, None, None) == cur  # unread parts retain provenance
    # An unknown OS-configured v6 server does not get promoted to a DHCP/household alarm.
    cur = dns.record(st, did, ["1.1.1.1", "2606:4701::53"], via, None, lease_servers=["1.1.1.1"])
    assert dns.findings(cur, None, None, None)[0]["severity"] == "medium"
    cur = dns.record(st, did, ["1.1.1.1"], "dhcp (ipconfig)", None)
    assert "lease_servers" not in cur  # fresh evidence replaces old source attribution


@pytest.mark.parametrize("ip", ["fc00::1", "fd00::1", "fdff:ffff::53"])
def test_ipv6_ula_is_lan(ip):
    assert dns.classify(ip) == ("lan", "a private address")


@pytest.mark.parametrize("ip", ["2001:db8::53", "100::53"])
def test_other_nonglobal_ipv6_is_reserved(ip):
    assert dns.classify(ip) == ("reserved", "a reserved address")
    assert dns.describe([ip]) == "a reserved address"


@pytest.mark.parametrize("endpoint", ["device", "plan"])
@pytest.mark.parametrize("resolver", ["1.1.1.1", "185.12.64.1"])
def test_dns_accept_notice_and_unaccept_preserves_new_baseline(
    tmp_path, monkeypatch, endpoint, resolver
):
    monkeypatch.setenv("HOMESENTRY_HOME", str(tmp_path))
    st = Store(tmp_path / "t.db")
    did = st.upsert_seen("00:11:22:00:00:01", "10.99.0.1", None, "V", network="10.99.0.0/24")
    dns.record(st, did, ["10.99.0.1"], "dhcp (ipconfig)", None)
    dns.record(st, did, [resolver], "dhcp (ipconfig)", None)
    threat.run(st, log=lambda m: None)
    fk = watch.finding_key(next(f for f in st.findings(did) if "DNS" in f["title"]))
    client = TestClient(create_app(st))
    for path in (f"/device/{did}", "/plan"):
        assert NOTICE in client.get(path).text
    if endpoint == "device":
        response = client.post(f"/device/{did}/accept", data={"fkey": fk, "note": "intentional"})
    else:
        from homesentry import plan

        action = next(a for a in plan.build(st)["actions"] if a["playbook"] == "dns-resolvers")
        response = client.post("/plan/accept", data={"key": action["key"], "note": "intentional"})
    assert response.status_code == 200
    base = {"dhcp": [resolver]}
    assert dns.stored(st.evidence(did), "baseline") == base
    assert (did, fk) in st.accepted()
    assert NOTICE in client.get(f"/device/{did}").text
    assert NOTICE in client.get("/plan").text
    url = f"/device/{did}/unaccept" if endpoint == "device" else "/plan/unaccept"
    assert client.post(url, data={"device_id": did, "fkey": fk}).status_code == 200
    assert (did, fk) not in st.accepted()
    assert dns.stored(st.evidence(did), "baseline") == base
    threat.run(st, log=lambda m: None)
    # Recognized changes stay gone; unrecognized resolvers are still findings, now unaccepted.
    assert bool([f for f in st.findings(did) if "DNS" in f["title"]]) == (resolver == "185.12.64.1")
