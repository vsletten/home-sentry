"""DNS watch for a LAN whose gateway is folded into a same-box router on another LAN.

The real house: the appliance scans the wired LAN behind the modem; a Wi-Fi router (two
MACs, one box) routes a second network only a sensor sees. scan._alias folds the router's
inner side into its wired-side record, so that one device is the gateway of the sensor's
LAN, and (in the second topology) of the appliance's LAN as well. Each LAN must keep its
own resolver record and baseline; neither may overwrite the other. Addresses synthetic.
"""

from __future__ import annotations

from concurrent.futures import Future

import pytest

from homesentry import dns, scan, sensors, threat, watch
from homesentry.store import Store

LAN, WIFI = "10.99.0.0/24", "172.31.9.0/24"
MODEM, MODEM_MAC = "10.99.0.1", "00:11:22:00:00:01"
ROUTER, ROUTER_LAN_MAC, ROUTER_WIFI_MAC = "10.99.0.2", "e4:d1:24:00:10:9f", "e4:d1:24:00:10:90"
WIFI_GW = "172.31.9.254"
SENSOR_WIRED, SENSOR_WIFI = "1c:f6:4c:00:00:01", "ca:00:00:00:00:08"


def _probe(lease, gateway_seen=True):
    hosts = {
        "172.31.9.8": {"mac": SENSOR_WIFI, "sightings": []},
        "172.31.9.44": {"mac": "00:aa:bb:00:00:44", "sightings": []},
    }
    if gateway_seen:
        hosts[WIFI_GW] = {"mac": ROUTER_WIFI_MAC, "sightings": []}
    net = {
        "iface": "en1",
        "local_ip": "172.31.9.8",
        "cidr": WIFI,
        "gateway": WIFI_GW,
        "mac": SENSOR_WIFI,
        "counts": {"arp": len(hosts), "mdns": 0, "ssdp": 0, "ports": None},
        "hosts": hosts,
    }
    if lease is not ...:
        net["dns"] = lease
    return {
        "probe_version": 2,
        "host": {"hostname": "test-mini"},
        "interfaces": [
            {"iface": "en0", "local_ip": "10.99.0.152", "cidr": LAN, "mac": SENSOR_WIRED},
            {"iface": "en1", "local_ip": "172.31.9.8", "cidr": WIFI, "mac": SENSOR_WIFI},
        ],
        "errors": {},
        "networks": [net],
    }


@pytest.fixture(params=["behind-modem", "router-is-lan-gateway"])
def house(request, tmp_path, monkeypatch):
    """The appliance's own LAN, with either the modem or the router itself as its gateway."""
    from homesentry import discover, intel

    lan_gw = MODEM if request.param == "behind-modem" else ROUTER
    monkeypatch.setenv("HOMESENTRY_HOME", str(tmp_path))
    ctx = {
        "cidr": LAN,
        "iface": "eth9",
        "gateway": lan_gw,
        "local_ip": "10.99.0.30",
        "mac": "00:11:22:00:00:30",
    }
    macs = {
        MODEM: MODEM_MAC,
        ROUTER: ROUTER_LAN_MAC,
        "10.99.0.152": SENSOR_WIRED,
        "10.99.0.30": "00:11:22:00:00:30",
    }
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
    local_lease = {"servers": [lan_gw], "via": "dhcp (nmcli)"}
    monkeypatch.setattr(dns, "collect", lambda ctx, run=None, global_ok=True: local_lease)
    probes: list = []

    def start(**kwargs):
        out = []
        for p in probes:
            fut = Future()
            fut.set_result({"host": "test-mini", "probe": p})
            out.append(fut)
        return out

    monkeypatch.setattr(sensors, "start", start)
    st = Store(tmp_path / "inventory.db")
    scan.run_scan(st, gateway=False, log=lambda m: None)  # the appliance's own LAN first
    return st, lan_gw, probes


def _dev(st, mac):
    return next(d for d in st.devices() if d["mac"] == mac)


def _lan_record(st, mac, network):
    d = _dev(st, mac)
    return next(
        r
        for r in dns.records(st.evidence(d["id"]), d["ip"], d["network"])
        if r["network"] == network
    )


def _dns_rows(st, did):
    return sorted((e["key"], e["value"]) for e in st.evidence(did) if e["source"] == "dns")


@pytest.mark.parametrize("ingestion", ["scan", "manual"])
def test_folded_router_keeps_both_lans_resolver_sets(house, ingestion):
    st, lan_gw, probes = house
    lan_gw_mac = MODEM_MAC if lan_gw == MODEM else ROUTER_LAN_MAC
    local = _lan_record(st, lan_gw_mac, LAN)
    assert local["cur"]["dhcp"] == [lan_gw] and local["base"] == {"dhcp": [lan_gw]}
    lease = {"servers": ["8.8.8.8"], "via": "dhcp (ipconfig)"}
    logs: list[str] = []

    def ingest(probe):
        if ingestion == "manual":
            return scan.ingest_probe(st, probe, "test-mini", log=logs.append)
        probes[:] = [probe]
        return scan.run_scan(st, gateway=False, log=logs.append)

    ingest(_probe(lease))
    router = _dev(st, ROUTER_LAN_MAC)
    assert router["network"] == LAN  # the fold keeps the router on the appliance's LAN
    assert not any(d["ip"] == WIFI_GW for d in st.devices())  # inner side was folded in
    wifi = _lan_record(st, ROUTER_LAN_MAC, WIFI)
    assert wifi["cur"] == {
        "dhcp": ["8.8.8.8"],
        "upstream": [],
        "via": "dhcp (ipconfig)",
        "network": WIFI,
        "gateway": WIFI_GW,
    }
    assert wifi["base"] == {"dhcp": ["8.8.8.8"]} and wifi["gateway"] == WIFI_GW
    local_gw = _dev(st, lan_gw_mac)

    def lan_rows():  # the appliance LAN's own record pair on its gateway device
        return [r for r in _dns_rows(st, local_gw["id"]) if r[0] in ("servers", "baseline")]

    local_rows = lan_rows()
    assert len(local_rows) == 2
    assert _lan_record(st, lan_gw_mac, LAN)["base"] == {"dhcp": [lan_gw]}
    assert not [e for e in st.events() if e["kind"] == "dns_changed"]
    assert not any("skipping" in m and WIFI in m for m in logs)

    # A different set on the sensor's LAN: one event and one finding, both on that LAN.
    lease["servers"] = ["9.9.9.9"]
    ingest(_probe(lease))
    (ev,) = [e for e in st.events() if e["kind"] == "dns_changed"]
    assert ev["device_id"] == router["id"] and ev["data"]["network"] == WIFI
    assert ev["data"]["old"] == ["8.8.8.8"] and ev["data"]["new"] == ["9.9.9.9"]
    assert ev["severity"] == "medium" and WIFI in ev["detail"]
    changed = [f for f in st.findings(router["id"]) if "DNS resolvers changed" in f["title"]]
    assert len(changed) == 1
    assert _lan_record(st, ROUTER_LAN_MAC, WIFI)["base"] == {"dhcp": ["8.8.8.8"]}
    # the appliance's LAN record and baseline are untouched, row for row
    assert lan_rows() == local_rows

    # Accepting it (the web app passes the device's own ip/network) re-baselines only WIFI.
    fkey = watch.finding_key(changed[0])
    assert dns.rebaseline(st, router["id"], fkey, router["ip"], router["network"])
    assert _lan_record(st, ROUTER_LAN_MAC, WIFI)["base"] == {"dhcp": ["9.9.9.9"]}
    assert _lan_record(st, lan_gw_mac, LAN)["base"] == {"dhcp": [lan_gw]}
    threat.run(st, log=lambda m: None)
    assert not [f for f in st.findings(router["id"]) if "DNS" in f["title"]]

    # An unread lease (failed read, or a sensor too old to send one) keeps everything.
    before = _dns_rows(st, router["id"]), _dns_rows(st, local_gw["id"])
    for unread in (None, ...):
        ingest(_probe(unread))
        assert (_dns_rows(st, router["id"]), _dns_rows(st, local_gw["id"])) == before
    assert len([e for e in st.events() if e["kind"] == "dns_changed"]) == 1


@pytest.mark.parametrize("ingestion", ["scan", "manual"])
def test_unsighted_folded_gateway_is_skipped_visibly(house, ingestion):
    st, _, probes = house
    lease = {"servers": ["8.8.8.8"], "via": "dhcp (ipconfig)"}
    logs: list[str] = []
    if ingestion == "manual":
        scan.ingest_probe(st, _probe(lease), "test-mini", log=lambda m: None)
    else:
        probes[:] = [_probe(lease)]
        scan.run_scan(st, gateway=False, log=lambda m: None)
    router = _dev(st, ROUTER_LAN_MAC)
    before = _dns_rows(st, router["id"])
    lease["servers"] = ["185.12.64.1"]
    # this probe did not see the gateway: never attribute its lease to a stored device
    if ingestion == "manual":
        got = scan.ingest_probe(st, _probe(lease, gateway_seen=False), "test-mini", log=logs.append)
        skipped = got["dns_skipped"]
    else:
        probes[:] = [_probe(lease, gateway_seen=False)]
        got = scan.run_scan(st, gateway=False, log=logs.append)
        skipped = got["sensors"][0]["dns_skipped"]
    assert skipped == {WIFI: "no gateway device sighted for this LAN"}
    assert any(m.startswith(f"dns: skipping {WIFI}:") for m in logs)
    assert _dns_rows(st, router["id"]) == before


def test_folded_gateway_is_only_this_probes_fold(tmp_path):
    st = Store(tmp_path / "t.db")
    a = st.upsert_seen(ROUTER_LAN_MAC, ROUTER, None, "V", network=LAN)
    net = {"ctx": {"gateway": WIFI_GW, "cidr": WIFI}, "neigh": {WIFI_GW: ROUTER_WIFI_MAC}}
    # stored fold evidence is history: it never names this LAN's gateway by itself
    st.add_evidence(a, "sensor", "routes_network", WIFI)
    st.add_evidence(a, "sensor", "inner_address", f"{WIFI_GW} ({ROUTER_WIFI_MAC})")
    assert scan._folded_gateway(st, net) is None
    assert (
        scan._folded_gateway(st, dict(net, gateway_fold=(WIFI_GW, ROUTER_WIFI_MAC, a)))["id"] == a
    )
    # a fold of another address or MAC than this probe's gateway sighting is not this LAN's
    other = dict(net, gateway_fold=(WIFI_GW, "e4:d1:24:00:10:91", a))
    assert scan._folded_gateway(st, other) is None
    unseen = dict(net, neigh={}, gateway_fold=(WIFI_GW, ROUTER_WIFI_MAC, a))
    assert scan._folded_gateway(st, unseen) is None
    st.retire(a)
    assert scan._folded_gateway(st, dict(net, gateway_fold=(WIFI_GW, ROUTER_WIFI_MAC, a))) is None


def test_stale_fold_does_not_redirect_a_reused_gateway(house):
    """The sensor LAN's gateway is no longer folded into the router (here: it is its own
    device on that LAN, sighted by IP+MAC), though the router keeps the old fold evidence."""
    st, _, probes = house
    lease = {"servers": ["8.8.8.8"], "via": "dhcp (ipconfig)"}
    probes[:] = [_probe(lease)]
    scan.run_scan(st, gateway=False, log=lambda m: None)
    router = _dev(st, ROUTER_LAN_MAC)
    before = _dns_rows(st, router["id"])
    # A probe whose gateway sighting was not folded into the router this time (here: the
    # network was not applied through _alias at all) must not reach the router through its
    # persisted routes_network/inner_address evidence.
    net = sensors.networks_from_probe(_probe(dict(lease, servers=["9.9.9.9"])), "test-mini")[0]
    assert (
        scan._sensor_dns_pass(st, net, lambda m: None) == "no gateway device sighted for this LAN"
    )
    assert _dns_rows(st, router["id"]) == before
    # the same address and MAC, now its own device on the sensor LAN, gets the lease there
    own = st.upsert_seen(ROUTER_WIFI_MAC, WIFI_GW, None, "V", network=WIFI)
    assert scan._sensor_dns_pass(st, net, lambda m: None) is None
    assert _dns_rows(st, router["id"]) == before
    assert dns.stored(st.evidence(own))["dhcp"] == ["9.9.9.9"]


def test_ambiguous_same_box_fold_records_no_lease(house):
    """Two boxes on the appliance LAN could own the sensor LAN's gateway MAC: the inventory
    still folds it, but no lease is attributed to either."""
    st, _, probes = house
    twin = st.upsert_seen("e4:d1:24:00:10:a0", "10.99.0.3", None, "TestCo", network=LAN)
    rows = {d["id"]: _dns_rows(st, d["id"]) for d in st.devices()}
    logs: list[str] = []
    got = scan.ingest_probe(
        st, _probe({"servers": ["8.8.8.8"], "via": "dhcp (ipconfig)"}), "test-mini", logs.append
    )
    assert got["dns_skipped"] == {WIFI: "no gateway device sighted for this LAN"}
    assert {d: _dns_rows(st, d) for d in rows} == rows
    assert twin in rows and any(m.startswith(f"dns: skipping {WIFI}:") for m in logs)


def test_legacy_record_without_gateway_is_not_judged_by_a_moved_address(tmp_path):
    st = Store(tmp_path / "t.db")
    mac = "00:11:22:00:00:01"
    did = st.upsert_seen(mac, MODEM, None, "V", network=LAN)
    dns.record(st, did, dhcp=[MODEM], via="dhcp (nmcli)", upstream=None, network=LAN)
    (rec,) = dns.records(st.evidence(did), MODEM, LAN)
    assert rec["gateway"] == MODEM  # still on its LAN: its own address is that gateway
    st.upsert_seen(mac, "10.98.0.1", None, "V", network="10.98.0.0/24")
    (rec,) = dns.records(st.evidence(did), "10.98.0.1", "10.98.0.0/24")
    assert (rec["network"], rec["gateway"]) == (LAN, None)  # never the other LAN's address


def test_same_set_on_two_lans_of_one_device_raises_two_findings(tmp_path):
    st = Store(tmp_path / "t.db")
    did = st.upsert_seen(ROUTER_LAN_MAC, ROUTER, None, "V", network=LAN)
    odd = ["185.12.64.1"]
    dns.record(st, did, dhcp=odd, via="dhcp (nmcli)", upstream=None, network=LAN)
    dns.record(
        st, did, dhcp=odd, via="dhcp (ipconfig)", upstream=None, network=WIFI, gateway=WIFI_GW
    )
    fs = dns.device_findings(st.evidence(did), ROUTER, LAN)
    assert len(fs) == 2 and len({watch.finding_key(f) for f in fs}) == 2
    assert {f["data"]["network"] for f in fs} == {LAN, WIFI}
    # the device's own LAN keeps its pre-existing set id (existing accepts stay valid)
    own = next(f for f in fs if f["data"]["network"] == LAN)
    assert dns.fingerprint(odd) in own["title"]
    other = next(f for f in fs if f["data"]["network"] == WIFI)
    assert other["detail"].startswith(f"On the {WIFI} network: ")
    # the same change on both LANs: accepting one LAN's finding never accepts the other's
    st2 = Store(tmp_path / "t2.db")
    did = st2.upsert_seen(ROUTER_LAN_MAC, ROUTER, None, "V", network=LAN)
    for servers in (["8.8.8.8"], ["9.9.9.9"]):
        dns.record(st2, did, dhcp=servers, via="dhcp (nmcli)", upstream=None, network=LAN)
        dns.record(st2, did, dhcp=servers, via="x", upstream=None, network=WIFI, gateway=WIFI_GW)
    fs = dns.device_findings(st2.evidence(did), ROUTER, LAN)
    assert sorted(f["data"]["network"] for f in fs) == sorted([LAN, WIFI])
    wifi = next(f for f in fs if f["data"]["network"] == WIFI)
    assert dns.rebaseline(st2, did, watch.finding_key(wifi), ROUTER, LAN)
    left = dns.device_findings(st2.evidence(did), ROUTER, LAN)
    assert [f["data"]["network"] for f in left] == [LAN]
    assert dns.stored(st2.evidence(did), "baseline") == {"dhcp": ["8.8.8.8"]}


def test_web_accept_rebaselines_only_the_sensor_lan(house):
    from fastapi.testclient import TestClient

    from homesentry.web.app import create_app

    st, lan_gw, probes = house
    lan_gw_mac = MODEM_MAC if lan_gw == MODEM else ROUTER_LAN_MAC
    lease = {"servers": ["8.8.8.8"], "via": "dhcp (ipconfig)"}
    for servers in (["8.8.8.8"], ["9.9.9.9"]):
        lease["servers"] = servers
        scan.ingest_probe(st, _probe(lease), "test-mini", log=lambda m: None)
    router = _dev(st, ROUTER_LAN_MAC)
    (f,) = [f for f in st.findings(router["id"]) if "DNS resolvers changed" in f["title"]]
    fk = watch.finding_key(f)
    client = TestClient(create_app(st))
    r = client.post(f"/device/{router['id']}/accept", data={"fkey": fk, "note": "mine"})
    assert r.status_code == 200
    assert (router["id"], fk) in st.accepted()
    assert _lan_record(st, ROUTER_LAN_MAC, WIFI)["base"] == {"dhcp": ["9.9.9.9"]}
    assert _lan_record(st, lan_gw_mac, LAN)["base"] == {"dhcp": [lan_gw]}


def test_every_lan_record_keeps_its_own_gateway_address(tmp_path, monkeypatch):
    st = Store(tmp_path / "t.db")
    mac = "00:11:22:00:00:01"
    did = st.upsert_seen(mac, MODEM, None, "V", network=LAN)
    monkeypatch.setattr(
        dns, "collect", lambda ctx, global_ok=True: {"servers": [MODEM], "via": "x"}
    )
    scan._dns_pass(st, {"gateway": MODEM, "cidr": LAN, "iface": "eth0"}, None, lambda m: None)
    assert dns.stored(st.evidence(did))["gateway"] == MODEM
    # the same MAC is later seen on another LAN under another address
    st.upsert_seen(mac, "10.98.0.1", None, "V", network="10.98.0.0/24")
    (rec,) = dns.records(st.evidence(did), "10.98.0.1", "10.98.0.0/24")
    assert (rec["network"], rec["gateway"]) == (LAN, MODEM)
    assert dns.describe(rec["cur"]["dhcp"], rec["gateway"], rec["network"]) == "your gateway"


@pytest.mark.parametrize("caller", ["web", "cli", "outside"])
def test_standalone_threat_pass_is_serialized_with_scans(tmp_path, monkeypatch, caller):
    """A threat pass replaces every device's findings: one interleaved with a scan could
    write back an assessment of the evidence it read before the scan's new DNS set."""
    from homesentry import cli, outside

    monkeypatch.setenv("HOMESENTRY_HOME", str(tmp_path))
    st = Store(tmp_path / "inventory.db")
    held = []

    def fake_run(store, log=print):
        try:
            with watch.scan_lock():
                held.append(False)
        except watch.ScanBusy:
            held.append(True)
        return {}

    monkeypatch.setattr(threat, "run", fake_run)
    if caller == "web":
        import time

        from fastapi.testclient import TestClient

        from homesentry.web.app import create_app

        app = create_app(st)
        assert TestClient(app).post("/threats").status_code == 200
        for _ in range(100):
            if held and not app.state.scan["running"]:
                break
            time.sleep(0.02)
    elif caller == "cli":
        monkeypatch.setattr(cli, "Store", lambda *a, **k: st, raising=False)
        cli.main(["threats"])
    else:
        monkeypatch.setattr(outside, "load_conf", lambda: {})
        from homesentry import discover

        monkeypatch.setattr(discover, "lan_contexts", lambda: [])
        outside.run_and_record(st, log=lambda m: None)
    assert held == [True]  # the pass ran while holding the scan lock
    # and a pass that meets a running scan is skipped, never interleaved
    held.clear()
    with watch.scan_lock():
        if caller == "cli":
            cli.main(["threats"])
        elif caller == "outside":
            wrote = []
            monkeypatch.setattr(outside, "load_conf", lambda: wrote.append(1) or {})
            with pytest.raises(watch.ScanBusy):
                outside.run_and_record(st, log=lambda m: None)
            assert wrote == []  # refused before reading/writing anything, not halfway
    assert held == []
