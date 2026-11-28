"""Published findings converge with owner DNS accepts, retirement and device-field changes
that land while (or after) a threat pass assesses. Synthetic addresses only."""

from __future__ import annotations

import pytest

from homesentry import dns, intel, threat
from homesentry.store import Store
from homesentry.watch import finding_key

GW, CIDR, MAC = "10.0.0.1", "10.0.0.0/24", "02:00:00:00:00:01"
ODD = "185.12.64.1"  # routable, in no resolver table


@pytest.fixture
def offline_intel(monkeypatch):
    monkeypatch.setattr(intel, "kev", lambda: {})
    monkeypatch.setattr(intel, "nvd_product", lambda *a, **kw: [])
    monkeypatch.setattr(intel, "eol_cycles", lambda *a: [])


def _router(store: Store, ports=("23/tcp telnet",)) -> int:
    did = store.upsert_seen(MAC, GW, None, None, CIDR)
    for p in ports:
        store.add_evidence(did, "ports", "open_port", p)
    return did


def _client(tmp_path, monkeypatch, owner):
    from fastapi.testclient import TestClient

    from homesentry.web.app import create_app

    monkeypatch.setenv("HOMESENTRY_HOME", str(tmp_path))
    return TestClient(create_app(owner))


def _titles(store, did):
    return sorted(f["title"] for f in store.findings(did))


@pytest.mark.parametrize("when", ["after_publication", "before_publication"])
def test_dns_accept_leaves_no_obsolete_baseline_finding(tmp_path, monkeypatch, offline_intel, when):
    store = Store(tmp_path / "inventory.db")
    owner = Store(tmp_path / "inventory.db")  # the web app's own Store, as in production
    did = _router(store)
    for servers in (["1.1.1.1"], ["8.8.8.8"]):
        dns.record(store, did, servers, "dhcp", None, network=CIDR, gateway=GW)
    threat.run(store, log=lambda _: None)
    old = [f for f in store.findings(did) if f["title"].startswith("DNS resolvers changed")]
    assert len(old) == 1
    key = finding_key(old[0])
    client = _client(tmp_path, monkeypatch, owner)

    def click():
        r = client.post(f"/device/{did}/accept", data={"fkey": key}, follow_redirects=False)
        assert r.status_code == 303

    assess = threat.assess_device
    assessed = []

    def interleave(device, evidence, *args):
        fs = assess(device, evidence, *args)
        assessed.append(fs)
        if when == "before_publication" and len(assessed) == 1:
            click()
        return fs

    monkeypatch.setattr(threat, "assess_device", interleave)
    threat.run(store, log=lambda _: None)
    if when == "after_publication":
        assert any(f["title"].startswith("DNS resolvers changed") for f in store.findings(did))
        click()  # the pass already published: the click itself must clear the stale row
    else:
        assert len(assessed) == 2  # the in-flight assessment was rejected and redone
    assert _titles(store, did) == ["Telnet is open"]  # unrelated finding untouched
    assert (did, key) in owner.accepted()


def test_retried_click_clears_finding_after_interrupted_refresh(
    tmp_path, monkeypatch, offline_intel
):
    store = Store(tmp_path / "inventory.db")
    did = _router(store, ports=())
    for servers in (["1.1.1.1"], ["8.8.8.8"]):
        dns.record(store, did, servers, "dhcp", None, network=CIDR, gateway=GW)
    threat.run(store, log=lambda _: None)
    (old,) = store.findings(did)
    key = finding_key(old)
    owner = Store(tmp_path / "inventory.db")
    client = _client(tmp_path, monkeypatch, owner)
    refresh = dns.refresh_findings
    monkeypatch.setattr(dns, "refresh_findings", lambda *a: (_ for _ in ()).throw(OSError))
    with pytest.raises(OSError):  # the request dies after the baseline move committed
        client.post(f"/device/{did}/accept", data={"fkey": key})
    assert store.findings(did) == [old] and (did, key) not in owner.accepted()
    monkeypatch.setattr(dns, "refresh_findings", refresh)
    r = client.post(f"/device/{did}/accept", data={"fkey": key}, follow_redirects=False)
    assert r.status_code == 303
    assert store.findings(did) == []  # the retry clears it: its set is the baseline now
    assert (did, key) not in owner.accepted()  # nothing left to accept, nothing blessed


def test_accepting_unrecognized_resolver_keeps_its_finding(tmp_path, monkeypatch, offline_intel):
    store = Store(tmp_path / "inventory.db")
    did = _router(store, ports=())
    dns.record(store, did, [GW], "dhcp (nmcli)", ["75.75.75.75"], network=CIDR, gateway=GW)
    dns.record(store, did, [GW], "dhcp (nmcli)", [ODD], network=CIDR, gateway=GW)
    threat.run(store, log=lambda _: None)
    # A sentinel timestamp no reinsertion could produce: SQLite may reuse a deleted max
    # rowid, so the id alone would not prove the row was left in place.
    store.db.execute("UPDATE findings SET ts=1 WHERE device_id=?", (did,))
    store.db.commit()
    (high,) = store.findings(did)
    assert high["severity"] == "high" and high["title"].startswith("DNS points at")
    client = _client(tmp_path, monkeypatch, Store(tmp_path / "inventory.db"))
    key = finding_key(high)
    client.post(f"/device/{did}/accept", data={"fkey": key}, follow_redirects=False)
    # Still raised by the current set (accepted, so the plan files it as accepted), and
    # left exactly as published rather than dropped and re-added.
    assert store.findings(did) == [high]
    assert (did, key) in store.accepted()


def test_refresh_adds_current_dns_finding_and_spares_others(tmp_path):
    store = Store(tmp_path / "inventory.db")
    did = _router(store, ports=())
    keep = {"severity": "high", "kind": "exposure", "title": "Telnet is open"}
    stale = {"severity": "medium", "kind": "config", "title": "DNS resolvers changed (set x)"}
    assert store.replace_findings(did, [keep, stale])
    dns.record(store, did, [GW], "dhcp (nmcli)", [ODD], network=CIDR, gateway=GW)
    assert dns.refresh_findings(store, did)
    titles = _titles(store, did)
    assert "DNS resolvers changed (set x)" not in titles and "Telnet is open" in titles
    assert any(t.startswith("DNS points at an unrecognized resolver") for t in titles)
    assert not dns.refresh_findings(store, did)  # converged: nothing more to change
    store.retire(did)
    assert not dns.refresh_findings(store, did)
    assert store.findings(did) == []


def test_retire_during_assessment_never_regains_findings(tmp_path, monkeypatch, offline_intel):
    store = Store(tmp_path / "inventory.db")
    owner = Store(tmp_path / "inventory.db")
    did = _router(store)
    assess = threat.assess_device
    assessed = []

    def interleave(device, evidence, *args):
        fs = assess(device, evidence, *args)
        assessed.append(fs)
        owner.retire(did)  # between devices() and replacement
        return fs

    monkeypatch.setattr(threat, "assess_device", interleave)
    assert threat.run(store, log=lambda _: None) == {}
    assert assessed[0]  # the assessment would have published a finding
    assert len(assessed) == 1  # no retry spent on a retired device
    assert store.findings(did) == []
    assert all(d["id"] != did for d in store.devices())  # still hidden


def test_replacement_rejects_retired_or_missing_device(tmp_path):
    store = Store(tmp_path / "inventory.db")
    did = _router(store, ports=())
    dev = store.device(did)
    f = {"severity": "low", "kind": "config", "title": "x"}
    store.retire(did)
    assert not store.replace_findings(did, [f], expected_device=dev)
    assert not store.replace_findings(did + 99, [f], expected_device=dev)
    assert store.findings() == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("device_type", "computer"),
        ("make", "Apple"),
        ("ip", "10.0.0.2"),
        ("network", "10.0.1.0/24"),
    ],
)
def test_replacement_rejects_changed_assessed_field(tmp_path, field, value):
    store = Store(tmp_path / "inventory.db")
    did = _router(store, ports=())
    dev = store.device(did)
    store.db.execute(f"UPDATE devices SET {field}=? WHERE id=?", (value, did))
    store.db.commit()
    assert not store.replace_findings(
        did, [{"severity": "low", "kind": "x", "title": "x"}], expected_device=dev
    )
    assert store.replace_findings(did, [], expected_device=store.device(did))


def test_device_type_change_cannot_publish_former_assessment(tmp_path, monkeypatch, offline_intel):
    store = Store(tmp_path / "inventory.db")
    owner = Store(tmp_path / "inventory.db")
    did = _router(store)
    assess = threat.assess_device
    seen = []

    def interleave(device, evidence, *args):
        seen.append(device.get("device_type"))
        fs = assess(device, evidence, *args)
        if len(seen) == 1:  # the owner identifies it as their own computer mid-pass
            assert owner.set_identity(did, {"device_type": "computer"}, "user", 1.0, True)
        return fs

    monkeypatch.setattr(threat, "assess_device", interleave)
    assert threat.run(store, log=lambda _: None) == {"info": 1}
    assert seen == [None, "computer"]  # retried with the refreshed device row
    (f,) = store.findings(did)
    assert f["title"] == "Telnet is open" and f["severity"] == "info"


def test_last_seen_churn_does_not_invalidate_assessment(tmp_path, monkeypatch, offline_intel):
    store = Store(tmp_path / "inventory.db")
    owner = Store(tmp_path / "inventory.db")
    did = _router(store)
    # A controlled starting value, so the churn below changes it on any clock resolution.
    store.db.execute("UPDATE devices SET last_seen=1, online=0 WHERE id=?", (did,))
    store.db.commit()
    assess = threat.assess_device
    calls = []

    def interleave(device, evidence, *args):
        calls.append(device)
        owner.upsert_seen(MAC, GW, None, None, CIDR)  # same box answering again
        owner.mark_presence(0.0)
        return assess(device, evidence, *args)

    monkeypatch.setattr(threat, "assess_device", interleave)
    assert threat.run(store, log=lambda _: None) == {"high": 1}
    assert len(calls) == 1
    assert calls[0]["last_seen"] == 1 and calls[0]["online"] == 0
    now = store.device(did)
    assert now is not None and now["last_seen"] > 1 and now["online"] == 1
