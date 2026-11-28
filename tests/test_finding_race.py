"""Finding publication must not resurrect evidence superseded by an owner accept."""

import pytest

from homesentry import dns, intel, threat
from homesentry.store import Store
from homesentry.watch import finding_key


@pytest.mark.parametrize("memory", [False, True])
def test_threat_redoes_device_after_dns_accept(tmp_path, monkeypatch, memory):
    store = Store(":memory:" if memory else tmp_path / "inventory.db")
    owner = store if memory else Store(tmp_path / "inventory.db")
    did = store.upsert_seen("02:00:00:00:00:01", "10.0.0.1", None, None, "10.0.0.0/24")
    for servers in (["1.1.1.1"], ["8.8.8.8"]):
        dns.record(store, did, servers, "dhcp", None, network="10.0.0.0/24", gateway="10.0.0.1")
    monkeypatch.setattr(intel, "kev", lambda: {})
    monkeypatch.setattr(intel, "nvd_product", lambda *a, **kw: [])
    monkeypatch.setattr(intel, "eol_cycles", lambda *a: [])
    threat.run(store, log=lambda _: None)
    old = store.findings(did)
    assert len(old) == 1 and old[0]["title"].startswith("DNS resolvers changed")
    key = finding_key(old[0])
    assess = threat.assess_device
    assessed = []

    def interleave(device, evidence, *args):
        fs = assess(device, evidence, *args)
        assessed.append(fs)
        if len(assessed) == 1:
            assert dns.rebaseline(owner, did, key, "10.0.0.1", "10.0.0.0/24")
            owner.accept_risk(did, key, "I changed the resolver")
        return fs

    monkeypatch.setattr(threat, "assess_device", interleave)
    totals = threat.run(store, log=lambda _: None)
    assert assessed[0]  # the in-flight assessment really used the old baseline
    assert store.findings(did) == []  # not merely an accepted stale finding
    assert (did, key) in owner.accepted()
    assert totals == {}
    assert len(assessed) == 2


@pytest.mark.parametrize("change", ["insert", "delete", "value", "timestamp"])
def test_replacement_rejects_any_evidence_drift(tmp_path, change):
    store = Store(tmp_path / "inventory.db")
    did = store.create_manual("Router")
    store.add_evidence(did, "test", "older", "old")
    store.add_evidence(did, "test", "newer", "latest")
    # A max(ts) comparison would miss deletion/value changes to the older row.
    store.db.execute("UPDATE evidence SET ts=1 WHERE key='older'")
    store.db.execute("UPDATE evidence SET ts=100 WHERE key='newer'")
    store.db.commit()
    snapshot = store.evidence(did)
    assert store.replace_findings(did, [{"severity": "low", "kind": "config", "title": "keep"}])
    before = store.findings(did)
    if change == "insert":
        store.add_evidence(did, "test", "added", "new")
    elif change == "delete":
        store.delete_evidence(did, "test", "older")
    else:
        column, value = ("value", "changed") if change == "value" else ("ts", 2)
        store.db.execute(f"UPDATE evidence SET {column}=? WHERE key='older'", (value,))
        store.db.commit()
    assert not store.replace_findings(did, [], expected_evidence=snapshot)
    assert store.findings(did) == before
    assert store.replace_findings(did, [], expected_evidence=list(reversed(store.evidence(did))))
    assert store.findings(did) == []


def test_replacement_rolls_back_partial_write(tmp_path):
    store = Store(tmp_path / "inventory.db")
    did = store.create_manual("Router")
    store.replace_findings(did, [{"severity": "low", "kind": "config", "title": "keep"}])
    before = store.findings(did)
    with pytest.raises(KeyError):
        store.replace_findings(did, [{}], expected_evidence=[])
    assert store.findings(did) == before
    assert store.replace_findings(did, [], expected_evidence=[])


def test_retry_fetches_new_products_and_stops_under_churn(tmp_path, monkeypatch):
    store = Store(tmp_path / "inventory.db")
    did = store.create_manual("Router")
    store.replace_findings(did, [{"severity": "low", "kind": "config", "title": "keep"}])
    before = store.findings(did)
    monkeypatch.setattr(intel, "kev", lambda: {})
    products = []
    monkeypatch.setattr(intel, "nvd_product", lambda *a, **kw: products.append(a) or [])
    monkeypatch.setattr(intel, "eol_cycles", lambda *a: [])
    assess = threat.assess_device
    calls = []

    def interleave(device, evidence, *args):
        calls.append(evidence)
        # Introduce an unseen product, then keep changing timestamps on each retry.
        store.add_evidence(did, "ports", "open_port", "22/tcp ssh OpenSSH 8.8 protocol 2.0")
        return assess(device, evidence, *args)

    monkeypatch.setattr(threat, "assess_device", interleave)
    assert threat.run(store, log=lambda _: None) == {"low": 1}
    assert len(calls) == 3
    assert products == [("openbsd", "openssh")]
    assert store.findings(did) == before
