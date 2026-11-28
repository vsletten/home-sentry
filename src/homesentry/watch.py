"""Continuous monitoring: what changed since the last scan, and a scheduler for the timer.

Every scan (manual or timed) takes a snapshot before and after, diffs them and writes
events: new devices, retired devices coming back, infrastructure going offline, ports
opening/closing, firmware changes, DNS resolvers changing, findings
appearing/escalating/resolving.

Event titles never contain device names or addresses. The UI renders the device label
from device_id, which keeps events safe to summarize for the LLM.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import re
import time
from collections.abc import Iterator
from typing import Any

from . import data_dir, dns
from .store import Store

SEV = ["critical", "high", "medium", "low", "info"]
# Devices that are supposed to stay put. Their comings and goings are news; a phone
# leaving the house is not.
INFRA = {
    "gateway",
    "router",
    "modem",
    "network",
    "nas",
    "camera",
    "smart-home",
    "printer",
    "set-top-box",
    "streaming",
    "tv",
    "alarm_hub",
    "appliance",
    "speaker",
}
RISKY_PORTS = {"21", "23", "111", "139", "445", "548", "554", "1883", "2049", "3389", "5900"}


class ScanBusy(RuntimeError):
    """Another scan holds the lock (timer vs. button)."""


@contextlib.contextmanager
def scan_lock() -> Iterator[None]:
    path = data_dir() / "scan.lock"
    with open(path, "w") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ScanBusy("another scan is already running") from None
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def finding_key(f: dict[str, Any]) -> str:
    """Stable identity of a finding across scans: the CVE *count* and outside-in port
    totals change as intel updates, the underlying issue doesn't."""
    t = re.sub(r":\s*\d+ CVE leads?$", "", f["title"])
    t = re.sub(r"\b\d+ of \d+\b", "N of N", t)
    return f"{f['kind']}:{t}"


# ---- snapshot / diff -------------------------------------------------------------
def snapshot(store: Store) -> dict[str, Any]:
    snap: dict[str, Any] = {
        "devices": {},
        "ports": {},
        "port_scanned": {},
        "findings": {},
        "dns": {},
    }
    for d in store.devices(include_retired=True):
        did = d["id"]
        snap["devices"][did] = {
            k: d.get(k)
            for k in (
                "mac",
                "ip",
                "online",
                "firmware",
                "retired",
                "device_type",
                "confirmed",
                "network",
            )
        } | {"vendor": d.get("oui_vendor")}
        ev = store.evidence(did)
        snap["ports"][did] = sorted(
            {
                e["value"].split(" ")[0]
                for e in ev
                if e["source"] == "ports" and e["key"] == "open_port"
            }
        )
        snap["port_scanned"][did] = any(
            e["source"] == "ports" and e["key"] == "scanned" for e in ev
        )
        # one entry per LAN this device is the gateway of, each judged on its own LAN (so a
        # device whose current network moves keeps every LAN's record watched)
        for r in dns.records(ev, d.get("ip"), d.get("network")):
            snap["dns"][f"{did}{r['suffix']}"] = {
                k: r["cur"].get(k) or [] for k in ("dhcp", "upstream")
            } | {
                "device_id": did,
                "network": r["network"],
                "gateway": r["gateway"],
            }
    for f in store.findings():
        snap["findings"][f"{f['device_id']}|{finding_key(f)}"] = {
            "device_id": f["device_id"],
            "severity": f["severity"],
            "title": f["title"],
            "kind": f["kind"],
        }
    return snap


def _ev(kind, severity, title, device_id=None, detail=None, **data) -> dict[str, Any]:
    return {
        "kind": kind,
        "severity": severity,
        "title": title,
        "device_id": device_id,
        "detail": detail,
        "data": data,
    }


def diff(before: dict[str, Any], after: dict[str, Any], ports_scanned: bool) -> list[dict]:
    out: list[dict[str, Any]] = []
    bdev, adev = before["devices"], after["devices"]
    if not bdev:
        n = sum(1 for d in adev.values() if d["mac"] and not d["retired"])
        return [_ev("baseline", "info", f"Baseline inventory: {n} devices")] if n else []

    def watched(d: dict[str, Any]) -> bool:
        return bool(d.get("confirmed")) or (d.get("device_type") or "") in INFRA

    # A network nobody had seen before (a sensor just looked behind a Wi-Fi router's NAT):
    # one event for the network, not a "new device!" alarm per phone and smart plug on it.
    known_nets = {b.get("network") for b in bdev.values()}
    fresh: dict[str, list[int]] = {}
    for did, a in adev.items():
        if did not in bdev and a["mac"] and not a["retired"] and a["online"]:
            if a.get("network") and a["network"] not in known_nets:
                fresh.setdefault(a["network"], []).append(did)
    for cidr, dids in sorted(fresh.items()):
        out.append(
            _ev(
                "network_new",
                "info",
                f"New network discovered: {cidr} ({len(dids)} devices)",
                None,
                "Seen for the first time, usually by a sensor on another machine. Its devices "
                "are now in the inventory; identify any you don't recognize.",
                cidr=cidr,
                devices=dids,
            )
        )
    grouped = {d for ds in fresh.values() for d in ds}

    for did, a in adev.items():
        b = bdev.get(did)
        if b is None:
            if not a["mac"] or a["retired"] or did in grouped:
                continue
            if a["online"]:
                out.append(
                    _ev(
                        "new_device",
                        "medium",
                        "New device joined the network",
                        did,
                        f"Never seen before. NIC vendor: {a['vendor'] or 'unknown'}. "
                        "If you don't recognize it, identify it with the wizard.",
                    )
                )
            else:
                out.append(
                    _ev(
                        "device_remembered",
                        "info",
                        "Gateway remembers a device we haven't seen on the wire",
                        did,
                    )
                )
            continue
        if b["retired"] and not a["retired"]:
            out.append(
                _ev(
                    "reappeared",
                    "high",
                    "A retired device is talking on the network again",
                    did,
                    "You marked this device decommissioned. Either it was repurposed or "
                    "something is reusing its hardware address.",
                )
            )
        if a["retired"]:
            continue
        if watched(a) and b["online"] is not None and a["online"] is not None:
            if b["online"] and not a["online"]:
                out.append(_ev("device_offline", "info", "Went offline", did))
            elif not b["online"] and a["online"]:
                out.append(_ev("device_online", "info", "Back online", did))
        if watched(a) and b["ip"] and a["ip"] and b["ip"] != a["ip"]:
            out.append(_ev("ip_changed", "info", "Address changed", did, old=b["ip"], new=a["ip"]))
        if b["firmware"] and a["firmware"] and b["firmware"] != a["firmware"]:
            out.append(
                _ev(
                    "firmware_changed",
                    "info",
                    "Firmware changed",
                    did,
                    f"{b['firmware']} → {a['firmware']}",
                    old=b["firmware"],
                    new=a["firmware"],
                )
            )
        if ports_scanned and a["online"] and before["port_scanned"].get(did):
            bp, ap = set(before["ports"].get(did, [])), set(after["ports"].get(did, []))
            for p in sorted(ap - bp):
                risky = p.split("/")[0] in RISKY_PORTS
                out.append(
                    _ev("port_opened", "medium" if risky else "low", f"Port {p} opened", did)
                )
            for p in sorted(bp - ap):
                out.append(_ev("port_closed", "info", f"Port {p} closed", did))

    # DNS resolvers: the gateway telling the house to ask someone new is the signature of a
    # hijacked router. First sight is the baseline; "unknown this scan" is kept, not diffed.
    for slot_id, a in after.get("dns", {}).items():
        b = (before.get("dns") or {}).get(slot_id)
        did = a.get("device_id", slot_id)
        dev = adev.get(did) or {}
        if not b or dev.get("retired"):
            continue
        for key, title in (
            ("dhcp", "DHCP now hands out different DNS servers"),
            ("upstream", "Gateway now forwards DNS to different servers"),
        ):
            old, new = b.get(key) or [], a.get(key) or []
            if not old or not new or set(old) == set(new):
                continue
            gw, cidr = a.get("gateway") or dev.get("ip"), a.get("network") or dev.get("network")
            risky = bool(dns.unrecognized(new, gw, cidr))
            other_lan = cidr and cidr != dev.get("network")
            out.append(
                _ev(
                    "dns_changed",
                    "high" if risky else "medium",
                    title,
                    did,
                    (f"On the {cidr} network: " if other_lan else "")
                    + f"Was {dns.describe(old, gw, cidr)}, now {dns.describe(new, gw, cidr)}. "
                    + (
                        "The new set includes an address HomeSentry doesn't recognize: check "
                        "the gateway's finding before trusting any website."
                        if risky
                        else "Every new address is a recognized resolver; still, if you "
                        "didn't change it, ask who did."
                    ),
                    old=old,
                    new=new,
                    which=key,
                    network=cidr,
                )
            )

    bf, af = before["findings"], after["findings"]
    for k, f in af.items():
        dev = adev.get(f["device_id"]) or {}
        if dev.get("retired") or f["severity"] == "info":
            continue
        old = bf.get(k)
        if old is None:
            out.append(
                _ev("finding_new", f["severity"], f"New finding: {f['title']}", f["device_id"])
            )
        elif SEV.index(f["severity"]) < SEV.index(old["severity"]):
            out.append(
                _ev(
                    "finding_escalated",
                    f["severity"],
                    f"Escalated to {f['severity']}: {f['title']}",
                    f["device_id"],
                    f"Was {old['severity']}. Usually new intel, e.g. CISA adding a CVE "
                    "to its actively-exploited list.",
                )
            )
    for k, f in bf.items():
        dev = adev.get(f["device_id"]) or {}
        if k not in af and f["severity"] != "info" and not dev.get("retired"):
            out.append(_ev("finding_resolved", "info", f"Resolved: {f['title']}", f["device_id"]))
    return out


# ---- scheduler (what the systemd timer runs) --------------------------------------
def _due(store: Store, key: str, hours: float, now: float) -> bool:
    if hours <= 0:
        return False
    s = store.last_scan_with(key)
    return s is None or now - (s["started"] or 0) >= hours * 3600


def _outside_due(store: Store, hours: float, now: float) -> bool:
    if hours <= 0:
        return False
    for d in store.devices():
        for e in store.evidence(d["id"]):
            if e["source"] == "outside" and e["key"] in ("result", "router"):
                return now - e["ts"] >= hours * 3600
    return True


def run_watch(
    store: Store,
    ports_every_h: float = 12,
    gateway_every_h: float = 6,
    outside_every_h: float = 24,
    notify: bool = True,
    log=print,
) -> dict[str, Any]:
    """One monitoring tick: quick scan always; port scan, gateway read and outside-in
    check only when they're due (they're slower, or touch other boxes)."""
    from . import outside
    from .scan import run_scan

    now = time.time()
    did_outside = False
    if _outside_due(store, outside_every_h, now):  # the router layer needs no setup
        try:
            outside.run_and_record(store, log=log, rethreat=False)
            did_outside = True
        except Exception as e:  # noqa: BLE001 - the probe host being down isn't fatal
            log(f"outside-in failed: {e}")
    summary = run_scan(
        store,
        ports=_due(store, "ports", ports_every_h, now),
        gateway=_due(store, "gateway", gateway_every_h, now),
        log=log,
        extra={"outside": did_outside, "trigger": "timer"},
    )
    if notify:
        from . import notify as notifier

        sent = notifier.send(store, summary.get("event_list", []), log=log)
        summary["notified"] = sent
    return summary


def start_scheduler(store: Store, every_min: float, first_after_s: float = 45, log=print):
    """In-process monitoring for the desktop app (no systemd timer / launchd needed): one
    watch tick every `every_min` minutes in a daemon thread. Shares the scan lock with the
    Scan button, so they never collide; a busy lock just skips that tick."""
    import threading

    stop = threading.Event()

    def loop():
        if stop.wait(first_after_s):
            return
        while True:
            try:
                run_watch(store, log=log)
            except ScanBusy:
                pass
            except Exception as e:  # noqa: BLE001 - the scheduler must outlive any one tick
                log(f"watch tick failed: {e}")
            if stop.wait(every_min * 60):
                return

    t = threading.Thread(target=loop, name="homesentry-watch", daemon=True)
    t.start()
    return stop


def describe(events: list[dict[str, Any]]) -> str:
    return json.dumps([{k: e[k] for k in ("kind", "severity", "title")} for e in events])
