"""Orchestrates one discovery pass over every LAN leg: collect -> store evidence -> identify
-> threat pass."""

from __future__ import annotations

import ipaddress
import time
from typing import Any

from . import discover, identify, watch
from . import kb as kblib
from .store import Store


def run_scan(
    store: Store,
    ports: bool = False,
    threats: bool = True,
    gateway: bool = True,
    log=print,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """One full pass. Holds the scan lock (the timer and the UI button never collide),
    diffs before/after into timeline events and records the posture score."""
    with watch.scan_lock():
        return _run_scan(store, ports, threats, gateway, log, extra or {})


def _run_scan(store, ports, threats, gateway, log, extra) -> dict[str, Any]:
    from . import sensors

    started = time.time()
    before = watch.snapshot(store)
    entries = kblib.load()
    peers = discover.tailscale_peers()
    if peers:
        log(f"Tailscale: {len(peers)} peers with a direct LAN path")
    nets_ctx = discover.lan_contexts()
    local_cidrs = [c["cidr"] for c in nets_ctx]
    try:  # remote sensors run while we scan locally; they're asked only for other networks
        pending = sensors.start(skip=local_cidrs, ports=ports)
    except PermissionError as e:
        log(f"sensors: {e}")
        pending = None
    from . import netinfo

    blocked = bool(nets_ctx) and netinfo.local_network_blocked(nets_ctx[0]["gateway"])
    if blocked:
        log(
            "Local Network access is OFF for HomeSentry (macOS privacy). Turn it on in "
            "System Settings > Privacy & Security > Local Network; until then the LAN looks empty."
        )
        nets_ctx = []  # an empty view must not mark every device offline
        local_cidrs_scanned: list[str] = []
    else:
        local_cidrs_scanned = list(local_cidrs)
    nets = [
        _apply_network(store, _collect_local(ctx, ports, log), peers, entries, log)
        for ctx in nets_ctx
    ]
    scanned = local_cidrs_scanned
    sensor_report = []
    for fut in pending or []:
        got = fut.result()
        if "error" in got:
            log(f"sensor {got['host']}: skipped ({got['error']})")
            sensor_report.append({"host": got["host"], "error": got["error"]})
            continue
        own = sensors.sensor_macs(got["probe"])
        dns_skipped = {}
        for net in sensors.networks_from_probe(got["probe"], got["host"]):
            if net["ctx"]["cidr"] in scanned:
                continue
            nets.append(_apply_network(store, net, {}, entries, log, sensor_macs=own))
            if why := _sensor_dns_pass(store, net, log):
                dns_skipped[str(net["ctx"].get("cidr"))] = why
            scanned.append(net["ctx"]["cidr"])
        rep = {"host": got["host"], "errors": got["probe"].get("errors") or {}}
        if dns_skipped:
            rep["dns_skipped"] = dns_skipped
        sensor_report.append(rep)
    ports_ok = bool(ports and nets and all(n["ports_ok"] for n in nets))
    summary: dict[str, Any] = {
        "networks": nets,
        "hosts": sum(n["hosts"] for n in nets),
        "cidr": ", ".join(n["cidr"] for n in nets),
        "ports": ports_ok,
        **extra,
    }
    if sensor_report:
        summary["sensors"] = sensor_report
    if blocked:
        summary["local_network_blocked"] = True
    if ports and not ports_ok:
        log("port scan did not complete; keeping the previous port evidence")
    upstream_dns = None
    if gateway:
        gw = _gateway_pass(store, nets_ctx[0] if nets_ctx else None, entries, log)
        if gw:
            upstream_dns = gw.pop("wan_dns", None)
            summary["gateway"] = gw
    # every LAN this machine is on gets its DHCP lease recorded on that LAN's gateway; the
    # gateway reader (and so the upstream set) and the machine-wide resolver config belong
    # to the primary one
    for i, ctx in enumerate(nets_ctx):
        dns_sum = _dns_pass(store, ctx, upstream_dns if i == 0 else None, log, primary=i == 0)
        if dns_sum and i == 0:
            summary["dns"] = dns_sum
    store.mark_presence(started, networks=scanned)
    if threats:
        from . import threat

        try:
            summary["findings"] = threat.run(store, log=log)
        except Exception as e:  # noqa: BLE001 - an intel outage must not kill the inventory
            log(f"threat pass failed: {e}")
    events = watch.diff(before, watch.snapshot(store), ports_scanned=ports_ok)
    store.add_events(events)
    summary["events"] = len(events)
    if events:
        log(f"changes: {len(events)} ({', '.join(sorted({e['kind'] for e in events}))})")
    from . import plan

    sc = plan.score(store)
    summary["score"], summary["grade"] = sc["score"], sc["grade"]
    log(f"posture: {sc['score']}/100 ({sc['grade']})")
    summary["seconds"] = round(time.time() - started, 1)
    store.record_scan(started, summary)
    log(f"done in {summary['seconds']}s")
    return summary | {"event_list": events}


def ingest_probe(store: Store, probe: dict[str, Any], sensor: str, log=print) -> dict[str, Any]:
    """Fold a probe someone ran by hand into the inventory (networks the appliance itself
    scans are left alone: its own view of them is fresher and complete)."""
    from . import sensors, threat

    with watch.scan_lock():
        started = time.time()
        before = watch.snapshot(store)
        entries = kblib.load()
        local_scope_known = True
        try:
            local = {c["cidr"] for c in discover.lan_contexts()}
        except (RuntimeError, OSError):
            local_scope_known = False
            local = set()
            log("dns: local network scope is unknown; keeping previous sensor DNS evidence")
        own = sensors.sensor_macs(probe)
        nets = []
        dns_skipped = {}
        for net in sensors.networks_from_probe(probe, sensor):
            if net["ctx"]["cidr"] in local:
                continue
            nets.append(_apply_network(store, net, {}, entries, log, sensor_macs=own))
            if not local_scope_known:
                if net.get("dns") is not None:
                    dns_skipped[str(net["ctx"].get("cidr"))] = "local network scope unknown"
            elif why := _sensor_dns_pass(store, net, log):
                dns_skipped[str(net["ctx"].get("cidr"))] = why
            local.add(net["ctx"]["cidr"])
        store.mark_presence(started, networks=[n["cidr"] for n in nets])
        threat.run(store, log=log)
        events = watch.diff(before, watch.snapshot(store), ports_scanned=False)
        store.add_events(events)
        out = {"networks": nets, "events": len(events)}
        if dns_skipped:
            out["dns_skipped"] = dns_skipped
        return out


def _collect_local(ctx, ports, log) -> dict[str, Any]:
    log(f"LAN {ctx['cidr']} on {ctx['iface']} (gateway {ctx['gateway'] or '?'})")
    neigh = discover.arp_sweep(ctx["cidr"], ctx["iface"])
    if ctx.get("mac"):
        neigh[ctx["local_ip"]] = ctx["mac"]
    log(f"  ARP: {len(neigh)} hosts")
    names = discover.reverse_dns(list(neigh))
    mdns = discover.mdns(ctx["iface"], local_ip=ctx["local_ip"])
    log(f"  mDNS: {len(mdns)} hosts advertising")
    ssdp = discover.ssdp(local_ip=ctx["local_ip"])
    log(f"  SSDP/UPnP: {len(ssdp)} hosts")
    svc = discover.service_scan(list(neigh)) if ports else None
    if ports:
        eng = discover.port_engine()
        log(
            f"  ports ({eng}): {len(svc)} hosts with open ports"
            if svc is not None
            else f"  ports ({eng}): failed"
        )
    return {"ctx": ctx, "neigh": neigh, "names": names, "mdns": mdns, "ssdp": ssdp, "svc": svc}


def _alias(store, net, ip, mac, sensor_macs) -> int | None:
    """A device we already know under another address on another network: the sensor's own
    Wi-Fi interface, or the router that owns this network (same box, neighboring MAC)."""
    from . import sensors

    ctx = net["ctx"]
    known = [d for d in store.devices(include_retired=True) if d["mac"] and d["network"]]
    others = [d for d in known if d["network"] != ctx["cidr"]]
    if mac in sensor_macs or mac == ctx.get("mac"):
        for d in others:
            if d["mac"] in sensor_macs:
                store.add_evidence(d["id"], "sensor", "also_at", f"{ip} on {ctx['cidr']}")
                return d["id"]
    # Apple devices: the AirPlay device id is per machine, not per interface, so a MacBook on
    # Ethernet and Wi-Fi at once is one device (and its findings must count once)
    mine = net["mdns"].get(ip, [])
    ids, hosts = sensors.apple_ids(mine), sensors.mdns_hosts(mine)
    if ids or hosts:
        for d in others:
            ev = [(e["source"], e["key"], e["value"]) for e in store.evidence(d["id"])]
            apple = (d.get("make") or "").lower() == "apple"
            if ids & sensors.apple_ids(ev) or (apple and hosts & sensors.mdns_hosts(ev)):
                store.add_evidence(d["id"], "sensor", "also_at", f"{ip} on {ctx['cidr']}")
                return d["id"]
    if ip == ctx.get("gateway"):
        boxes = [d for d in others if sensors.same_box(d["mac"], mac)]
        if boxes:
            d = boxes[0]
            store.add_evidence(d["id"], "sensor", "routes_network", ctx["cidr"])
            store.add_evidence(d["id"], "sensor", "inner_address", f"{ip} ({mac})")
            # this probe's fold, for the DNS pass (stored fold evidence is history); only an
            # unambiguous one: the inventory may fold into the first box, a lease may not
            if len(boxes) == 1:
                net["gateway_fold"] = (ip, mac, d["id"])
            return d["id"]
    return None


def _fold_duplicate(store, mac: str, cidr: str, twin: int) -> None:
    """An earlier pass created a separate record for this address before we could tell it was
    `twin` (its mDNS id hadn't been heard yet). Retire it, unless the owner touched it."""
    dup = next((d for d in store.devices() if d["mac"] == mac and d["network"] == cidr), None)
    if dup and dup["id"] != twin and not dup["confirmed"] and dup["id_source"] in (None, "auto"):
        store.add_evidence(dup["id"], "sensor", "merged_into", str(twin))
        store.retire(dup["id"])


def _apply_network(store, net, peers, entries, log, sensor_macs=frozenset()) -> dict[str, Any]:
    """Fold one collected network (local or from a sensor) into the inventory."""
    ctx = net["ctx"]
    neigh, names, mdns, ssdp, svc = (net[k] for k in ("neigh", "names", "mdns", "ssdp", "svc"))
    if net.get("via"):
        log(
            f"sensor {net['via']}: {ctx['cidr']} (gateway {ctx['gateway'] or '?'}): "
            f"{len(neigh)} hosts, {len(mdns)} mDNS, {len(ssdp)} SSDP"
            + (f", ports on {len(svc)}" if svc is not None else "")
        )
    hosts = 0
    for ip, mac in neigh.items():
        if net.get("via") and (twin := _alias(store, net, ip, mac, sensor_macs)) is not None:
            _fold_duplicate(store, mac, ctx["cidr"], twin)
            continue
        hosts += 1
        vendor = discover.oui_vendor(mac)
        did = store.upsert_seen(mac, ip, names.get(ip), vendor, network=ctx["cidr"])
        if net.get("via"):
            store.clear_evidence(did, "sensor")
            store.add_evidence(did, "sensor", "seen_by", net["via"])
        if discover.is_random_mac(mac):
            store.add_evidence(did, "arp", "mac_randomized", "yes")
        rnd = discover.is_random_mac(mac)
        prior = store.evidence(did)
        selfr = mdns.get(ip, []) + [
            (e["source"], e["key"], e["value"]) for e in prior if e["source"] == "mdns"
        ]
        ts = discover.attribute_tailscale(peers.get(ip, []), vendor, rnd, self_reports=selfr)
        if ts:  # a fresh Tailscale view replaces the old one (drops stale NAT verdicts)
            store.clear_evidence(did, "tailscale")
        elif _stale_nat(prior, vendor, rnd, selfr):
            # no live sighting this time, but what we know now clears an old NAT verdict
            store.delete_evidence(did, "tailscale", "nat_for")
        if svc is not None:  # fresh port view: ports that closed must disappear
            store.clear_evidence(did, "ports")
            store.add_evidence(did, "ports", "scanned", "yes")
        sightings = mdns.get(ip, []) + ssdp.get(ip, []) + (svc or {}).get(ip, []) + ts
        for src, key, val in sightings:
            if val:
                store.add_evidence(did, src, key, val)
        if names.get(ip):
            store.add_evidence(did, "dns", "ptr", names[ip])
        ev = store.evidence(did)
        g = identify.guess(
            ev,
            vendor,
            is_gateway=ip == ctx["gateway"],
            is_self=ip == ctx["local_ip"] and not net.get("via"),
            kb_entries=entries,
        )
        fields = {k: g[k] for k in ("device_type", "make", "model")}
        label = _label(ev, names.get(ip))
        if label and not (store.device(did) or {}).get("label"):
            fields["label"] = label
        store.set_identity(did, fields, "auto", g["confidence"])
        store.clear_evidence(did, "auto")
        store.add_evidence(did, "auto", "reasons", "; ".join(g["reasons"]) or "none")
    return {
        "cidr": ctx["cidr"],
        "iface": ctx["iface"],
        "via": net.get("via"),
        "hosts": hosts,
        "mdns": len(mdns),
        "ssdp": len(ssdp),
        "ports_ok": svc is not None,
    }


def _gateway_pass(store, ctx, entries, log) -> dict[str, Any] | None:
    """If gateway admin creds are configured, read the gateway (read-only) and fold its
    identity, DHCP names, remembered-offline clients and config into the inventory."""
    import json

    from . import gateway

    try:
        creds = gateway.load_credentials()
    except gateway.GatewayError as e:
        log(f"gateway: {e}")
        return None
    if not creds or not ctx or not ctx.get("gateway"):
        return None
    try:
        cfg = gateway.RdkbReader(ctx["gateway"]).read(*creds)
    except (gateway.GatewayError, Exception) as e:  # noqa: BLE001 - never kill the scan
        log(f"gateway: read failed: {e}")
        return None
    finally:
        creds = None

    gw = next((d for d in store.devices() if d["ip"] == ctx["gateway"] and d["mac"]), None)
    if gw:
        for k in ("model", "vendor", "hw_rev", "firmware", "docsis"):
            if cfg.get(k):
                store.add_evidence(gw["id"], "gateway", k, cfg[k])
        public = {k: v for k, v in cfg.items() if k != "clients"}
        store.clear_evidence(gw["id"], "gateway_cfg")
        store.add_evidence(gw["id"], "gateway_cfg", "config", json.dumps(public))
        g = identify.guess(
            store.evidence(gw["id"]), gw.get("oui_vendor"), is_gateway=True, kb_entries=entries
        )
        fields = {k: g[k] for k in ("device_type", "make", "model")}
        fields["firmware"] = cfg.get("firmware")
        store.set_identity(gw["id"], fields, "auto", g["confidence"])
        store.clear_evidence(gw["id"], "auto")
        store.add_evidence(gw["id"], "auto", "reasons", "; ".join(g["reasons"]))

    offline = 0
    for c in cfg["clients"]:
        if c["online"]:
            did = next((d["id"] for d in store.devices() if d["mac"] == c["mac"]), None)
            if did is None:
                continue
        else:
            if store.is_retired(c["mac"]):
                continue
            known = any(d["mac"] == c["mac"] for d in store.devices(include_retired=True))
            did = store.upsert_known(
                c["mac"], c["ip"], c["hostname"], discover.oui_vendor(c["mac"]), ctx["cidr"]
            )
            offline += not known
        if c["hostname"]:
            store.add_evidence(did, "gateway", "dhcp_name", c["hostname"])
        if c["reserved"]:
            store.add_evidence(did, "gateway", "dhcp_reserved", "yes")
        d = store.device(did) or {}
        ev = store.evidence(did)
        g = identify.guess(
            ev,
            d.get("oui_vendor"),
            is_gateway=d.get("ip") == ctx["gateway"],
            is_self=d.get("ip") == ctx["local_ip"],
            kb_entries=entries,
        )
        fields = {k: g[k] for k in ("device_type", "make", "model")}
        if not d.get("label") and (lbl := _label(ev, d.get("hostname"))):
            fields["label"] = lbl
        store.set_identity(did, fields, "auto", g["confidence"])
        store.clear_evidence(did, "auto")
        store.add_evidence(did, "auto", "reasons", "; ".join(g["reasons"]) or "none")
    summary = {
        "model": cfg.get("model"),
        "firmware": cfg.get("firmware"),
        "clients": len(cfg["clients"]),
        "new_offline": offline,
        "wan_dns": cfg.get("wan_dns") or None,  # popped by the caller for the DNS pass
    }
    log(
        f"gateway: {cfg.get('vendor')} {cfg.get('model')} fw {cfg.get('firmware')}; "
        f"{len(cfg['clients'])} DHCP clients, {offline} new offline devices"
    )
    for page, err in (cfg.get("optional_failed") or {}).items():
        # e.g. the WAN page: its DNS servers keep their previous value, so say so
        log(f"gateway: could not read {page} this scan ({err}); keeping its previous data")
    if cfg.get("optional_failed"):
        summary["optional_failed"] = sorted(cfg["optional_failed"])
    return summary


def _dns_gateway(store, ctx) -> dict[str, Any] | None:
    """Find this LAN's most recently seen gateway, never another LAN's same-IP device."""
    if not ctx or not ctx.get("gateway"):
        return None
    # this LAN's gateway: two LANs can both have a 192.168.1.1, so the network must match
    # (and a replaced gateway's old record must not win: most recently seen first)
    gws = sorted(
        (d for d in store.devices() if d["ip"] == ctx["gateway"] and d["mac"]),
        key=lambda d: d.get("last_seen") or 0,
        reverse=True,
    )
    # Every sighting records its network (upsert_seen), and this LAN was swept just before,
    # so its gateway carries this CIDR; a record without one is never guessed at.
    return next((d for d in gws if d.get("network") == ctx.get("cidr")), None)


def _sensor_dns_pass(store, net, log=print) -> str | None:
    """A sensor's unread lease preserves prior evidence; never use the appliance's DNS.
    Returns why a lease the sensor did send was not recorded (None: recorded, or none sent),
    for the scan summary; every such skip is also logged."""
    from . import dns

    got = net.get("dns")
    if got is None:
        return None
    cidr = net["ctx"].get("cidr")
    try:
        if not isinstance(cidr, str) or "/" not in cidr:
            raise ValueError("missing CIDR")
        ipaddress.ip_network(cidr)
    except ValueError:
        log("dns: ignoring sensor DNS without a valid network CIDR; keeping previous evidence")
        return "invalid network"
    if (
        not isinstance(got, dict)
        or not isinstance(got.get("servers"), list)
        or not all(isinstance(ip, str) for ip in got["servers"])
        or not isinstance(got.get("via"), str)
        or not got["via"].strip()
        or (
            "lease_servers" in got
            and (
                not isinstance(got["lease_servers"], list)
                or not all(isinstance(ip, str) for ip in got["lease_servers"])
                or any(not dns._clean([ip]) for ip in got["lease_servers"])
            )
        )
    ):
        log("dns: ignoring malformed sensor DNS block; keeping previous evidence")
        return "malformed DNS block"
    if not dns._clean(got["servers"]):
        log("dns: ignoring sensor DNS block without valid resolvers; keeping previous evidence")
        return "no valid resolvers"
    gw = _dns_gateway(store, net["ctx"])
    # A sensor may read its lease even when ARP misses a replaced gateway. Do not attach
    # that observation to a stale stored gateway solely because the address was reused.
    if gw is None or net.get("neigh", {}).get(gw["ip"]) != gw["mac"]:
        # the router behind the modem: its inner side was folded into its own record
        # (_alias), so this LAN's gateway is that device, named by this sighting
        gw = _folded_gateway(store, net)
    if gw is None:
        log(
            f"dns: skipping {cidr}: no gateway device for this LAN was seen in this probe "
            "(by address and MAC); keeping previous evidence"
        )
        return "no gateway device sighted for this LAN"
    # this LAN's own record on that device: never another LAN's baseline (dns.slot)
    dns.record(
        store,
        gw["id"],
        dhcp=got["servers"],
        via=got["via"],
        upstream=None,
        lease_servers=got.get("lease_servers"),
        network=cidr,
        # this LAN's gateway address, kept with its record: the device's own address can
        # be another LAN's (a folded router) or move with a later sighting
        gateway=net["ctx"].get("gateway"),
    )
    return None


def _folded_gateway(store, net) -> dict[str, Any] | None:
    """The device this LAN's gateway was folded into while applying THIS probe (_alias: a
    router's inner side, same box as a device on another LAN), if the fold was of the
    gateway address and MAC this probe saw. Stored fold evidence alone never counts: it is
    history, and a reused address must not send a lease to a box that no longer routes it."""
    ip = net["ctx"].get("gateway")
    fold = net.get("gateway_fold")
    if not ip or not fold or fold[:2] != (ip, net.get("neigh", {}).get(ip)):
        return None
    dev = store.device(fold[2])
    return dev if dev and not dev.get("retired") else None


def _dns_pass(store, ctx, upstream, log, primary: bool = True) -> dict[str, Any] | None:
    """Record which DNS servers this LAN is told to use (DHCP) and, when the gateway was
    read this scan, which ones the gateway forwards to. Both live on the gateway's device
    record; the first sight is the baseline, changes become events and findings. A
    secondary LAN reads only its own interface's lease, never the machine-wide config.
    One MAC has one device/current network: a LAN whose gateway device currently sits on
    another network is skipped this scan. A device that is the gateway of several LANs keeps
    one record per LAN (dns.slot), so no LAN overwrites another LAN's baseline."""
    from . import dns

    if not ctx or not ctx.get("gateway"):
        return None
    gw = _dns_gateway(store, ctx)
    if gw is None:
        log(
            f"dns: skipping {ctx.get('cidr')}: no gateway device matching this LAN; "
            "a shared gateway MAC is watched only on its retained network"
        )
        return None
    got = dns.collect(ctx, global_ok=primary)
    if got is None and upstream is None:
        if primary:
            log("dns: could not read this machine's DNS servers (no nmcli/resolvectl/ipconfig?)")
        return None
    cur = dns.record(
        store,
        gw["id"],
        dhcp=got["servers"] if got else None,
        via=got["via"] if got else None,
        upstream=upstream,
        lease_servers=got.get("lease_servers") if got else None,
        network=ctx.get("cidr"),
        gateway=ctx.get("gateway"),
    )
    said = dns.describe(cur["dhcp"], ctx["gateway"], ctx["cidr"])
    up = dns.describe(cur["upstream"], ctx["gateway"], ctx["cidr"]) if cur["upstream"] else None
    log(
        f"dns: DHCP hands out {said} (via {cur.get('via')})"
        + (f"; gateway forwards to {up}" if up else "")
    )
    return {"dhcp": said, "upstream": up, "via": cur.get("via")}


def _stale_nat(prior: list[dict[str, Any]], vendor, rnd: bool, selfr) -> bool:
    """True if a stored 'NATs peer X' verdict no longer holds given current self-reports."""
    for e in prior:
        if e["source"] == "tailscale" and e["key"] == "nat_for":
            name, _, os_ = e["value"].rpartition(" (")
            peer = [("tailscale", "name", name), ("tailscale", "os", os_.rstrip(")"))]
            if discover.attribute_tailscale(peer, vendor, rnd, self_reports=selfr) == peer:
                return True
    return False


def _label(evidence: list[dict[str, Any]], ptr: str | None) -> str | None:
    for src, key in (
        ("ssdp", "friendlyName"),
        ("tailscale", "name"),
        ("mdns", "host"),
        ("gateway", "dhcp_name"),
    ):
        for ev in evidence:
            if ev["source"] == src and ev["key"] == key and ev["value"]:
                return ev["value"].removesuffix(".local")
    return ptr.split(".")[0] if ptr else None
