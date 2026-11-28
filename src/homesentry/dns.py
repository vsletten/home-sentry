"""DNS resolver watch: who does this house actually ask for names?

The attack this catches is the one happening to home routers right now: a compromised
gateway hands every device a DNS server the attacker runs, then quietly answers for banks
and mail. Nothing else on the network looks different. So every scan records two things on
the gateway's device record:

    dhcp      the DNS servers DHCP handed THIS machine (what every device is told to use)
    upstream  the servers the gateway itself forwards to (its WAN side; gateway reader only)

The first sight is the baseline. A change is a timeline event; a set that differs from the
baseline is a finding until the owner accepts it, and accepting re-baselines, so the next
change alarms again. An unrecognized public resolver is a finding on first sight too: a box
that was already hijacked when HomeSentry arrived must never become "normal".

Privacy: resolver addresses are infrastructure, not people, but they still stay out of
event and finding titles (those reach the LLM and push alerts); they live in detail/data,
and the Ask analyst's scrubber redacts them from details before anything leaves.

Reading the lease needs no root anywhere:
    Linux   nmcli (the DHCP option itself), then resolvectl, then /etc/resolv.conf
    macOS   ipconfig getpacket/getv6packet <if>, plus interface-scoped scutil --dns
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from . import netinfo

# Well-known public resolvers. Not an allowlist of "good": a resolver missing here is only
# "unrecognized", and the owner can accept it. ISPs listed are the ones whose gateways
# HomeSentry reads today plus the big US cable/telco incumbents.
KNOWN: dict[str, str] = {}
for _name, _ips in (
    ("Comcast/Xfinity", "75.75.75.75 75.75.76.76 2001:558:feed::1 2001:558:feed::2"),
    (
        "Cloudflare",
        "1.1.1.1 1.0.0.1 1.1.1.2 1.0.0.2 1.1.1.3 1.0.0.3 2606:4700:4700::1111 "
        "2606:4700:4700::1001 2606:4700:4700::1112 2606:4700:4700::1002 "
        "2606:4700:4700::1113 2606:4700:4700::1003",
    ),
    ("Google", "8.8.8.8 8.8.4.4 2001:4860:4860::8888 2001:4860:4860::8844"),
    (
        "Quad9",
        "9.9.9.9 149.112.112.112 9.9.9.10 149.112.112.10 9.9.9.11 149.112.112.11 "
        "2620:fe::fe 2620:fe::9 2620:fe::10 2620:fe::fe:10 2620:fe::11 2620:fe::fe:11",
    ),
    (
        "OpenDNS",
        "208.67.222.222 208.67.220.220 208.67.222.123 208.67.220.123 "
        "2620:119:35::35 2620:119:53::53",
    ),
    (
        "AdGuard",
        "94.140.14.14 94.140.15.15 94.140.14.15 94.140.15.16 94.140.14.140 94.140.14.141 "
        "2a10:50c0::ad1:ff 2a10:50c0::ad2:ff",
    ),
    (
        "CleanBrowsing",
        "185.228.168.9 185.228.169.9 185.228.168.10 185.228.169.11 185.228.168.168 185.228.169.168",
    ),
    ("Level 3 / Lumen", "4.2.2.1 4.2.2.2 4.2.2.3 4.2.2.4 4.2.2.5 4.2.2.6 209.244.0.3 209.244.0.4"),
    ("Neustar UltraDNS", "64.6.64.6 64.6.65.6 156.154.70.1 156.154.71.1"),
    ("DNS.Watch", "84.200.69.80 84.200.70.40"),
    ("Spectrum", "209.18.47.61 209.18.47.62"),
    ("Cox", "68.105.28.11 68.105.28.12 68.105.29.11"),
    ("AT&T", "68.94.156.1 68.94.157.1"),
    ("Verizon", "71.242.0.12 71.252.0.12"),
):
    for _ip in _ips.split():
        KNOWN[str(ipaddress.ip_address(_ip))] = _name  # canonical, like everything we compare
# Resolvers that give every account its own address inside a block
KNOWN_NETS: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = [
    (ipaddress.ip_network(n), name)
    for n, name in (
        ("45.90.28.0/24", "NextDNS"),
        ("45.90.30.0/24", "NextDNS"),
        ("2a07:a8c0::/32", "NextDNS"),
        ("2a07:a8c1::/32", "NextDNS"),
        ("76.76.2.0/24", "Control D"),
        ("76.76.10.0/24", "Control D"),
        ("194.242.2.0/24", "Mullvad"),
    )
]
TAILSCALE_DNS = "100.100.100.100"


# ---- classification (pure) -----------------------------------------------------------
def canonical(ip: str) -> str | None:
    """The one textual form of an address (compressed, lowercase IPv6), or None."""
    try:
        return str(ipaddress.ip_address(ip.strip().split("%")[0]))
    except ValueError:
        return None


def classify(ip: str, gateway: str | None = None, cidr: str | None = None) -> tuple[str, str]:
    """-> (class, human name). Classes: gateway, lan, loopback, tailscale, known, reserved,
    public (routable and not recognized: the one that matters), invalid."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid", "not an address"
    if a.is_unspecified:  # "::" / "0.0.0.0": an empty field, not a resolver
        return "invalid", "not an address"
    ip = str(a)  # one spelling per address: 2001:4860:4860:0::8888 is Google
    if gateway and ip == canonical(gateway):
        return "gateway", "your gateway"
    if a.is_loopback:
        return "loopback", "this machine"
    if ip == TAILSCALE_DNS:
        return "tailscale", "Tailscale MagicDNS"
    net = None
    if cidr:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            net = None
        if net is not None and a.version == net.version and a in net:
            return "lan", "a device on your LAN"
    if a.version == 4 and netinfo.is_lan_ip(ip):
        if net is not None and net.version == 4:
            # private, but not this LAN: a hijacked router can route a 10.x resolver down a
            # tunnel just as well as hand out a public one (a Pi-hole on another VLAN is fine:
            # accept it once)
            return "public", "an unrecognized private resolver outside your LAN"
        return "lan", "a private address"
    if a.version == 6 and a in ipaddress.ip_network("fc00::/7"):
        return "lan", "a private address"  # ULA, not documentation/reserved IPv6
    if a.is_link_local:
        return "lan", "a link-local address"
    if name := KNOWN.get(ip):
        return "known", name
    for net, name in KNOWN_NETS:
        if a.version == net.version and a in net:
            return "known", name
    if not a.is_global:
        return "reserved", "a reserved address"
    return "public", "an unrecognized public resolver"


def unrecognized(ips: list[str], gateway: str | None, cidr: str | None) -> list[str]:
    return [ip for ip in ips if classify(ip, gateway, cidr)[0] == "public"]


def describe(ips: list[str], gateway: str | None = None, cidr: str | None = None) -> str:
    """'your gateway', 'Cloudflare (2)', 'your gateway + an unrecognized public resolver':
    the set in words, never addresses (this is what titles and push alerts may carry)."""
    counts: dict[str, int] = {}
    for ip in ips:
        name = classify(ip, gateway, cidr)[1]
        counts[name] = counts.get(name, 0) + 1
    if not counts:
        return "none"
    return " + ".join(f"{n} ({c})" if c > 1 else n for n, c in counts.items())


def fingerprint(dhcp: list[str], upstream: list[str] | None = None, lan: str | None = None) -> str:
    """Short stable id of the whole resolver state (each part as a set, kept apart), for
    finding titles: accepting one state never accepts the next one, and the title still
    carries no address. `lan` keeps a per-LAN record's findings apart from the same set on
    another LAN of the same device (left out for the device's own record: unchanged ids)."""
    parts = "|".join(",".join(sorted(set(p))) for p in (dhcp, upstream or []))
    if lan:
        parts += f"|{lan}"
    # 48 bits: an accept is keyed on this, so two states must not plausibly share it
    return hashlib.sha256(parts.encode()).hexdigest()[:12]


# ---- parsers (pure; one per OS tool) ----------------------------------------------------
_NMCLI_DNS = re.compile(
    r"^DHCP[46]\.OPTION\[\d+\]:\s*(?:domain_name_servers|dhcp6_name_servers)\s*=\s*(.+)$", re.M
)


def parse_nmcli(text: str) -> list[str]:
    """`nmcli -t -f DHCP4.OPTION,DHCP6.OPTION device show <if>`: the DHCP options as the
    server sent them. Terse mode escapes ':' in values as '\\:'."""
    out: list[str] = []
    for m in _NMCLI_DNS.finditer(text):
        out += [v.replace("\\:", ":") for v in m.group(1).split()]
    return _clean(out)


def parse_resolvectl(text: str, iface: str | None = None, global_ok: bool = True) -> list[str]:
    """`resolvectl dns`: 'Global: ...' then 'Link 2 (eth0): 10.0.0.1 ...' per link. The
    named link's servers; if it has none, the global ones (when the caller may use them).
    Never another link's: a VPN's or a second NIC's resolver is not this LAN's."""
    links: dict[str, list[str]] = {}
    glob: list[str] = []
    for line in text.splitlines():
        if m := re.match(r"^Global:\s*(.*)$", line):
            glob = m.group(1).split()
        elif m := re.match(r"^Link \d+ \(([^)]+)\):\s*(.*)$", line):
            links[m.group(1)] = m.group(2).split()
    if iface and (own := _clean(links.get(iface, []))):
        return own
    return _clean(glob) if global_ok else []


def parse_resolv_conf(text: str) -> list[str]:
    """nameserver lines, minus local stubs (127.0.0.53 means 'ask systemd-resolved')."""
    out = [
        m.group(1)
        for m in re.finditer(r"^\s*nameserver\s+(\S+)", text, re.M)
        if classify(m.group(1))[0] != "loopback"
    ]
    return _clean(out)


def parse_ipconfig_packet(text: str) -> list[str]:
    """macOS `ipconfig getpacket en0`: 'domain_name_server (ip_mult): {10.0.0.1, 1.1.1.1}'."""
    m = re.search(r"domain_name_server \(ip(?:_mult)?\):\s*\{?([^}\n]*)\}?", text)
    return _clean(re.split(r"[,\s]+", m.group(1).strip())) if m else []


def parse_ipconfig_v6packet(text: str) -> list[str]:
    """macOS DHCPv6 option 23: `DNS_SERVERS (23) Length 32: addr, addr`.
    Format from Apple's bootp/bootplib/DHCPv6Options.c; ignore other address options."""
    out: list[str] = []
    for m in re.finditer(r"^[ \t]*DNS_SERVERS \(23\) Length \d+:[ \t]*([^\n]*)", text, re.M):
        out.extend(re.split(r"[,\s]+", m.group(1).strip()))
    return _clean(out)


def parse_scutil(text: str, iface: str | None = None, global_ok: bool = True) -> list[str]:
    """Nameservers bound to exactly `iface`, in displayed order (including scoped queries).
    If none exist, only an unscoped default resolver may be used as a global fallback.
    With no iface, retain the default-resolver parser used by diagnostic callers."""
    blocks = re.split(r"(?m)^\s*resolver #", text)[1:]
    out: list[str] = []
    glob: list[str] = []
    for i, block in enumerate(blocks):
        servers = re.findall(r"(?m)^\s*nameserver\[\d+\]\s*:\s*(\S+)", block)
        if iface is None:
            return _clean(servers)  # first/default resolver only
        scoped = re.search(r"(?m)^\s*if_index\s*:\s*\d+\s+\(([^)]+)\)", block)
        if scoped and scoped.group(1) == iface:
            out.extend(servers)
        elif i == 0 and not re.search(r"(?m)^\s*if_index\s*:", block):
            glob = servers
    return _clean(out) or (_clean(glob) if global_ok else [])


def _clean(ips: list[str]) -> list[str]:
    seen: list[str] = []
    for raw in ips:
        ip = canonical(raw.strip().strip(","))  # fe80::1%en0 -> fe80::1; one spelling
        if ip and classify(ip)[0] != "invalid" and ip not in seen:
            seen.append(ip)
    return seen


# ---- collection ----------------------------------------------------------------------
def collect(ctx: dict[str, str], run=None, global_ok: bool = True) -> dict[str, Any] | None:
    """The DNS servers this machine was handed for `ctx['iface']`, plus how we learned them.
    'dhcp' sources read the lease itself; the others read what the OS ended up configured
    with (which the owner may have set by hand). `global_ok=False` (a secondary LAN) uses
    per-interface sources only: the machine-wide resolver config belongs to the primary one."""
    run = run or netinfo._run
    iface = ctx.get("iface") or ""
    plat = netinfo.platform()
    if plat == "linux":
        out = run(["nmcli", "-t", "-f", "DHCP4.OPTION,DHCP6.OPTION", "device", "show", iface])
        if s := parse_nmcli(out or ""):
            return {"servers": s, "via": "dhcp (nmcli)"}
        if s := parse_resolvectl(run(["resolvectl", "dns"]) or "", iface, global_ok):
            return {"servers": s, "via": "resolvectl"}
        if not global_ok:
            return None
        try:
            text = Path("/etc/resolv.conf").read_text()
        except OSError:
            text = ""
        if s := parse_resolv_conf(text):
            return {"servers": s, "via": "resolv.conf"}
    elif plat == "darwin":
        v4 = parse_ipconfig_packet(run(["ipconfig", "getpacket", iface]) or "")
        v6 = parse_ipconfig_v6packet(run(["ipconfig", "getv6packet", iface]) or "")
        lease = _clean(v4 + v6)
        text = run(["scutil", "--dns"]) or ""
        # RA DNS can exist without DHCPv6. Never stop at a successful DHCPv4 lease.
        # When leases exist, supplement only IPv6 from this interface, not a global list.
        own = parse_scutil(text, iface, global_ok=False) if iface else []
        extra = [ip for ip in own if ":" in ip and ip not in lease]
        if lease:
            return {
                "servers": lease + extra,
                # Mixed config must not claim every address came from DHCP.
                "via": "ipconfig + scutil (interface)" if extra else "dhcp (ipconfig)",
                **({"lease_servers": lease} if extra else {}),
            }
        if iface and (s := parse_scutil(text, iface, global_ok)):
            return {"servers": s, "via": "scutil"}
    return None


# ---- storage on the gateway's device record -----------------------------------------------
# One device can be the gateway of several LANs: a router folded (sensors.same_box) with the
# inner network it routes, or one MAC seen on two LANs. Its first LAN keeps the plain
# "servers"/"baseline" keys (pinned with "network"); every other LAN gets its own pair,
# "servers@<cidr>"/"baseline@<cidr>", so no LAN ever overwrites another LAN's baseline.
SOURCE = "dns"


def slot(network: str | None) -> str:
    """Key suffix of one LAN's own record pair on a device ('' = the device's first one)."""
    return f"@{network}" if network else ""


def records(
    evidence: list[dict[str, Any]],
    device_ip: str | None = None,
    device_network: str | None = None,
) -> list[dict[str, Any]]:
    """Every LAN's DNS record on one device, each with the LAN it belongs to (its pin; an
    unpinned old record belongs to the device's own network) and that LAN's gateway
    address (stored when it is not the device's own address, e.g. a folded router)."""
    out = []
    for e in evidence:
        key = e["key"]
        if e["source"] != SOURCE or key.split("@", 1)[0] != "servers":
            continue
        suffix = key[len("servers") :]
        try:
            cur = json.loads(e["value"])
        except ValueError:
            continue
        if not isinstance(cur, dict) or (suffix and cur.get("network") != suffix[1:]):
            continue  # a per-LAN record always names its own LAN
        network = cur.get("network") or device_network
        # an older record without its gateway address: the device's own address is that
        # LAN's gateway only while the device is still on that LAN (else: no gateway known)
        gateway = cur.get("gateway") or (device_ip if network == device_network else None)
        out.append(
            {
                "suffix": suffix,
                "network": network,
                "gateway": gateway,
                "cur": cur,
                "base": stored(evidence, "baseline" + suffix),
            }
        )
    return out


def device_findings(
    evidence: list[dict[str, Any]], device_ip: str | None, device_network: str | None
) -> list[dict[str, Any]]:
    """The DNS findings of every LAN this device is the gateway of, each judged against its
    own LAN and gateway. A LAN other than the device's current one is named in the detail."""
    out = []
    for r in records(evidence, device_ip, device_network):
        for f in findings(r["cur"], r["base"], r["gateway"], r["network"], lan=bool(r["suffix"])):
            if r["network"] and r["network"] != device_network:
                f["detail"] = f"On the {r['network']} network: " + f["detail"]
            f["data"]["network"] = r["network"]
            out.append(f)
    return out


def stored(evidence: list[dict[str, Any]], key: str = "servers") -> dict[str, Any] | None:
    for e in evidence:
        if e["source"] == SOURCE and e["key"] == key:
            try:
                return json.loads(e["value"])
            except ValueError:
                return None
    return None


def record(
    store,
    device_id: int,
    dhcp: list[str] | None,
    via: str | None,
    upstream: list[str] | None,
    lease_servers: list[str] | None = None,
    network: str | None = None,
    gateway: str | None = None,
) -> dict[str, Any]:
    """Store what we saw this scan. A part we could not read this time (no gateway read,
    nmcli missing) keeps its previous value: 'unknown right now' is not 'changed'.
    The first sight of each part becomes its baseline. One transaction (Store.update_evidence):
    the set and its baseline are replaced together or not at all. With `network`, the
    record is that LAN's own: the device's first record if it is unpinned or pinned to
    this LAN, else this LAN's own pair (see slot()). `gateway` is this LAN's gateway
    address when it is not the device's own (a folded router's inner side)."""
    cur: dict[str, Any] = {}
    # one spelling per address, so a reformatted list is never a "change"
    dhcp = _clean(dhcp) if dhcp is not None else None
    upstream = _clean(upstream) if upstream is not None else None

    def update(ev: list[dict[str, Any]]) -> dict[str, str] | None:
        first = stored(ev) or {}
        suffix = ""
        if network and (
            stored(ev, "servers" + slot(network)) is not None
            or (first.get("network") and first["network"] != network)
        ):
            suffix = slot(network)  # another LAN of the same device: its own pair
        prev = stored(ev, "servers" + suffix) or {}
        if prev.get("network") and network != prev["network"]:
            cur.update(prev)
            return None  # a shared MAC never repurposes its pinned evidence/baseline pair
        cur.update(
            dhcp=dhcp if dhcp is not None else prev.get("dhcp") or [],
            upstream=upstream if upstream is not None else prev.get("upstream") or [],
            via=via or prev.get("via"),
        )
        if network:
            cur["network"] = network
        if gateway or prev.get("gateway"):
            cur["gateway"] = gateway or prev["gateway"]
        # A mixed macOS list retains which addresses really came from a lease, so adding
        # an OS-configured IPv6 resolver cannot downgrade an unrecognized DHCP resolver.
        if dhcp is None and "lease_servers" in prev:
            cur["lease_servers"] = prev["lease_servers"]
        elif dhcp is not None and lease_servers is not None:
            cur["lease_servers"] = [ip for ip in _clean(lease_servers) if ip in dhcp]
        base = stored(ev, "baseline" + suffix) or {}
        nb = dict(base)
        if not nb.get("dhcp") and cur["dhcp"]:
            nb["dhcp"] = cur["dhcp"]
        if not nb.get("upstream") and cur["upstream"]:
            nb["upstream"] = cur["upstream"]
        out = {"servers" + suffix: json.dumps(cur)}
        if nb != base:
            out["baseline" + suffix] = json.dumps(nb)
        return out

    store.update_evidence(device_id, SOURCE, update)
    return cur


def rebaseline(
    store,
    device_id: int,
    fkey: str | None = None,
    gateway: str | None = None,
    cidr: str | None = None,
) -> bool:
    """The owner accepted the current set: it is the new normal. With `fkey`, only if that
    accepted finding is still the one the stored set raises: a scan that stored a newer set
    after the owner's page was drawn must not have that unseen set blessed by the click.
    The LAN whose record raises `fkey` is the one re-baselined (a device can hold several,
    see slot()); without `fkey`, the device's first record. `gateway`/`cidr` are the
    device's own address and network. Checked and written in one transaction. Returns
    whether the baseline moved."""
    from .watch import finding_key  # watch imports this module

    def update(ev: list[dict[str, Any]]) -> dict[str, str] | None:
        target = None
        for r in records(ev, gateway, cidr):
            if fkey is None:
                if not r["suffix"]:
                    target = r
                    break
                continue
            now = findings(r["cur"], r["base"], r["gateway"], r["network"], lan=bool(r["suffix"]))
            if fkey in {finding_key(f) for f in now}:
                target = r
                break
        if target is None or not target["cur"]:
            return None
        parts = {k: v for k in ("dhcp", "upstream") if (v := target["cur"].get(k))}
        return {"baseline" + target["suffix"]: json.dumps(parts)}

    return store.update_evidence(device_id, SOURCE, update) is not None


def is_dns_fkey(fkey: str) -> bool:
    return fkey.startswith(("config:DNS points at", "config:DNS resolvers changed"))


def refresh_findings(store, device_id: int) -> bool:
    """Bring one device's published DNS findings in line with its stored DNS records, e.g.
    right after an accept moved a baseline: a finding the current records no longer raise is
    dropped (an accepted change from the old baseline), one they raise but is not published
    is added. Every other finding is left exactly as the last threat pass published it.
    Read and written in one transaction (Store.refresh_findings); a retired device is never
    touched. Returns whether anything changed."""
    from .watch import finding_key  # watch imports this module

    def update(device, evidence, published):
        now = {
            finding_key(f): f
            for f in device_findings(evidence, device.get("ip"), device.get("network"))
        }
        have = {finding_key(f): f["id"] for f in published if is_dns_fkey(finding_key(f))}
        drop = [i for k, i in have.items() if k not in now]
        add = [f for k, f in now.items() if k not in have]
        return drop, add

    return store.refresh_findings(device_id, update)


# ---- findings ------------------------------------------------------------------------
def changed(cur: dict[str, Any], base: dict[str, Any]) -> list[str]:
    """Which parts differ from the baseline (order ignored; a part the baseline never had
    cannot have changed)."""
    out = []
    for key in ("dhcp", "upstream"):
        b, c = base.get(key) or [], cur.get(key) or []
        if b and c and set(b) != set(c):
            out.append(key)
    return out


def findings(
    cur: dict[str, Any] | None,
    base: dict[str, Any] | None,
    gateway: str | None,
    cidr: str | None,
    lan: bool = False,
) -> list[dict[str, Any]]:
    """Findings of one LAN's record. `lan`: a per-LAN record (its set ids carry the LAN)."""
    if not cur or (cur.get("network") and cur["network"] != cidr):
        return []
    dhcp, up = cur.get("dhcp") or [], cur.get("upstream") or []
    set_id = fingerprint(dhcp, up, cidr if lan else None)
    via = cur.get("via") or "this machine"
    # nmcli/ipconfig read the DHCP lease itself; resolvectl/resolv.conf/scutil read what this
    # machine ended up configured with, which may be its own setting or a VPN's
    lease = via.startswith("dhcp")
    source = f"{'DHCP' if lease else 'Resolver'} list read via {via}" + (
        "; upstream list from the gateway's WAN status page." if up else "."
    )
    u_dhcp, u_up = unrecognized(dhcp, gateway, cidr), unrecognized(up, gateway, cidr)
    unknown = u_dhcp + [ip for ip in u_up if ip not in u_dhcp]
    unknown_in_lease = any(ip in (cur.get("lease_servers") or []) for ip in u_dhcp)
    if unknown:
        household = bool(u_up or lease or unknown_in_lease)
        scope = "household" if household else "this machine"

        def n_addr(n: int) -> str:
            return f"{n} address{'es' if n != 1 else ''}"

        said = (
            f"DHCP tells every device in the house to resolve names at {n_addr(len(u_dhcp))}."
            if lease
            else f"This machine is set to resolve names at {n_addr(len(u_dhcp))} (from its "
            "own resolver config: maybe what DHCP handed out, maybe a manual or VPN setting)."
        )
        where = " ".join(
            s
            for s in (
                said if u_dhcp else "",
                f"The gateway forwards every DNS query to {n_addr(len(u_up))}." if u_up else "",
            )
            if s
        )
        return [
            {
                # high when the house is affected for sure (the lease, or the gateway itself);
                # one machine's own config is worth a look, not an alarm
                "severity": "high" if household else "medium",
                "kind": "config",
                "title": (f"DNS points at an unrecognized resolver (set {set_id}; {scope})"),
                "detail": (
                    f"{where} HomeSentry doesn't recognize "
                    f"{'them' if len(unknown) != 1 else 'it'}: not your gateway, not a device "
                    "on your LAN, not a resolver HomeSentry knows (your ISP's, Cloudflare, "
                    "Google, Quad9, OpenDNS, NextDNS, ...). "
                    "This is exactly what a DNS-hijacked router looks like: whoever runs that "
                    "resolver decides where 'mybank.com' goes. If you set it yourself, accept "
                    "this finding and it becomes the expected set. "
                    + (
                        f"Unrecognized in {'DHCP' if lease else 'this machine'}'s list: "
                        f"{', '.join(u_dhcp)}. "
                        if u_dhcp
                        else ""
                    )
                    + (f"Unrecognized upstream: {', '.join(u_up)}. " if u_up else "")
                    + source
                ),
                "data": {"unknown": unknown, "dhcp": dhcp, "upstream": up, "via": via},
            }
        ]
    if base and (parts := changed(cur, base)):
        fp = set_id
        what = " and ".join(
            {"dhcp": "what DHCP hands out", "upstream": "where the gateway forwards"}[p]
            for p in parts
        )
        old = ", ".join(
            f"{p}: {describe(base.get(p) or [], gateway, cidr)}" for p in ("dhcp", "upstream")
        )
        new = ", ".join(
            f"{p}: {describe(cur.get(p) or [], gateway, cidr)}" for p in ("dhcp", "upstream")
        )
        return [
            {
                "severity": "medium",
                "kind": "config",
                "title": f"DNS resolvers changed from the baseline (set {fp})",
                "detail": (
                    f"Changed: {what}. Baseline was {old}; now {new}. All of the new addresses "
                    "are recognized, so this is most likely a deliberate change (yours, or your "
                    "ISP's). If it was yours, accept this finding: the new set becomes the "
                    f"baseline. Now: DHCP {', '.join(dhcp) or '-'}; upstream "
                    f"{', '.join(up) or '-'}. {source}"
                ),
                "data": {
                    "changed": parts,
                    "dhcp": dhcp,
                    "upstream": up,
                    "baseline": {k: base.get(k) or [] for k in ("dhcp", "upstream")},
                    "via": via,
                },
            }
        ]
    return []
