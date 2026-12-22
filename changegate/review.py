"""Scoped review of one TCP flow from fresh, restricted FortiOS CMDB reads.

Pure functions. No network, credentials, or device writes. The verdict covers
only the tables listed in TABLES. Everything in NOT_COVERED stays unverified and
is repeated in every answer. This is not a whole-firewall audit.
"""
from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
import hashlib
import json

# name -> (path, required). A failed required read never means "no rows".
TABLES = {
    "policy": ("firewall/policy", True),
    "address": ("firewall/address", True),
    "addrgrp": ("firewall/addrgrp", True),
    "service": ("firewall.service/custom", True),
    "servicegrp": ("firewall.service/group", True),
    "vip": ("firewall/vip", True),
    "central_snat": ("firewall/central-snat-map", True),
    "dos": ("firewall/DoS-policy", True),
    "interface": ("system/interface", True),
    "zone": ("system/zone", True),
    "static_route": ("router/static", False),
    "policy_route": ("router/policy", False),
}
NOT_COVERED = ("effective routing", "local-in", "IPv6", "existing sessions", "other VDOMs")
RULE_ID = 9051
SRC_OBJ, DST_OBJ, SVC_OBJ = "CG-ZBX-AGENT", "CG-ZBX-SERVER", "CG-ZBX-TCP-10051"


class Unknown(Exception):
    """The evidence does not support an answer."""


def need(ok, why):
    if not ok:
        raise Unknown(why)


def sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def snapshot(raw):
    """Accept only complete, successful table reads for the root VDOM."""
    need(type(raw) is dict and set(raw) == set(TABLES), "TABLE_SET")
    out = {}
    for name, (_, required) in TABLES.items():
        item = raw[name]
        good = (type(item) is dict and item.get("http") == 200 and item.get("status") == "success"
                and item.get("vdom") == "root" and type(item.get("rows")) is list)
        need(good or not required, "UNREADABLE:" + name)
        out[name] = item["rows"] if good else None
    ids = [r.get("policyid") for r in out["policy"]]
    need(all(type(i) is int for i in ids) and len(set(ids)) == len(ids), "POLICY_IDS")
    return out


def names(row, key):
    values = row.get(key)
    need(type(values) is list and all(type(v) is dict and type(v.get("name")) is str for v in values),
         "REFERENCE_SHAPE:" + key)
    return [v["name"] for v in values]


def _index(rows):
    return {r["name"]: r for r in rows}


def _networks(snap, name, depth=0):
    need(depth < 6, "GROUP_DEPTH")
    groups, single = _index(snap["addrgrp"]), _index(snap["address"])
    if name in groups:
        g = groups[name]
        need(g.get("exclude", "disable") == "disable", "GROUP_EXCLUDE:" + name)
        return [n for m in names(g, "member") for n in _networks(snap, m, depth + 1)]
    need(name in single and single[name].get("type") == "ipmask", "ADDRESS_TYPE:" + name)
    addr, mask = single[name]["subnet"].split()
    return [IPv4Network(f"{addr}/{mask}", strict=False)]


def _ports(snap, name, depth=0):
    need(depth < 6, "GROUP_DEPTH")
    groups, single = _index(snap["servicegrp"]), _index(snap["service"])
    if name in groups:
        return [p for m in names(groups[name], "member") for p in _ports(snap, m, depth + 1)]
    need(name in single, "SERVICE_MISSING:" + name)
    s = single[name]
    if s.get("protocol") == "IP" and s.get("protocol-number") in (0, 6):
        return [(0, 65535)]
    if s.get("protocol") != "TCP/UDP/UDP-Lite/SCTP":
        return []                       # ICMP and other IP protocols cannot match TCP
    need(s.get("iprange", "0.0.0.0") in ("0.0.0.0", "") and not s.get("fqdn"), "SERVICE_SCOPE:" + name)
    out = []
    for part in s.get("tcp-portrange", "").split():
        target, _, source = part.partition(":")
        need(source in ("", "0-65535", "1-65535"), "SOURCE_PORT:" + name)
        low, _, high = target.partition("-")
        out.append((int(low), int(high or low)))
    return out


def first_match(snap, flow, *, status_override=None):
    """First enabled rule matching the flow, else the implicit deny."""
    src, dst, port = IPv4Address(flow["src"]), IPv4Address(flow["dst"]), flow["port"]
    for pos, row in enumerate(snap["policy"], 1):
        status = (status_override or {}).get(row["policyid"], row.get("status"))
        if status == "disable":
            continue
        need(status == "enable", "STATUS")
        if not all({"any", flow[k]} & set(names(row, f)) for k, f in
                   (("ingress", "srcintf"), ("egress", "dstintf"))):
            continue
        for key in ("srcaddr-negate", "dstaddr-negate", "service-negate"):
            need(row.get(key, "disable") == "disable", "NEGATED_SELECTOR")
        for key in ("internet-service", "internet-service-src"):
            need(row.get(key, "disable") == "disable", "INTERNET_SERVICE")
        need(not row.get("groups") and not row.get("users"), "IDENTITY_RULE")
        hit = (any(src in n for a in names(row, "srcaddr") for n in _networks(snap, a))
               and any(dst in n for a in names(row, "dstaddr") for n in _networks(snap, a))
               and any(lo <= port <= hi for s in names(row, "service") for lo, hi in _ports(snap, s)))
        if hit:
            need(row.get("schedule") == "always", "SCHEDULE")
            return dict(id=row["policyid"], position=pos, action=row["action"], log=row.get("logtraffic"))
    return dict(id=0, position="implicit", action="deny", log=None)


def guard(snap, flow):
    """Conditions that would make the simple forward model wrong for this flow."""
    ports = {r["name"]: r for r in snap["interface"]}
    members = {m.get("interface-name") for z in snap["zone"] for m in z.get("interface", [])}
    for key in ("ingress", "egress"):
        need(flow[key] in ports and ports[flow[key]].get("type") == "physical"
             and ports[flow[key]].get("status") == "up", "INTERFACE:" + flow[key])
        need(flow[key] not in members, "ZONE_MEMBER:" + flow[key])
    need(not snap["vip"], "DESTINATION_NAT_PRESENT")
    need(not snap["central_snat"], "CENTRAL_SNAT_PRESENT")
    need(all(r.get("status") == "disable" for r in snap["dos"]), "DOS_POLICY_PRESENT")
    need(not snap["policy_route"], "POLICY_ROUTE_PRESENT")


def expected(flow, status):
    return dict(
        address={SRC_OBJ: flow["src"] + " 255.255.255.255", DST_OBJ: flow["dst"] + " 255.255.255.255"},
        service={SVC_OBJ: str(flow["port"])},
        policy=dict(policyid=RULE_ID, status=status, action="accept", srcintf=[flow["ingress"]],
                    dstintf=[flow["egress"]], srcaddr=[SRC_OBJ], dstaddr=[DST_OBJ], service=[SVC_OBJ],
                    schedule="always", nat="disable", logtraffic="all"))


def propose(snap, flow):
    guard(snap, flow)
    before = first_match(snap, flow)
    if before["position"] != "implicit":
        return dict(status="EXISTING_ACCEPT" if before["action"] == "accept" else "EXPLICIT_DENY", before=before)
    pending = [r["policyid"] for r in snap["policy"] if r["policyid"] == RULE_ID]
    taken = ({SRC_OBJ, DST_OBJ} & (_index(snap["address"]).keys() | _index(snap["addrgrp"]).keys())
             or {SVC_OBJ} & (_index(snap["service"]).keys() | _index(snap["servicegrp"]).keys()))
    need(not pending and not taken, "NAME_OR_ID_IN_USE")
    return dict(status="PROPOSE", before=before, rule=RULE_ID,
                after_ids=[r["policyid"] for r in snap["policy"]])


def stage_cli(flow):
    e = expected(flow, "disable")
    p = e["policy"]
    lines = ["config firewall address"]
    for name, subnet in e["address"].items():
        lines += [f'edit "{name}"', "set subnet " + subnet, "next"]
    lines += ["end", "config firewall service custom", f'edit "{SVC_OBJ}"',
              "set tcp-portrange " + e["service"][SVC_OBJ], "next", "end",
              "config firewall policy", f"edit {RULE_ID}", 'set name "CG-ZBX-ACTIVE"', "set status disable",
              f'set srcintf "{p["srcintf"][0]}"', f'set dstintf "{p["dstintf"][0]}"',
              f'set srcaddr "{SRC_OBJ}"', f'set dstaddr "{DST_OBJ}"', f'set service "{SVC_OBJ}"',
              'set schedule "always"', "set action accept", "set nat disable", "set logtraffic all", "next", "end"]
    return lines


def enable_cli():
    return ["config firewall policy", f"edit {RULE_ID}", "set status enable", "next", "end"]


def undo_cli():
    return ["config firewall policy", f"delete {RULE_ID}", "end",
            "config firewall service custom", f'delete "{SVC_OBJ}"', "end",
            "config firewall address", f'delete "{SRC_OBJ}"', f'delete "{DST_OBJ}"', "end"]


def differences(baseline, snap, flow, status):
    """Every difference between the plan and what is actually on the device."""
    want, out = expected(flow, status), []
    ids = [r["policyid"] for r in snap["policy"]]
    order = [r["policyid"] for r in baseline["policy"]]
    if ids != order + [RULE_ID]:
        out.append(f"policy order is {ids}, expected {order + [RULE_ID]}")
    row = next((r for r in snap["policy"] if r["policyid"] == RULE_ID), None)
    if row:
        for key, value in want["policy"].items():
            real = names(row, key) if type(value) is list else row.get(key)
            if real != value:
                out.append(f"policy {RULE_ID} {key} is {real}, expected {value}")
        for key in ("srcaddr-negate", "dstaddr-negate", "service-negate", "internet-service", "ippool"):
            if row.get(key, "disable") != "disable":
                out.append(f"policy {RULE_ID} {key} is {row[key]}")
    address, service = _index(snap["address"]), _index(snap["service"])
    for name, subnet in want["address"].items():
        real = address.get(name, {})
        if (real.get("type"), real.get("subnet")) != ("ipmask", subnet):
            out.append(f"{name} is {real.get('subnet')}, expected {subnet}")
    for name, port in want["service"].items():
        real = service.get(name, {})
        got = (real.get("tcp-portrange"), real.get("udp-portrange", ""), real.get("protocol"))
        if got != (port, "", "TCP/UDP/UDP-Lite/SCTP"):
            out.append(f"{name} is tcp {got[0]!r} udp {got[1]!r}, expected tcp {port!r} only")
    owned = {"policy": {RULE_ID}, "address": {SRC_OBJ, DST_OBJ}, "service": {SVC_OBJ}}
    for table in TABLES:
        key = "policyid" if table == "policy" else "name"
        def others(source):
            rows = source[table]
            return None if rows is None else [r for r in rows if r.get(key) not in owned.get(table, ())]
        if sha(others(snap)) != sha(others(baseline)):
            out.append(f"unplanned change in {table}")
    return out


def review_stage(baseline, snap, flow):
    guard(snap, flow)
    found = differences(baseline, snap, flow, "disable")
    if found:
        return dict(verdict="BLOCK", differences=found)
    now = first_match(snap, flow)
    then = first_match(snap, flow, status_override={RULE_ID: "enable"})
    need(now["position"] == "implicit" and then["id"] == RULE_ID and then["action"] == "accept", "NO_EXACT_EFFECT")
    return dict(verdict="APPROVE", now=now, after_enable=then)


def review_active(baseline, snap, flow):
    guard(snap, flow)
    found = differences(baseline, snap, flow, "enable")
    if found:
        return dict(verdict="BLOCK", differences=found)
    now = first_match(snap, flow)
    need(now["id"] == RULE_ID and now["action"] == "accept", "NO_EXACT_EFFECT")
    return dict(verdict="CONFIG_VERIFIED", now=now)
