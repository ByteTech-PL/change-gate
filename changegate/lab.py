"""A small simulated firewall. It holds the same 12 tables the reviewer reads.

The operator changes it by pasting FortiOS-style CLI. The reviewer only calls
read(). Nothing here talks to a real device.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shlex

from . import review as r

# RFC 5737 documentation addresses.
FLOW = dict(src="192.0.2.7", dst="198.51.100.17", port=10051, ingress="port2", egress="port3")

SECTIONS = {"firewall address": ("address", "name"),
            "firewall service custom": ("service", "name"),
            "firewall policy": ("policy", "policyid")}
LISTS = {"srcintf", "dstintf", "srcaddr", "dstaddr", "service"}
NEW = {"address": {"type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"},
       "service": {"protocol": "TCP/UDP/UDP-Lite/SCTP", "tcp-portrange": "", "udp-portrange": ""},
       "policy": {"status": "enable", "action": "deny", "srcintf": [], "dstintf": [], "srcaddr": [],
                  "dstaddr": [], "service": [], "schedule": "", "nat": "disable", "logtraffic": "utm"}}


def baseline():
    rows = {name: [] for name in r.TABLES}
    rows["address"] = [{"name": "all", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"}]
    rows["service"] = [{"name": "ALL", "protocol": "IP", "protocol-number": 0},
                       {"name": "HTTPS", "protocol": "TCP/UDP/UDP-Lite/SCTP",
                        "tcp-portrange": "443", "udp-portrange": ""}]
    rows["interface"] = [{"name": p, "type": "physical", "status": "up"} for p in ("port1", "port2", "port3")]
    return rows


def apply(rows, lines):
    """Apply a pasted block. Returns new tables, or raises and changes nothing."""
    rows, table, key, row = copy.deepcopy(rows), None, None, None
    for number, line in enumerate(lines, 1):
        words = shlex.split(line)
        if not words:
            continue
        verb, args = words[0], words[1:]
        try:
            if verb == "config" and table is None:
                table, key = SECTIONS[" ".join(args)]
            elif verb == "edit" and table and row is None:
                name = int(args[0]) if key == "policyid" else args[0]
                row = next((x for x in rows[table] if x[key] == name), None)
                if row is None:
                    row = {key: name, **copy.deepcopy(NEW[table])}
                    rows[table].append(row)
            elif verb == "set" and row is not None:
                field, values = args[0], args[1:]
                if not values:
                    raise ValueError
                row[field] = ([{"name": v} for v in values] if table == "policy" and field in LISTS
                              else " ".join(values))
            elif verb == "delete" and table and row is None:
                name = int(args[0]) if key == "policyid" else args[0]
                if not any(x[key] == name for x in rows[table]):
                    raise ValueError
                rows[table] = [x for x in rows[table] if x[key] != name]
            elif verb == "next" and row is not None:
                row = None
            elif verb == "end" and table and row is None:
                table = key = None
            else:
                raise ValueError
        except (KeyError, IndexError, ValueError):
            raise ValueError(f"line {number} not accepted: {line}") from None
    if table is not None:
        raise ValueError("the block does not finish with end")
    return rows


def wrong_stage():
    """The planted mistake from the live run: a whole subnet instead of one server."""
    host = f"set subnet {FLOW['dst']} 255.255.255.255"
    return [line.replace(host, "set subnet 198.51.100.0 255.255.255.0") for line in r.stage_cli(FLOW)]


PRESETS = {
    "stage-wrong": wrong_stage,
    "fix": lambda: ["config firewall address", f'edit "{r.DST_OBJ}"',
                    f"set subnet {FLOW['dst']} 255.255.255.255", "next", "end"],
    "stage": lambda: r.stage_cli(FLOW),
    "enable": r.enable_cli,
    "undo": r.undo_cli,
    # An unrelated-looking rule that already allows the flow.
    "existing": lambda: ["config firewall policy", "edit 7", "set srcintf port2", "set dstintf port3",
                         "set srcaddr all", "set dstaddr all", "set service ALL", "set schedule always",
                         "set action accept", "next", "end"],
}


class Lab:
    """Tables kept in one JSON file, so the operator and reviewer can be separate processes."""

    def __init__(self, path):
        self.path = Path(path)

    def rows(self):
        return json.loads(self.path.read_text(encoding="utf8"))

    def save(self, rows):
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(rows, indent=1), encoding="utf8")
        os.replace(temporary, self.path)

    def reset(self):
        self.save(baseline())

    def paste(self, lines):
        self.save(apply(self.rows(), lines))

    def read(self):
        rows = self.rows()
        return dict(at=datetime.now(timezone.utc).strftime("%H:%M:%S"),
                    tables={k: dict(http=200, status="success", vdom="root", rows=v) for k, v in rows.items()})
