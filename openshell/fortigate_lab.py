"""Offline bridge for explicitly sanitized synthetic FortiGate lab records."""

import json
import sys

from gate import BASE, review, unique

SCHEMA = "fortigate-lab-v1"
LIMIT = 4096
FIELDS = {"policyid", "action", "srcaddr", "dstaddr", "service", "logtraffic"}
ALIASES = {
    "srcaddr": {"WORKSHOP": "WORKSHOP", "all": "ALL"},
    "dstaddr": {"BUILD": "BUILD", "all": "ALL"},
    "service": {"WEB": "WEB", "HTTPS": "HTTPS", "ALL": "ALL"},
}


def unsupported():
    return {"schema": SCHEMA, "verdict": "UNSUPPORTED", "rules": ["CG000"],
            "sha256": None}


def member(rule, key):
    values = rule[key]
    if type(values) is not list or len(values) != 1:
        raise ValueError
    value = values[0]
    if type(value) is not dict or value.keys() != {"name"}:
        raise ValueError
    name = value["name"]
    if type(name) is not str or name not in ALIASES[key]:
        raise ValueError
    return ALIASES[key][name]


def normalize(rule):
    if type(rule) is not dict or rule.keys() != FIELDS:
        raise ValueError
    if type(rule["policyid"]) is not int or rule["policyid"] != 17:
        raise ValueError
    if rule["action"] != "accept" or rule["logtraffic"] not in ("all", "disable"):
        raise ValueError
    return {"id": 17, "action": "accept", "src": member(rule, "srcaddr"),
            "dst": member(rule, "dstaddr"), "service": member(rule, "service"),
            "log": "all" if rule["logtraffic"] == "all" else "off"}


def review_lab(raw):
    if len(raw) > LIMIT:
        return unsupported()
    try:
        pair = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        if (type(pair) is not dict or pair.keys() != {"schema", "before", "after"}
                or pair["schema"] != SCHEMA):
            raise ValueError
        normalized = {key: normalize(pair[key]) for key in ("before", "after")}
        if normalized["before"] != BASE:
            raise ValueError
    except (ValueError, RecursionError):
        return unsupported()

    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("ascii")
    result = review(canonical)
    if result["verdict"] == "UNSUPPORTED":
        return unsupported()
    return {**result, "schema": SCHEMA}


if __name__ == "__main__":
    result = review_lab(sys.stdin.buffer.read(LIMIT + 1))
    print(json.dumps(result, sort_keys=True))
    sys.exit(0 if result["verdict"] == "PASS" else 1)
