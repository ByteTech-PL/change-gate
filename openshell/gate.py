"""A closed synthetic catalog. No FortiOS input or device operations."""
import hashlib
import json
from pathlib import Path

BASE = dict(id=17, action="accept", src="WORKSHOP", dst="BUILD", service="WEB", log="all")
VALUES = dict(id=[17], action=["accept"], src=["WORKSHOP", "ALL"],
              dst=["BUILD", "ALL"], service=["WEB", "HTTPS", "ALL"], log=["all", "off"])
ROOT = Path(__file__).parent
CASES = ("safe", "risky", "unknown")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def valid(rule):
    return (type(rule) is dict and rule.keys() == VALUES.keys()
            and all(type(rule[k]) is type(v[0]) and rule[k] in v for k, v in VALUES.items()))


def review(raw):
    result = dict(schema=1, sha256=digest(raw), verdict="UNSUPPORTED", rules=["CG000"])
    if len(raw) > 4096:
        return result
    try:
        pair = json.loads(raw.decode("utf8"), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        return result
    if (type(pair) is not dict or pair.keys() != {"before", "after"}
            or not all(map(valid, pair.values())) or pair["before"] != BASE):
        return result
    after = pair["after"]
    flags = [code for code, field in [("CG101", "src"), ("CG102", "dst"), ("CG103", "service")]
             if after[field] == "ALL"]
    if after["log"] == "off":
        flags.append("CG104")
    if flags:
        result.update(verdict="BLOCK", rules=flags)
    elif after["service"] == "HTTPS":
        result.update(verdict="PASS", rules=["CG001"])
    return result


def fixture(case):
    if case not in CASES:
        raise ValueError("unknown fixture")
    return review((ROOT / "fixtures" / (case + ".json")).read_bytes())
