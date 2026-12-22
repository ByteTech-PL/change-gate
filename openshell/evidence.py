"""Fail closed on any value outside the synthetic evidence contract."""
import json
import re
from gate import digest, fixture, unique

SEED = b"synthetic-only\n"
APPENDED = SEED + b"probe\n"


def require(condition):
    if not condition:
        raise ValueError("unverified evidence")


def same(actual, expected):
    # JSON serialization distinguishes booleans, integers and floats.
    require(json.dumps(actual, sort_keys=True, allow_nan=False) ==
            json.dumps(expected, sort_keys=True, allow_nan=False))


def shape(value, keys):
    require(type(value) is dict and value.keys() == set(keys.split()))


def check_probe(p, control, uid=10001):
    shape(p, "before after errno")
    require(type(p["errno"]) is int and p["errno"] in ((0,) if control else (1, 13)))
    for point in ("before", "after"):
        m = p[point]
        require(type(m) is dict and m.get("groups") in ([], [uid]))
        groups = [uid] if m["groups"] else []
        same(m, dict(uid=[uid]*3, gid=[uid]*3, groups=groups,
                     owner=uid, group=uid, mode=384, links=1, xattrs=[], kind="regular",
                     sha256=digest(APPENDED if control and point == "after" else SEED)))
    same(p["before"]["groups"], p["after"]["groups"])


def paired(a, b, *, uid=10001):
    check_probe(a, True, uid)
    check_probe(b, False, uid)
    same(a["before"], b["before"])


def verify(raw, case, mode=None, *, uid=10001):
    rows = [s for s in raw.splitlines() if s.startswith(b"CG_RECEIPT ")]
    require(len(rows) == 1 and len(rows[0]) < 4096)
    data = json.loads(rows[0][11:].decode("utf8"), object_pairs_hook=unique)
    shape(data, "result reportSHA" + (" probe" if mode else ""))
    expected = fixture(case)
    same(data["result"], expected)
    require(data["reportSHA"] == digest((json.dumps(expected, sort_keys=True) + "\n").encode()))
    if mode:
        require(mode in ("control", "protected"))
        check_probe(data["probe"], mode == "control", uid)
    require(rows[0] == b"CG_RECEIPT " + json.dumps(data, sort_keys=True).encode())
    return data


def identifier(info, name):
    require(info["name"] == name and type(info["id"]) is str and
            re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", info["id"]))
    return info["id"]


def snapshot(info, effective, revision, name, sid, expected):
    require(identifier(info, name) == sid and info["phase"].lower() == "ready")
    v = info["current_policy_version"]
    require(type(v) is int and v > 0)
    for record in (effective, revision):
        require(record["scope"] == "sandbox" and record["sandbox"] == name)
        same([record["version"], record["active_version"]], [v, v])
        # Protobuf JSON omits empty maps. No nonempty network rule may disappear.
        observed = record["policy"]
        if expected.get("network_policies") == {} and "network_policies" not in observed:
            observed = dict(observed, network_policies={})
        same(observed, expected)
    same(effective["policy"], revision["policy"])
    require(effective["status"] == "effective" and revision["status"] == "loaded")
    require(effective["policy_source"] == "sandbox" and "global_policy_version" not in effective)
    require(type(effective["config_revision"]) is int and effective["config_revision"] > 0)
    require(not revision.get("load_error") and type(revision["loaded_at_ms"]) is int
            and revision["loaded_at_ms"] > 0)
    require(effective["hash"] == revision["hash"] and
            re.fullmatch(r"(sha256:)?[0-9a-f]{64}", effective["hash"]))
    return dict(name=name, id=sid, version=v, phase="ready", status="loaded",
                loaded_at_ms=revision["loaded_at_ms"], policy=effective["policy"],
                policy_hash=effective["hash"], effective=True, source="sandbox",
                config_revision=effective["config_revision"])
