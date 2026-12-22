"""Only closed, already sanitized FortiGate lab envelopes. No device client."""
import base64
import json
from fortigate_lab import review_lab
from gate import unique, digest

CASES = ("safe", "risky", "unsupported")
PIN = "5d45b289c3d98ba8103d8275c9cbd1f4c1e17e4e438eab1ec483a5507ed1e3ce"
BATCHES = {1: "a0055f08ea2be1b206aa83d8afca22ec17c63966c16b123745f36e5ed71cb959",
           2: "94322342052203b25a8af59ee0501e04e303f47e9379bdc05e099456c9fe0a3d"}
ADAPTER_SHA = "31e5343f13b7982c28a89a852c842671403a0ff68621ed7f4d5e1e7e9fe8f0c0"


def check(ok):
    if not ok:
        raise ValueError("unverified capture")


def pack(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def read(raw):
    return json.loads(raw.decode("utf8"), object_pairs_hook=unique)


def check_shape(data, case):
    check(type(data) is dict and set(data) == {"schema", "before", "after"})
    check(data["schema"] == "fortigate-lab-v1")
    for pos in ("before", "after"):
        record = data[pos]
        check(type(record) is dict and set(record) == {"policyid", "action", "srcaddr", "dstaddr", "service", "logtraffic"})
        check(type(record["policyid"]) is int and record["policyid"] == 17 and record["action"] == "accept")
        for field, names in (("srcaddr", ("all", "WORKSHOP")), ("dstaddr", ("all", "BUILD")),
                             ("service", ("WEB", "HTTPS", "ALL"))):
            check(record[field] in [[{"name": name}] for name in names])
        check(record["logtraffic"] in ("all", "disable", "utm"))
        if pos == "before":
            check([record[k][0]["name"] for k in ("srcaddr", "dstaddr", "service")] == ["WORKSHOP", "BUILD", "WEB"])
            check(record["logtraffic"] == "all")
        if pos == "after" and case == "unsupported":
            check(record["logtraffic"] == "utm")


def assess(batch):
    check(type(batch) is dict and set(batch) == {"round", "envelopes", "source_sha256"})
    check(batch["source_sha256"] == PIN)
    check(type(batch["round"]) is int and batch["round"] in (1, 2))
    check(digest(pack(batch)) == BATCHES[batch["round"]])
    check(type(batch["envelopes"]) is list and len(batch["envelopes"]) == 3)
    results = []
    for case, item in zip(CASES, batch["envelopes"]):
        check(type(item) is dict and set(item) == {"case", "capture_sha256", "bytes"})
        check(item["case"] == case)
        raw = base64.b64decode(item["bytes"], validate=True)
        check(len(raw) <= 4096 and digest(raw) == item["capture_sha256"])
        check_shape(read(raw), case)
        result = review_lab(raw)
        results.append(dict(case=case, capture_sha256=digest(raw), receipt=result))
    return dict(round=batch["round"], source_sha256=batch["source_sha256"],
                batch_sha256=digest(pack(batch)), results=results)


def ingest(raw):
    check(len(raw) <= 65536 and digest(raw) == PIN)
    data = read(raw)
    check(data["cleanup_verified"] is True and data["rounds"] == 2)
    check(data["verified_disabled_policy_before_each_commit_and_readback"] is True)
    items = data["observations"]
    check(isinstance(items, list) and len(items) == 6)
    batches = []
    for number in (1, 2):
        batch = dict(round=number, source_sha256=digest(raw), envelopes=[])
        for case in CASES:
            matches = [o for o in items if type(o["round"]) is int and o["round"] == number and o["case"] == case]
            check(len(matches) == 1)
            item = matches[0]
            value = item["envelope"]
            payload = value.encode("utf8") if isinstance(value, str) else pack(value)
            check(digest(payload) == item["capture_sha256"])
            check_shape(read(payload), case)
            check(pack(review_lab(payload)) == pack(item["receipt"]))
            batch["envelopes"].append(dict(case=case, capture_sha256=digest(payload),
                                          bytes=base64.b64encode(payload).decode("ascii")))
        assess(batch)
        batches.append(batch)
    return batches
