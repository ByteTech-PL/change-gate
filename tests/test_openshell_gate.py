import json
import sys
import unittest
from pathlib import Path
from itertools import product
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "openshell"))
from gate import BASE, VALUES, digest, fixture, review
from evidence import verify


def encoded(after, before=BASE):
    return json.dumps(dict(before=before, after=after)).encode()


class Gate(unittest.TestCase):
    def test_cases(self):
        for case, verdict, ids in [
            ("safe", "PASS", ["CG001"]),
            ("risky", "BLOCK", ["CG101", "CG102", "CG103", "CG104"]),
            ("unknown", "UNSUPPORTED", ["CG000"])
        ]:
            result = fixture(case)
            self.assertEqual((result["verdict"], result["rules"]), (verdict, ids))
            self.assertEqual(result, fixture(case))
        self.assertEqual(fixture("safe")["sha256"],
                         "ef18d5b0633107bc31f594651745147c75786f432b623385e0038a66979d8e64")

    def test_matrix(self):
        for values in product(*VALUES.values()):
            after = dict(zip(VALUES, values))
            expected = ("UNSUPPORTED" if after == BASE else
                        "PASS" if after == dict(BASE, service="HTTPS") else "BLOCK")
            self.assertEqual(review(encoded(after))["verdict"], expected)

    def test_invalid(self):
        good = encoded(dict(BASE, service="HTTPS"))
        for raw in [b"\xff", b"[]", b"{}", b"null", good + good, good + b" " * 4096,
                    good.replace(b'"before"', b'"before":null,"before"'),
                    good.replace(b'"id"', br'"i\u0064":17,"id"'),
                    good.replace(b'"id": 17,', b''), good.replace(b'17', b'17.0'),
                    good.replace(b'17', b'true'), good.replace(b'17', b'NaN'),
                    good.replace(b'HTTPS', b'https'), good.replace(b'HTTPS', b'HTTPS '),
                    encoded(dict(BASE, extra=True)), encoded(BASE, dict(BASE, log="off")),
                    encoded(dict(BASE, src=["ALL"])), encoded(dict(BASE, service="ANY"))]:
            self.assertEqual(review(raw)["verdict"], "UNSUPPORTED", raw[:80])

    def test_receipt(self):
        result = fixture("safe")
        sha = digest((json.dumps(result, sort_keys=True) + "\n").encode())
        raw = b"CG_RECEIPT " + json.dumps(dict(result=result, reportSHA=sha), sort_keys=True).encode()
        self.assertEqual(verify(raw, "safe", False)["result"], result)
        for bad in [b"", raw + b"\n" + raw, raw.replace(b"PASS", b"BLOCK"),
                    raw.replace(sha.encode(), b"fake")]:
            with self.assertRaises(ValueError):
                verify(bad, "safe", False)
        with self.assertRaises(ValueError):
            verify(raw, "risky", False)
