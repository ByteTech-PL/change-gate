"""Synthetic tables only. These tests are not evidence of a device read."""
import copy
import unittest

from changegate import review as r

FLOW = dict(src="192.0.2.7", dst="198.51.100.17", port=10051, ingress="port2", egress="port3")


def ref(*values):
    return [{"name": v} for v in values]


def base():
    rows = {k: [] for k in r.TABLES}
    rows["address"] = [{"name": "all", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"}]
    rows["service"] = [{"name": "ALL", "protocol": "IP", "protocol-number": 0},
                       {"name": "PING", "protocol": "ICMP"}]
    rows["interface"] = [{"name": p, "type": "physical", "status": "up"} for p in ("port1", "port2", "port3")]
    return rows


def read(rows):
    return r.snapshot({k: dict(http=200, status="success", vdom="root", rows=copy.deepcopy(v))
                       for k, v in rows.items()})


def rule(i, action="accept", status="enable", src="all", dst="all", service="ALL"):
    return {"policyid": i, "status": status, "action": action, "srcintf": ref("port2"), "dstintf": ref("port3"),
            "srcaddr": ref(src), "dstaddr": ref(dst), "service": ref(service), "schedule": "always",
            "nat": "disable", "logtraffic": "all"}


def staged(rows, status="disable"):
    rows = copy.deepcopy(rows)
    rows["address"] += [{"name": r.SRC_OBJ, "type": "ipmask", "subnet": FLOW["src"] + " 255.255.255.255"},
                        {"name": r.DST_OBJ, "type": "ipmask", "subnet": FLOW["dst"] + " 255.255.255.255"}]
    rows["service"].append({"name": r.SVC_OBJ, "protocol": "TCP/UDP/UDP-Lite/SCTP",
                            "tcp-portrange": "10051", "udp-portrange": ""})
    rows["policy"].append(rule(r.RULE_ID, status=status, src=r.SRC_OBJ, dst=r.DST_OBJ, service=r.SVC_OBJ))
    return rows


class ScopedReview(unittest.TestCase):
    def test_full_sequence(self):
        b = base()
        self.assertEqual(r.propose(read(b), FLOW)["status"], "PROPOSE")
        self.assertEqual(r.review_stage(read(b), read(staged(b)), FLOW)["verdict"], "APPROVE")
        self.assertEqual(r.first_match(read(staged(b)), FLOW)["position"], "implicit")
        self.assertEqual(r.review_active(read(b), read(staged(b, "enable")), FLOW)["verdict"], "CONFIG_VERIFIED")

    def test_existing_and_explicit_rules_stop_a_new_rule(self):
        for action, wanted in (("accept", "EXISTING_ACCEPT"), ("deny", "EXPLICIT_DENY")):
            b = base()
            b["policy"] = [rule(5, action)]
            self.assertEqual(r.propose(read(b), FLOW)["status"], wanted)

    def test_disabled_rule_and_other_protocol_do_not_match(self):
        b = base()
        b["policy"] = [rule(5, status="disable"), rule(6, service="PING")]
        self.assertEqual(r.propose(read(b), FLOW)["status"], "PROPOSE")

    def test_stage_differences_block(self):
        b = base()
        def wide(x): x["address"][-1]["subnet"] = "198.51.100.0 255.255.255.0"
        def port(x): x["service"][-1]["tcp-portrange"] = "10050-10051"
        def udp(x): x["service"][-1]["udp-portrange"] = "10051"
        def active(x): x["policy"][-1]["status"] = "enable"
        def nat(x): x["policy"][-1]["nat"] = "enable"
        def order(x): x["policy"].append(rule(77, status="disable"))
        def drift(x): x["address"][0]["subnet"] = "10.0.0.0 255.0.0.0"
        def missing(x): x["policy"].pop()
        for change in (wide, port, udp, active, nat, order, drift, missing):
            x = staged(b)
            change(x)
            out = r.review_stage(read(b), read(x), FLOW)
            self.assertEqual(out["verdict"], "BLOCK", change.__name__)
            self.assertTrue(out["differences"])

    def test_not_enabled_is_not_verified(self):
        b = base()
        self.assertEqual(r.review_active(read(b), read(staged(b)), FLOW)["verdict"], "BLOCK")

    def test_failed_or_partial_reads_are_unknown(self):
        good = {k: dict(http=200, status="success", vdom="root", rows=v) for k, v in base().items()}
        for bad in (dict(http=403, status="error", vdom="root", rows=None),
                    dict(http=200, status="success", vdom="other", rows=[]),
                    dict(http=200, status="success", vdom="root", rows=None)):
            with self.assertRaises(r.Unknown):
                r.snapshot({**good, "vip": bad})
        with self.assertRaises(r.Unknown):
            r.snapshot({k: v for k, v in good.items() if k != "policy"})
        self.assertIsNone(r.snapshot({**good, "static_route": dict(http=403)})["static_route"])

    def test_translation_or_unmodeled_objects_are_unknown(self):
        for table, row in (("vip", {"name": "v"}), ("central_snat", {"policyid": 1}),
                           ("dos", {"policyid": 1, "status": "enable"}), ("policy_route", {"seq-num": 1})):
            b = base()
            b[table] = [row]
            with self.assertRaises(r.Unknown):
                r.propose(read(b), FLOW)
        b = base()
        b["address"].append({"name": "F", "type": "fqdn"})
        b["policy"] = [rule(5, dst="F")]
        with self.assertRaises(r.Unknown):
            r.propose(read(b), FLOW)

    def test_commands_are_disabled_and_single_purpose(self):
        text = "\n".join(r.stage_cli(FLOW))
        self.assertIn("set status disable", text)
        self.assertNotIn("set status enable", text)
        self.assertEqual(r.enable_cli(), ["config firewall policy", "edit 9051", "set status enable", "next", "end"])


if __name__ == "__main__":
    unittest.main()
