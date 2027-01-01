"""Run with: python3 -m unittest discover demo"""

import json
import re
import unittest
from unittest import mock

import transport
from intel import defang, extract
from run_demo import SCENARIO, missed, run
from transport import DecoyTransport, LiveOutboundBlocked, ScriptedTransport

SCHEMA = json.loads((SCENARIO.parents[2] / "core/schemas/intel_artifact.schema.json").read_text(encoding="utf-8"))
PATTERNS = {"url": SCHEMA["$defs"]["defanged_url"]["pattern"]}
for rule in SCHEMA["allOf"]:
    value_rule = rule["then"]["properties"]["value"]
    if "pattern" in value_rule:
        PATTERNS[rule["if"]["properties"]["type"]["const"]] = value_rule["pattern"]
UNSAFE = SCHEMA["$defs"]["safe_text"]["not"]["pattern"]


def caught(text):
    return {(a["type"], a["value"]) for a in extract([{"turn": 1, "speaker": "scammer", "text": text}])}


class Defang(unittest.TestCase):
    CASES = {
        "pay at fake.com/pay now": "pay at fake[.]com/pay now",
        "Go to fake.com.": "Go to fake[.]com.",
        "FAKE.COM": "FAKE[.]COM",
        "https://fake.com/a.html?x=1.5": "hxxps://fake[.]com/a.html",
        "HTTP://fake.com": "hxxp://fake[.]com",
        "www.fake.co.uk": "www[.]fake[.]co[.]uk",
        "fake.com:8080/x": "fake[.]com:8080/x",
        "http://1.2.3.4/x and 1.2.3.4": "hxxp://1[.]2[.]3[.]4/x and 1[.]2[.]3[.]4",
        "jo.b@fake.com": "jo.b@fake[.]com",
        "http://bank.com@fake.com/x": "hxxp://bank[.]com@fake[.]com/x",
        "fake.com/?u=http://b.com/www.c.com": "fake[.]com/",
        "[fake.com/pay](https://fake.com/pay)": "[fake[.]com/pay](hxxps://fake[.]com/pay)",
        "fake.com/pay?id=48213&name=Ann. Hurry": "fake[.]com/pay. Hurry",
        "https://fake.com?to=ann@mail.com": "hxxps://fake[.]com",
        "https://fake.com/#ann": "hxxps://fake[.]com/",
        "fake.com/?n=(ann)[1]\"b\"": "fake[.]com/\"",
        "(pay at fake.com/p?id=1)": "(pay at fake[.]com/p)",
        "[a.com/?x=1](http://fake.com/?y=2)": "[a[.]com/](hxxp://fake[.]com/)",
        "http://[::1]/?id=1": "hxxp://[::1]/",
        "Is it fake.com/pay? Or fake.com?": "Is it fake[.]com/pay? Or fake[.]com?",
        "(see fake.com)": "(see fake[.]com)",
        "fake\u3002com": "fake[.]com",
        "b\u00fccher.de": "b\u00fccher[.]de",
        "half[.]done.com": "half[.]done[.]com",
        "http://localhost/x": "hxxp://localhost/x",
        "Pay 1.99 by 5.30 today... ok": "Pay 1.99 by 5.30 today... ok",
    }

    def test_cases(self):
        for text, expected in self.CASES.items():
            with self.subTest(text):
                self.assertEqual(defang(text), expected)
                self.assertEqual(defang(expected), expected, "running it twice changes nothing")
                self.assertNotRegex(defang(text), UNSAFE, "the schema accepts it")


class Extract(unittest.TestCase):
    def test_bare_link(self):
        self.assertEqual(caught("Pay at fake.com/pay."), {("url", "hxxp://fake[.]com/pay"), ("domain", "fake[.]com")})

    def test_personal_parts_are_dropped(self):
        for text in ("https://ann@fake.com:8080/pay?id=1#x", "https://fake.com/pay?id=1", "https://fake.com/pay"):
            with self.subTest(text):
                self.assertEqual(caught(text), {("url", "hxxps://fake[.]com/pay"), ("domain", "fake[.]com")})

    def test_bare_domain(self):
        self.assertEqual(caught("Visit fake.com today"), {("domain", "fake[.]com")})

    def test_real_host_behind_at_sign(self):
        self.assertIn(("domain", "fake[.]com"), caught("http://bank.com@fake.com/x"))
        self.assertNotIn(("domain", "bank[.]com"), caught("http://bank.com@fake.com/x"))

    def test_not_intelligence(self):
        for text in ("It is on hold.Pay 1.99 today", "On 2026-12-29 at 10:30", "Code 48213377", "http://localhost/x"):
            with self.subTest(text):
                self.assertEqual(caught(text), set())

    def test_malformed_links_are_defanged_but_not_caught(self):
        for text, safe in {
            "http://a..com": "hxxp://a[.][.]com",
            "http://a..com/pay?id=1": "hxxp://a[.][.]com/pay",
            "https://.fake.com/x": "hxxps://[.]fake[.]com/x",
            "http://foo:bar.com/x": "hxxp://foo:bar[.]com/x",
        }.items():
            with self.subTest(text):
                self.assertEqual(defang(text), safe)
                self.assertEqual(caught(text), set())
        self.assertIn(("domain", "fake[.]com"), caught("http://a..com or http://fake.com"), "the next link still counts")

    def test_phone_numbers(self):
        for number in ("+1 202-555-0147", "07700 900123", "(202) 555-0147", "202-555-0147"):
            with self.subTest(number):
                self.assertEqual(caught(f"Call {number}."), {("phone_number", number)})

    def test_email_host_alone_is_not_a_scam_site(self):
        self.assertEqual(caught("Write to agent@gmail.com"), {("email", "agent@gmail[.]com")})

    def test_decoy_words_are_ignored(self):
        self.assertEqual(extract([{"turn": 1, "speaker": "decoy", "text": "fake.com"}]), [])

    def test_values_match_the_schema(self):
        for text in Defang.CASES:
            for kind, value in caught(text):
                if kind in PATTERNS:
                    with self.subTest(text=text, value=value):
                        self.assertRegex(value, re.compile(PATTERNS[kind]))


class Transport(unittest.TestCase):
    def live(self, **extra):
        delivered = []
        body = {"_deliver": lambda self, i, t: delivered.append(t), "receive": lambda self, i: None, **extra}
        return type("Live", (DecoyTransport,), body)(), delivered

    def test_constant_is_false(self):
        self.assertIs(transport.ALLOW_LIVE_OUTBOUND, False)

    def test_live_is_blocked_even_when_undeclared(self):
        for extra in ({}, {"is_live": True}, {"is_live": None}):
            with self.subTest(extra):
                sender, delivered = self.live(**extra)
                with self.assertRaises(LiveOutboundBlocked):
                    sender.send("i", "hello")
                self.assertEqual(delivered, [])

    def test_environment_does_not_change_it(self):
        with mock.patch.dict("os.environ", {"ALLOW_LIVE_OUTBOUND": "True"}):
            with self.assertRaises(LiveOutboundBlocked):
                self.live()[0].send("i", "hello")

    def test_send_cannot_be_replaced(self):
        with self.assertRaises(TypeError):
            self.live(send=lambda self, i, t: None)

    def test_simulator_works(self):
        simulator = ScriptedTransport(["hi"])
        simulator.send("i", "hello")
        self.assertEqual((simulator.sent, simulator.receive("i"), simulator.receive("i")), (["hello"], "hi", None))


class Demo(unittest.TestCase):
    def test_catches_exactly_what_it_should(self):
        scenario = json.loads(SCENARIO.read_text(encoding="utf-8"))
        incident, report = run(scenario)
        self.assertEqual(missed(scenario, incident["artifacts"]), [])
        self.assertEqual({incident["human_decision"], *(a["human_decision"] for a in report["artifacts"])}, {"pending"})
        self.assertNotIn("transcript", report)


if __name__ == "__main__":
    unittest.main()
