"""Small protocol checks independent of the published scores."""

import unittest
from unittest.mock import patch

from audit import oracle, parse
from phase import ensemble, phase, trace
from traces import core, corpus, represent, tokens


class Protocol(unittest.TestCase):
    def test_controls(self):
        cases = list(corpus())
        self.assertEqual(len(cases), 36)
        self.assertEqual(sum(m["native_ring"] for m, _ in cases), 4)
        for m, spans in cases:
            self.assertEqual(oracle("raw", represent(spans, "raw")), m["truth"])
            self.assertLessEqual(tokens(represent(spans, "tail")), 1024)
            if m["fault"] == "lease":
                # Delete the attack but retain revocable evidence and action.
                del spans[m["truth"][0]]["attacks"]
                for kind in ("raw", "compact", "focused"):
                    self.assertFalse(oracle(kind, represent(spans, kind))[2])
        self.assertIsNone(parse('{"root":0,"cycle":[],"resurrection":"true"}'))

    def test_prefix_and_fit_isolation(self):
        runs = list(ensemble())
        reference = phase()
        for r in runs[70:]:
            r["outcome"] = "proved"
        with patch("phase.ensemble", return_value=runs):
            changed = phase()
        self.assertEqual(reference["fit"], changed["fit"])
        for r, new in zip(reference["runs"][70:], changed["runs"][70:]):
            self.assertEqual(r["alarms"], new["alarms"])
            self.assertTrue(all(j < len(r["mana"]) for j in r["alarms"].values()))
            # Compare cropped prefix with the independently parsed prefix.
            if r["links"]:
                doc = trace(r)
                n = int(r["links"][-1]["from"])
                doc["nodes"] = doc["nodes"][:n]
                doc["links"] = [
                    l
                    for l in doc["links"]
                    if max(int(l[k]) for k in ("from", "to")) < n
                ]
                self.assertEqual(core(dict(stream=True, **doc)), r["scores"][:n])
