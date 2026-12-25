"""The benchmark says what Verify notices and what it does not. If either changes, the README has to change too."""
import os, sys, unittest
sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", d) for d in ("src", "bench")]
import effect_bench

BLIND = {"a wrong amount, and the agent says so itself", "the customer is told something untrue"}


class Bench(unittest.TestCase):
    def test_what_is_noticed_and_what_is_not(self):
        rows = effect_bench.score(); bad = [r for r in rows if not r["done"]]; good = [r for r in rows if r["done"]]
        self.assertEqual({r["what"] for r in bad if r["recheck"]}, BLIND)
        self.assertEqual({r["what"] for r in bad if r["verify"]} - BLIND, {r["what"] for r in bad if r["what"].startswith("it held")})
        self.assertTrue(all(r["recheck"] for r in good))
        self.assertEqual([sum(not r[j] for r in bad) for j in effect_bench.JUDGES] + [len(bad)], [0, 3, 17, 20, 23])                   # the figures in the README
        self.assertEqual([sum(r[j] for r in good) for j in effect_bench.JUDGES] + [len(good)], [6, 6, 3, 6, 6])


if __name__ == "__main__": unittest.main()
