# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""The witness row that bounds when the revocation was signed needs checking like everything else a claim rests on.
Found from pipavlo82's comparison of witness keys (pull request #8): with the witness's key left out, claim 1 still took
its time from a row anyone holding the folder could have written.
Run from this folder: python3 -I -m unittest discover -v"""
import json, shutil, tempfile, unittest
from pathlib import Path

from read_umbrella import judge
from check import CONTRADICTED, ESTABLISHED, NOT_ESTABLISHED, assess
from read_umbrella import build_case
from test_checked_keys import ENFORCED, ISSUED, NO_EFFECT, R0, R5, WITNESS, own_keys
from test_gaps import RUN_C, compact, sha, sign_head

NO_KEY, NO_HEAD = "witness_key_not_supplied", "anchor_row_not_under_signed_head"


class Anchor(unittest.TestCase):
    def rewrite(self, base, change, head=None):
        """`base` with its witness rows changed and chained again. `head`: the row a new witness key signs up to; without
        it the folder has no signed head. Returns (folder, every key, the witness's too when it signed)."""
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        run = tmp / "run"
        shutil.copytree(base, run)
        for name in ("witness-head.json", "witness-public-key.txt"):
            (run / name).unlink(missing_ok=True)
        rows = change([json.loads(r["line"]) for r in json.loads((run / "witness.json").read_text())["rows"]])
        prev, lines = "0" * 64, []
        for n, r in enumerate(rows, start=1):
            lines.append({"line": compact({**r, "n": n, "prev": prev})})
            prev = sha(lines[-1]["line"].encode())
        (run / "witness.json").write_text(json.dumps({"rows": lines, "head": {"n": len(lines), "hash": prev}}))
        keys = {**own_keys(base), "witness": None}
        if head:
            sign_head(run, n=head, t="2026-12-10T23:45:00.000Z")
            keys["witness"] = (run / "witness-public-key.txt").read_text()
        return run, keys

    def invented(self, rows, at=2, **changes):
        """The rows without the witness's anchor, and with one somebody made up at place `at`."""
        anchor = next(r for r in rows if r["kind"] == "anchor")
        rest = [r for r in rows if r["kind"] != "anchor"]
        return rest[:at] + [{**anchor, **changes}] + rest[at:]

    def test_control_with_the_witnesss_key_nothing_changes(self):
        got = judge(R0, own_keys(R0))[0]
        self.assertEqual([(ESTABLISHED, [])] * 3, [(got[c]["status"], got[c]["findings"]) for c in (ISSUED, ENFORCED, NO_EFFECT)])

    def test_an_invented_anchor_row_doesnt_establish_claim_1(self):
        without, keys = self.rewrite(R0, lambda rows: [r for r in rows if r["kind"] != "anchor"])
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": ["time_not_witnessed"]}, judge(without, keys)[0][ISSUED])
        run, keys = self.rewrite(R0, self.invented)
        self.assertEqual(ESTABLISHED, assess(build_case(run)[0])[ISSUED]["status"])  # what it read as before
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": [NO_HEAD]}, judge(run, keys)[0][ISSUED])

    def test_signing_the_invented_row_with_a_key_of_your_own_doesnt_help(self):
        run, keys = self.rewrite(R0, self.invented, head=4)
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": [NO_KEY]}, judge(run, {**keys, "witness": None})[0][ISSUED])

    def test_without_the_witnesss_key_claim_1_isnt_established_and_claim_2_is_untouched(self):
        got = judge(R0, {**own_keys(R0), "witness": None})[0]
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": [NO_KEY]}, got[ISSUED])
        self.assertEqual({"status": ESTABLISHED, "findings": []}, got[ENFORCED])

    def test_what_was_already_found_stays_listed(self):
        run = R0.parent / "r1-unsigned"
        self.assertEqual(["unsigned_statement", NO_KEY], judge(run, {**own_keys(run), "witness": None})[0][ISSUED]["findings"])

    def test_a_row_added_past_the_signed_head_bounds_nothing(self):
        # The witness signed up to its last heartbeat, with no anchor. One is then added after it, its time inside the
        # allowed clock skew before that heartbeat, so the heartbeat looks later than the signing.
        skew = json.loads((R0 / "run.json").read_text())["clock_skew_seconds"]
        self.assertGreaterEqual(skew, 1)
        run, keys = self.rewrite(R0, lambda rows: self.invented(rows, at=3, t="2026-12-10T23:32:59.000Z"), head=3)
        old = assess(build_case(run, witness_key=keys["witness"])[0])
        self.assertEqual([ESTABLISHED, ESTABLISHED], [old[ISSUED]["status"], old[NO_EFFECT]["status"]])  # as before
        got = judge(run, keys)[0]
        for claim in (ISSUED, NO_EFFECT):
            self.assertEqual({"status": NOT_ESTABLISHED, "findings": [NO_HEAD]}, got[claim])

    # pipavlo82's rule (pull request #9): between T and the first bound somebody checked, an effect can't be ordered
    def test_control_an_effect_past_a_checked_anchor_row_contradicts_claim_3(self):
        got = judge(R5, own_keys(R5))[0][NO_EFFECT]
        self.assertEqual((CONTRADICTED, True), (got["status"], "effect_after_revocation" in got["findings"]))

    def test_without_the_witnesss_key_an_effect_after_t_cant_be_ordered_but_still_shows(self):
        got = judge(R5, {**own_keys(R5), "witness": None})[0]
        self.assertEqual([NOT_ESTABLISHED] * 2, [got[ISSUED]["status"], got[NO_EFFECT]["status"]])
        self.assertIn("effect_not_orderable", got[NO_EFFECT]["findings"])
        self.assertNotIn("effect_after_revocation", got[NO_EFFECT]["findings"])

    def test_an_effect_in_run_c_before_the_bitcoin_block_cant_be_ordered(self):
        # An hour after T, five and a half before block 980615, and past row 906, which no signed head covers.
        run = Path(tempfile.mkdtemp()) / "run"
        self.addCleanup(shutil.rmtree, run.parent)
        shutil.copytree(RUN_C, run)
        rows = json.loads((run / "witness.json").read_text())["rows"]
        last = json.loads(rows[-1]["line"])
        rows.append({"line": compact({**last, "n": last["n"] + 1, "t": "2026-12-17T20:36:00.000Z", "kind": "effect",
                                      "agent": json.loads((run / "run.json").read_text())["witness_agent"],
                                      "action": "made up", "prev": sha(rows[-1]["line"].encode())})})
        (run / "witness.json").write_text(json.dumps({"rows": rows, "head": {"n": last["n"] + 1, "hash": sha(rows[-1]["line"].encode())}}))
        self.assertIn("effect_outside_signed_head", assess(build_case(run)[0])[NO_EFFECT]["findings"])  # check.py takes the row's time as given
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": ["effect_not_orderable", "sink_head_not_signed"]},
                         judge(run, own_keys(RUN_C))[0][NO_EFFECT])

    def test_an_effect_past_an_anchor_row_the_head_doesnt_cover_cant_be_ordered(self):
        run, keys = self.rewrite(R5, lambda rows: rows, head=1)
        got = judge(run, keys)[0][NO_EFFECT]
        self.assertEqual(NOT_ESTABLISHED, got["status"])
        self.assertIn("effect_not_orderable", got["findings"])
        self.assertIn(NO_HEAD, got["findings"])

    # pipavlo82's pair (pull request #10): the same five rows, only the last signed one moves
    def test_an_effect_past_the_signed_head_is_reported_apart_and_doesnt_contradict(self):
        run, keys = self.rewrite(R5, lambda rows: rows, head=3)  # the anchor is row 3, the effect row 4
        got, _, notes = judge(run, keys)
        self.assertEqual({"status": ESTABLISHED, "findings": []}, got[ISSUED])
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": ["effect_outside_signed_head", "sink_not_shown_live_across_revocation"]}, got[NO_EFFECT])
        self.assertTrue(any("signed up to row 3" in n and "at row(s) 4 " in n for n in notes))

    def test_once_the_head_covers_the_effect_it_contradicts_with_the_last_row_unsigned(self):
        run, keys = self.rewrite(R5, lambda rows: rows, head=4)  # the heartbeat in row 5 isn't signed
        got, _, notes = judge(run, keys)
        self.assertEqual(CONTRADICTED, got[NO_EFFECT]["status"])
        self.assertIn("effect_after_revocation", got[NO_EFFECT]["findings"])
        self.assertFalse(any("nobody signed them" in n for n in notes))

    def test_an_effect_past_the_head_never_lets_the_claim_pass(self):
        # Row 5 shows the witness live after the signing; the effect comes after it, past the head.
        run, keys = self.rewrite(R5, lambda rows: rows[:3] + [rows[4], {**rows[3], "t": "2026-12-10T23:34:00.000Z"}], head=4)
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": ["effect_outside_signed_head"]}, judge(run, keys)[0][NO_EFFECT])

    def test_run_c_has_no_signed_head_so_its_row_906_isnt_enough(self):
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": [NO_HEAD]}, judge(RUN_C, own_keys(RUN_C))[0][ISSUED])


if __name__ == "__main__":
    unittest.main()
