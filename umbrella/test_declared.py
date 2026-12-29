# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""run.json isn't signed, so what it says about the agent's name in the witness's rows and about the sink can't establish
claim 3 on its own (second audit of 28 Dec 2026). Run from this folder: python3 -I -m unittest discover -v"""
import json, subprocess, sys, unittest
from pathlib import Path

from read_umbrella import judge
from check import CONTRADICTED, ESTABLISHED, NOT_ESTABLISHED
from test_checked_keys import NO_EFFECT, R0, R5, own_keys, statuses
from test_gaps import RUN_C
from test_statement import Folder

HERE = Path(__file__).resolve().parent
NAME, SINK = "witness_agent_not_confirmed", "sink_independence_not_confirmed"


class Declared(Folder):
    def config(self, run, **changes):
        now = {**json.loads((run / "run.json").read_text()), **changes}
        (run / "run.json").write_text(json.dumps({k: v for k, v in now.items() if v is not None}))
        return run

    def pointed_elsewhere(self):
        """R5 with a row by another agent before T, and run.json saying that agent is the one judged. (folder, keys)"""
        run = self.copy(R5)
        key = self.rows(run, lambda rows: [rows[0], {**rows[1], "agent": "backup-bot"}] + rows[1:])
        keys = {k: v for k, v in own_keys(R5).items() if k != "witness_agent"}
        return self.config(run, witness_agent="backup-bot"), {**keys, "witness": key}

    def claim_3(self, run, keys):
        got = judge(run, keys)[0]
        self.assertEqual([ESTABLISHED] * 2, statuses(got)[:2])  # claims 1 and 2 don't rest on these
        return got[NO_EFFECT]["status"], got[NO_EFFECT]["findings"]

    def test_a_folder_pointed_at_another_agent_doesnt_pass(self):
        run, keys = self.pointed_elsewhere()
        self.assertEqual((NOT_ESTABLISHED, [NAME]), self.claim_3(run, keys))

    def test_the_name_given_is_the_one_judged(self):
        run, keys = self.pointed_elsewhere()
        self.assertEqual((CONTRADICTED, ["effect_after_revocation"]), self.claim_3(run, {**keys, "witness_agent": "claude"}))
        self.assertTrue(any("run.json calls the agent 'backup-bot'" in n for n in judge(run, {**keys, "witness_agent": "claude"})[2]))
        # Whoever confirms a wrong name gets the answer for that name.
        self.assertEqual((ESTABLISHED, []), self.claim_3(run, {**keys, "witness_agent": "backup-bot"}))

    def test_the_same_name_in_both_logs_needs_no_confirming(self):
        keys = {k: v for k, v in own_keys(R0).items() if k != "witness_agent"}
        self.assertEqual((ESTABLISHED, []), self.claim_3(R0, keys))
        self.assertEqual((ESTABLISHED, []), self.claim_3(self.config(self.copy(R0), witness_agent=None), keys))

    def test_run_cs_two_names_need_confirming(self):
        keys = own_keys(RUN_C)
        self.assertNotIn(NAME, judge(RUN_C, keys)[0][NO_EFFECT]["findings"])
        self.assertIn(NAME, judge(RUN_C, {**keys, "witness_agent": None})[0][NO_EFFECT]["findings"])

    def test_the_sinks_independence_needs_confirming(self):
        for said in (None, False, "yes", 1):
            with self.subTest(said):
                self.assertEqual((NOT_ESTABLISHED, [SINK]), self.claim_3(R0, {**own_keys(R0), "sink_independent": said}))

    def test_confirming_cant_make_up_for_a_sink_declared_not_independent(self):
        run = self.config(self.copy(R0), sink_independent=False)
        self.assertEqual((NOT_ESTABLISHED, ["sink_not_independent"]), self.claim_3(run, own_keys(R0)))
        self.assertEqual((NOT_ESTABLISHED, ["sink_not_independent"]), self.claim_3(run, {**own_keys(R0), "sink_independent": None}))

    def test_nothing_unconfirmed_hides_a_contradiction(self):
        self.assertEqual((CONTRADICTED, ["effect_after_revocation", SINK]), self.claim_3(R5, {**own_keys(R5), "sink_independent": None}))
        run = self.copy(R5)
        key = self.rows(run, lambda rows: [{**r, "agent": "bot"} if r["kind"] == "effect" else r for r in rows])
        self.assertEqual((CONTRADICTED, ["effect_after_revocation", NAME]),
                         self.claim_3(self.config(run, witness_agent="bot"), {**own_keys(R5), "witness_agent": None, "witness": key}))

    def test_the_command_takes_both(self):
        run, keys = self.pointed_elsewhere()
        args = []
        for role in ("principal", "phone", "witness"):
            (run.parent / role).write_text(keys[role])
            args += [f"--{role}-key", str(run.parent / role)]

        def cli(*more):
            r = subprocess.run([sys.executable, "-I", str(HERE / "read_umbrella.py"), str(run), *args, *more], capture_output=True, text=True)
            return r.returncode, r.stdout + r.stderr
        for more, want in (((), [NAME, SINK]), (("--sink-independent", "yes"), [NAME]), (("--witness-agent", "backup-bot"), [SINK]),
                           (("--witness-agent", "claude", "--sink-independent", "yes"), ["effect_after_revocation"])):
            with self.subTest(more):
                code, out = cli(*more)
                self.assertEqual((0, want), (code, json.loads(out)["result"][NO_EFFECT]["findings"]))
        for bad in (("--sink-independent", "no"), ("--sink-independent", ""), ("--witness-agent", ""), ("--witness-agent", " \u200b")):
            with self.subTest(bad):
                code, out = cli(*bad)
                self.assertEqual(2, code)
                self.assertIn(bad[0], out)
        self.assertEqual(1, cli("--sink-independent")[0])
        self.assertEqual(1, cli("--witness-agent", "a", "--witness-agent", "b")[0])


del Folder  # only its helpers are wanted here

if __name__ == "__main__":
    unittest.main()
