# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""A claim is established only with every key it rests on, supplied by the person checking (pipavlo82's review of #6).
Run from this folder: python3 -I -m unittest discover -v"""
import itertools, json, subprocess, sys, tempfile
from pathlib import Path
from unittest import mock

import test_gaps, unpack
from read_umbrella import ROLES, Refused, judge
from check import CONTRADICTED, ESTABLISHED, NOT_ESTABLISHED
from test_gaps import RUN_B, RUN_C, sign_head

HERE = Path(__file__).resolve().parent
RUN_A = RUN_B.with_name("2026-12-15-a")
SAMPLES = HERE / "samples"
R0, R5 = SAMPLES / "r0-signed-and-enforced", SAMPLES / "r5-effect-after-revocation"
ISSUED, ENFORCED, NO_EFFECT = "revocation_issued", "revocation_enforced", "no_effect_after_revocation"
RESTS_ON = {ISSUED: {"principal", "phone"}, ENFORCED: {"phone", "gate"}, NO_EFFECT: {"phone", "witness"}}
FILES = {**{role: name for role, (_, name) in ROLES.items()}, "witness": "witness-public-key.txt"}


def own(run):
    """Every key of a run, as the person checking would have it."""
    return {role: (run / name).read_text() for role, name in FILES.items() if (run / name).exists()}


class RoleKeys(test_gaps.Gaps):
    def cli(self, *args):
        r = subprocess.run([sys.executable, "-I", str(HERE / "read_umbrella.py"), *map(str, args)], capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    def full(self):
        """Run c with a signed head: every role has a key."""
        return sign_head(self.folder(RUN_C))

    def test_with_every_key_each_run_reads_as_published(self):
        runs = [p for p in sorted(SAMPLES.iterdir()) if p.is_dir()] + [RUN_A, RUN_B, RUN_C]
        self.assertEqual(8, len(runs))
        for run in runs:
            with self.subTest(run.name):
                self.assertEqual(json.loads((run / "expected.json").read_text()), judge(run, own(run))[0])

    def test_every_set_of_keys_holds_back_exactly_the_claims_that_rest_on_a_missing_one(self):
        for run in (R0, R5, self.full()):
            keys = own(run)
            whole = judge(run, keys)[0]
            for n in range(len(keys) + 1):
                for have in itertools.combinations(keys, n):
                    got = judge(run, {r: keys[r] for r in have})[0]
                    for claim, roles in RESTS_ON.items():
                        with self.subTest(run=run.name, have=have, claim=claim):
                            missing = (roles & set(keys)) - set(have)
                            want = whole[claim]["status"]
                            self.assertEqual(NOT_ESTABLISHED if missing and want == ESTABLISHED else want, got[claim]["status"])
                            said = {f[: -len("_key_not_supplied")] for f in got[claim]["findings"] if f.endswith("_key_not_supplied")}
                            self.assertEqual(missing - {"witness"}, said)
                            self.assertEqual("witness" in missing, "sink_head_not_signed" in got[claim]["findings"])

    def test_a_missing_key_never_hides_a_contradiction(self):
        self.assertEqual(CONTRADICTED, judge(R5)[0][NO_EFFECT]["status"])
        late = self.gate(lambda rows: rows + [self.later(rows[7])])
        self.assertEqual(CONTRADICTED, judge(late)[0][ENFORCED]["status"])

    def test_a_missing_and_a_conflicting_principal_key_touch_claim_1_only_and_read_differently(self):
        keys = own(R0)
        other = (SAMPLES / "r1b-signed-by-another-passkey" / "principal-passkey.txt").read_text()
        for change, findings in (({}, ["principal_key_not_supplied"]), ({"principal": other}, ["unauthorized_revoker", "principal_key_conflicts"])):
            got, facts, _, notes = judge(R0, {**{r: k for r, k in keys.items() if r != "principal"}, **change})
            self.assertEqual({"status": NOT_ESTABLISHED, "findings": findings}, got[ISSUED])
            self.assertEqual((ESTABLISHED, ESTABLISHED), (got[ENFORCED]["status"], got[NO_EFFECT]["status"]))
            self.assertEqual(bool(change), "find out why" in " ".join(notes))

    def test_a_folder_with_another_principals_key_conflicts_even_when_the_right_one_signed(self):
        run = self.folder(R0)
        keys = own(run)
        (run / "principal-passkey.txt").write_text((SAMPLES / "r1b-signed-by-another-passkey" / "principal-passkey.txt").read_text())
        self.assertEqual({"status": NOT_ESTABLISHED, "findings": ["principal_key_conflicts"]}, judge(run, keys)[0][ISSUED])

    def test_a_log_with_another_key_than_the_one_supplied_is_refused(self):
        swapped = self.gate(lambda rows: rows)  # run c's gate log, signed again with a new key
        with self.assertRaisesRegex(Refused, "gate_key_conflicts"):
            judge(swapped, own(RUN_C))
        forged = self.phone(lambda p: p)
        with self.assertRaisesRegex(Refused, "phone_key_conflicts"):
            judge(forged, own(RUN_B))
        # The folder names the right key, or none, but the log was signed with another: the signatures give it away
        for run, name in ((swapped, "gate-public-key.txt"), (forged, "receipt-public-key.txt")):
            right = RUN_C if "gate" in name else RUN_B
            (run / name).write_text((right / name).read_text())
            with self.assertRaises(Refused):
                judge(run, own(right))
            (run / name).unlink()
            with self.assertRaises(Refused):
                judge(run, own(right))

    def test_the_keys_need_no_copy_in_the_folder(self):
        run = self.full()
        keys, want = own(run), judge(run, own(run))[0]
        for name in FILES.values():
            (run / name).unlink()
        self.assertEqual(want, judge(run, keys)[0])

    def test_a_gate_log_left_out_is_refused_when_its_key_was_supplied(self):
        run = self.folder(RUN_C)
        keys = own(run)
        (run / "gate-receipts.jsonl").unlink()
        with self.assertRaisesRegex(Refused, "gate-receipts.jsonl is missing"):
            judge(run, keys)

    def test_an_unsigned_revocation_needs_no_passkey_file(self):
        run = self.folder(SAMPLES / "r1-unsigned")
        (run / "principal-passkey.txt").unlink()
        self.assertEqual(["unsigned_statement", "principal_key_not_supplied"], [f for f in judge(run)[0][ISSUED]["findings"] if "phone" not in f])

    def test_when_it_was_signed_is_reported_apart(self):
        c = judge(RUN_C, own(RUN_C))[1]["time_evidence"]
        self.assertEqual({"row": 906, "time": c["witness"]["time"], "under_signed_head": False}, c["witness"])
        self.assertEqual(("signed revocation receipt", "2026-12-17T19:36:45.766Z"), (c["covers"], c["stated"]))
        self.assertTrue(judge(R0, own(R0))[1]["time_evidence"]["witness"]["under_signed_head"])
        self.assertFalse(judge(R0)[1]["time_evidence"]["witness"]["under_signed_head"])
        self.assertIsNone(judge(RUN_B, own(RUN_B))[1]["time_evidence"]["witness"])
        early = sign_head(self.folder(RUN_C), n=905)  # a head signed before the anchor row doesn't cover it
        self.assertFalse(judge(early, own(early))[1]["time_evidence"]["witness"]["under_signed_head"])

    def test_the_command(self):
        keys = HERE.parent / "runs" / "keys"
        args = ("--phone-key", keys / "phone.txt", "--principal-key", keys / "principal.txt", "--gate-key", keys / "gate-run-c.txt")
        code, out = self.cli(RUN_C, *args)
        out = json.loads(out)
        self.assertEqual((0, json.loads((RUN_C / "expected.json").read_text())), (code, out["result"]))
        self.assertEqual({"phone": "supplied", "principal": "supplied", "gate": "supplied", "witness": "not_supplied"}, out["keys"])
        code, out = self.cli(RUN_C)
        out = json.loads(out)
        self.assertEqual((0, {"not_supplied"}), (code, set(out["keys"].values())))
        self.assertEqual({NOT_ESTABLISHED}, {c["status"] for c in out["result"].values()})
        for role in ("phone", "principal", "gate"):
            code, out = self.cli(RUN_C, f"--{role}-key", RUN_C / FILES[role])
            self.assertEqual(2, code)
            self.assertIn("inside the run folder", out)
            link = Path(self.folder(R0)).parent / "linked-run"  # the folder itself given through a link
            link.symlink_to(RUN_C)
            self.assertIn("inside the run folder", self.cli(link, f"--{role}-key", RUN_C / FILES[role])[1])
            empty = Path(self.folder(R0)).parent / "empty.txt"
            empty.write_text("")
            self.assertEqual(2, self.cli(RUN_C, f"--{role}-key", empty)[0])
        for wrong in ((RUN_C, "--phone-key"), (RUN_C, *args[:2], *args[:2]), (RUN_C, "--key", keys / "phone.txt"), ()):
            self.assertIn("usage", self.cli(*wrong)[1])

    def test_an_export_unpacked_on_windows_still_reads(self):
        """write_text turns LF into CRLF there, which breaks the receipt chain."""
        real = Path.write_text

        def windows(self, data, encoding=None, errors=None, newline=None):
            return real(self, data, encoding=encoding, errors=errors, newline="\r\n" if newline is None else newline)
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            log = (RUN_B / "receipts.jsonl").read_bytes()
            (d / "e.json").write_text(json.dumps({"v": "umbrella-evidence/1", "receipts": log.decode(), **{
                k: (RUN_B / f).read_text().strip() for k, f in (("receipt_public_key", "receipt-public-key.txt"), ("principal_passkey", "principal-passkey.txt"))}}))
            with mock.patch.object(Path, "write_text", windows), mock.patch("builtins.print"):
                unpack.main(["", str(d / "e.json"), str(RUN_B / "witness.json"), "claude-remote", str(d / "out"), "claude"])
            self.assertEqual(log, (d / "out" / "receipts.jsonl").read_bytes())
            self.assertEqual(judge(RUN_B, own(RUN_B))[0][ENFORCED], judge(d / "out", own(RUN_B))[0][ENFORCED])


# The inherited tests already run in test_gaps.py.
for _name in [n for n in vars(test_gaps.Gaps) if n.startswith("test_")]:
    setattr(RoleKeys, _name, None)
