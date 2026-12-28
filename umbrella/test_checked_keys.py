# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""Claims rest on keys, and a key that comes with the evidence proves nothing: each claim needs its keys from the person
checking (pipavlo82's review of pull request #6). Also his Windows report: evidence written in text mode there breaks.
Run from this folder: python3 -I -m unittest discover -v"""
import contextlib, io, itertools, json, re, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import unpack
from read_umbrella import CONFLICT, FOLDER_KEYS, MATCH, NOT_SUPPLIED, Refused, build_case, judge, receipts
from check import CONTRADICTED, ESTABLISHED, NOT_ESTABLISHED, assess
from test_gaps import RUN_B, RUN_C, b64, compact, sha, sign_head

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
R0, R5 = (HERE / "samples" / n for n in ("r0-signed-and-enforced", "r5-effect-after-revocation"))
WITNESS = HERE / "samples" / "witness-public-key.txt"
ALTRU = {"principal": "altru-principal-passkey.txt", "phone": "altru-phone-public-key.txt", "gate": "altru-gate-public-key.txt"}
ISSUED, ENFORCED, NO_EFFECT = "revocation_issued", "revocation_enforced", "no_effect_after_revocation"
RANK = {CONTRADICTED: 0, NOT_ESTABLISHED: 1, ESTABLISHED: 2}


def own_keys(run):
    """The keys in the folder, as if the person checking had the same ones from somewhere else."""
    keys = {r: (run / n).read_text() for r, n in FOLDER_KEYS.items() if (run / n).exists()}
    keys.update(confirmed(run))
    return {**keys, "witness": WITNESS.read_text()} if run.parent.name == "samples" else keys


def confirmed(run):
    """What run.json says that the person checking has to confirm, confirmed."""
    return {"witness_agent": json.loads((run / "run.json").read_text())["witness_agent"], "sink_independent": True}


def another(role):
    return (RUN_C / "gate-public-key.txt" if role == "gate_c" else R5 / FOLDER_KEYS[role]).read_text()


def statuses(result):
    return [result[c]["status"] for c in (ISSUED, ENFORCED, NO_EFFECT)]


class CheckedKeys(unittest.TestCase):
    def copy(self, base):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        shutil.copytree(base, tmp / "run")
        return tmp / "run"

    def cli(self, *args):
        r = subprocess.run([sys.executable, "-I", str(HERE / "read_umbrella.py"), *map(str, args)], capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    # Controls
    def test_with_every_key_each_folder_gives_its_expected_result(self):
        folders = sorted(p for p in (HERE / "samples").iterdir() if p.is_dir()) + sorted((ROOT / "runs").glob("2026-*"))
        self.assertEqual(8, len(folders))
        for f in folders:
            with self.subTest(f.name):
                keys = own_keys(f) if f.parent.name == "samples" else \
                    {r: (HERE / n).read_text() for r, n in ALTRU.items() if r != "gate" or (f / "gate-receipts.jsonl").exists()} | confirmed(f)
                self.assertEqual(json.loads((f / "expected.json").read_text()), judge(f, keys)[0])

    def test_the_published_key_files_are_the_ones_pinned_in_real_run_md(self):
        pinned = set(re.findall(r"`([\w-]{43,})`", (ROOT / "REAL-RUN.md").read_text(encoding="utf-8")))
        for name in ALTRU.values():
            self.assertIn((HERE / name).read_text().strip(), pinned)

    # Which claim needs which key
    def test_without_keys_nothing_is_established(self):
        got, _, _ = judge(R0)
        self.assertEqual([NOT_ESTABLISHED] * 3, statuses(got))
        self.assertEqual(["witness_key_not_supplied", "principal_key_not_supplied", "phone_key_not_supplied"], got[ISSUED]["findings"])
        self.assertEqual(["phone_key_not_supplied"], got[ENFORCED]["findings"])
        self.assertEqual(["sink_head_not_signed", "sink_independence_not_confirmed", "phone_key_not_supplied"], got[NO_EFFECT]["findings"])

    def test_the_principals_key_bears_on_claim_1_only(self):
        for principal, why in ((None, "principal_key_not_supplied"), (another("principal"), "principal_key_conflict")):
            with self.subTest(why):
                got, _, _ = judge(R0, {**own_keys(R0), "principal": principal})
                self.assertEqual([NOT_ESTABLISHED, ESTABLISHED, ESTABLISHED], statuses(got))
                self.assertEqual([why], got[ISSUED]["findings"])

    def test_the_phones_key_bears_on_every_claim(self):
        for phone, why in ((None, "phone_key_not_supplied"), (another("phone"), "phone_key_conflict")):
            with self.subTest(why):
                got, _, _ = judge(R0, {**own_keys(R0), "phone": phone})
                self.assertEqual([NOT_ESTABLISHED] * 3, statuses(got))
                self.assertEqual([[why]] * 3, [got[c]["findings"] for c in (ISSUED, ENFORCED, NO_EFFECT)])

    def test_the_gates_key_bears_on_claim_2_when_the_gate_decided(self):
        keys = own_keys(RUN_C)
        other = b64(b"\x01" + bytes(31))
        for gate, found in ((keys["gate"], []), (None, ["gate_key_not_supplied"]), (other, ["gate_key_conflict"])):
            with self.subTest(found):
                got, _, _ = judge(RUN_C, {**keys, "gate": gate})
                self.assertEqual(["open_session_not_tested"] + found, got[ENFORCED]["findings"])
                self.assertEqual((NOT_ESTABLISHED, ["anchor_row_not_under_signed_head"]), (got[ISSUED]["status"], got[ISSUED]["findings"]))

    def test_a_missing_gate_key_lowers_an_established_claim_2(self):
        # No run has claim 2 established at a gate yet, so the rule is tested on its own.
        from read_umbrella import hold_back
        base = {c: {"status": ESTABLISHED, "findings": []} for c in (ISSUED, ENFORCED, NO_EFFECT)}
        for state in (NOT_SUPPLIED, CONFLICT):
            got = hold_back(base, {"principal": MATCH, "phone": MATCH, "gate": state})
            self.assertEqual([ESTABLISHED, NOT_ESTABLISHED, ESTABLISHED], statuses(got))
        self.assertEqual([ESTABLISHED] * 3, statuses(base))  # the input isn't changed

    # Never higher, never hidden
    def test_no_choice_of_keys_raises_a_claim_or_hides_a_contradiction(self):
        tried = 0
        for run in (R0, R5, RUN_B, RUN_C):
            full = own_keys(run)
            plain = assess(build_case(run, witness_key=full.get("witness"))[0])
            roles = [r for r in FOLDER_KEYS if r in full]
            choices = [[full[r], None, b64(b"\x01" + bytes(31)) if r == "gate" else another(r) if run != R5 else (R0 / FOLDER_KEYS[r]).read_text()] for r in roles]
            for pick in itertools.product(*choices):
                got, _, _ = judge(run, {**full, **dict(zip(roles, pick))})
                tried += 1
                for c in plain:
                    with self.subTest(run=run.name, claim=c, pick=[p and p[:8] for p in pick]):
                        self.assertLessEqual(RANK[got[c]["status"]], RANK[plain[c]["status"]])
                        self.assertEqual(plain[c]["status"] == CONTRADICTED, got[c]["status"] == CONTRADICTED)
                        self.assertEqual(plain[c]["findings"], got[c]["findings"][:len(plain[c]["findings"])])
        self.assertEqual(9 + 9 + 9 + 27, tried)

    def test_an_effect_after_the_revocation_still_shows_without_any_key(self):
        # It shows, but can't be ordered: the row that dates the signing needs the witness's key (test_anchor.py).
        got, _, _ = judge(R5)
        self.assertEqual(NOT_ESTABLISHED, got[NO_EFFECT]["status"])
        self.assertIn("effect_not_orderable", got[NO_EFFECT]["findings"])
        self.assertIn("phone_key_not_supplied", got[NO_EFFECT]["findings"])

    # Forgeries
    def later_revocation(self):
        """r5's phone log written again with another key, revoking two minutes later: after the agent's effect, not before.
        The witness records whatever hash it's sent, so it holds an anchor for this log too, and its head is signed."""
        run = self.copy(R5)
        key = ec.generate_private_key(ec.SECP256R1())
        der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        old = [r["body"] for r in receipts(run / "receipts.jsonl", (run / "receipt-public-key.txt").read_text())]
        prev, out, signed = "0" * 64, [], None
        for n, b in enumerate(old, start=1):
            late = b["seq"] >= next(o["seq"] for o in old if o.get("rule") == "revoked")
            text = compact({**b, "seq": n, "prev": prev, "key": sha(der)[:32], **({"time": "2026-12-10T23:32:00.000Z"} if late else {})})
            out.append(compact({"body": text, "sig": b64(key.sign(text.encode(), ec.ECDSA(hashes.SHA256())))}).encode())
            prev = sha(out[-1])
            signed = prev if b.get("rule") == "revocation-signed" else signed
        (run / "receipts.jsonl").write_bytes(b"\n".join(out) + b"\n")
        (run / "receipt-public-key.txt").write_text(b64(der))
        rows = [json.loads(r["line"]) for r in json.loads((run / "witness.json").read_text())["rows"]]
        anchor = next(r for r in rows if r["kind"] == "anchor")
        rows.insert(-1, {**anchor, "t": "2026-12-10T23:32:10.000Z", "ref": signed})
        prev, lines = "0" * 64, []
        for n, r in enumerate(rows, start=1):
            lines.append({"line": compact({**r, "n": n, "prev": prev})})
            prev = sha(lines[-1]["line"].encode())
        (run / "witness.json").write_text(json.dumps({"rows": lines, "head": {"n": len(lines), "hash": prev}}))
        return sign_head(run, t="2026-12-10T23:34:00.000Z")

    def test_a_phone_log_from_another_key_cant_move_the_revocation_past_an_effect(self):
        run = self.later_revocation()
        witness = (run / "witness-public-key.txt").read_text()
        # With the folder's own phone key trusted, the effect now comes before T and claim 3 reads as established.
        self.assertEqual(ESTABLISHED, assess(build_case(run, witness_key=witness)[0])[NO_EFFECT]["status"])
        for phone, why in ((None, "phone_key_not_supplied"), ((R5 / "receipt-public-key.txt").read_text(), "phone_key_conflict")):
            got = judge(run, {**confirmed(run), "witness": witness, "phone": phone})[0][NO_EFFECT]
            self.assertEqual((NOT_ESTABLISHED, [why]), (got["status"], got["findings"]))

    # What a supplied key has to be
    def test_a_supplied_key_of_the_wrong_kind_is_refused(self):
        good = own_keys(RUN_C)
        p384 = b64(ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
        for role in FOLDER_KEYS:
            for bad in ("", "AAAA", good[role].strip() + "!", good[role][:8] + "!!!!" + good[role][8:], good["gate"] if role != "gate" else good["phone"], *([p384] if role != "gate" else [])):
                with self.subTest(role=role, bad=bad[:12]), self.assertRaisesRegex(Refused, f"supplied {role} key isn't"):
                    judge(RUN_C, {**good, role: bad})

    def test_a_gate_key_without_a_gate_log_is_refused(self):
        run = self.copy(RUN_C)
        (run / "gate-receipts.jsonl").unlink()  # otherwise claim 2 would quietly be read from the phone
        with self.assertRaisesRegex(Refused, "no gate log"):
            judge(run, own_keys(RUN_C))

    # The command
    def test_the_command_takes_each_key_once_in_any_order_from_outside_the_folder(self):
        run = self.copy(R0)
        keys = {r: run.parent / f"{r}.txt" for r in ("principal", "phone")}
        for r, p in keys.items():
            shutil.copy(run / FOLDER_KEYS[r], p)
        args = [("--witness-key", WITNESS), ("--phone-key", keys["phone"]), ("--principal-key", keys["principal"]), ("--sink-independent", "yes")]
        for order in (args, args[::-1]):
            code, out = self.cli(run, *itertools.chain(*order))
            self.assertEqual((0, [ESTABLISHED] * 3), (code, statuses(json.loads(out)["result"])))
            self.assertEqual({"principal": MATCH, "phone": MATCH, "witness": MATCH}, json.loads(out)["keys"])
        code, out = self.cli(run)
        self.assertEqual({"principal": NOT_SUPPLIED, "phone": NOT_SUPPLIED, "witness": NOT_SUPPLIED}, json.loads(out)["keys"])
        for role, name in FOLDER_KEYS.items():
            if (run / name).exists():
                code, out = self.cli(run, f"--{role}-key", run / name)
                self.assertEqual(2, code)
                self.assertIn(f"the {role} key is inside the run folder", out)
        for wrong in ((run, "--phone-key", keys["phone"], "--phone-key", keys["phone"]), (run, "--phone-key"), (run, "--phone", keys["phone"]), (), ("--phone-key", keys["phone"])):
            code, out = self.cli(*wrong)
            self.assertEqual(1, code)
            self.assertIn("usage", out)

    def test_the_notes_say_which_keys_were_checked(self):
        keys = own_keys(RUN_C)
        notes = " ".join(judge(RUN_C, {**keys, "gate": None, "principal": another("principal")})[2])
        self.assertIn("the phone's receipt key in this folder is the one you supplied", notes)
        self.assertIn("the principal's passkey key in this folder is NOT the one you supplied", notes)
        self.assertIn("the gate's key came with this folder and wasn't checked", notes)

    # Time, apart from who signed
    def test_time_evidence_is_reported_apart_from_the_keys(self):
        for args in ((), ("--phone-key", HERE / ALTRU["phone"])):
            t = json.loads(self.cli(RUN_C, *args)[1])["time_evidence"]
            self.assertEqual("2026-12-17T19:36:45.766Z", t["stated_t"])
            self.assertEqual((906, 9, False), (t["witness"]["row"], t["witness"]["after_t_seconds"], t["witness"]["under_a_checked_head"]))
            self.assertEqual((980615, 23538), (t["bitcoin"]["block"], t["bitcoin"]["after_t_seconds"]))
        self.assertEqual({"stated_t": "2026-12-15T13:22:44.271Z", "witness": None, "bitcoin": None}, json.loads(self.cli(RUN_B)[1])["time_evidence"])

    def test_an_anchor_row_counts_as_under_a_head_only_when_the_checked_head_covers_it(self):
        for n, key, want in ((None, True, True), (None, False, False), (905, True, False)):
            run = sign_head(self.copy(RUN_C), n=n)
            key_file = run.parent / "witness.txt"
            shutil.copy(run / "witness-public-key.txt", key_file)
            with self.subTest(n=n, key=key):
                out = json.loads(self.cli(run, *(("--witness-key", key_file) if key else ()))[1])
                self.assertIs(want, out["time_evidence"]["witness"]["under_a_checked_head"])

    def test_the_first_of_two_anchor_rows_is_the_one_reported(self):
        run = self.copy(RUN_C)
        rows = [json.loads(r["line"]) for r in json.loads((run / "witness.json").read_text())["rows"]]
        rows.append({**next(r for r in rows if r["kind"] == "anchor" and r["n"] == 906), "t": "2026-12-17T19:41:00.000Z"})
        prev, lines = "0" * 64, []
        for n, r in enumerate(rows, start=1):
            lines.append({"line": compact({**r, "n": n, "prev": prev})})
            prev = sha(lines[-1]["line"].encode())
        (run / "witness.json").write_text(json.dumps({"rows": lines, "head": {"n": len(lines), "hash": prev}}))
        shutil.rmtree(run / "ots")  # its proof is of the row as it was
        self.assertEqual(906, json.loads(self.cli(run)[1])["time_evidence"]["witness"]["row"])

    # Windows
    def test_an_export_unpacked_on_windows_keeps_the_bytes_that_were_signed(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        (tmp / "e.json").write_text(json.dumps({"v": "umbrella-evidence/1", "receipts": (RUN_B / "receipts.jsonl").read_bytes().decode(),
                                                "receipt_public_key": (RUN_B / "receipt-public-key.txt").read_text().strip(),
                                                "principal_passkey": (RUN_B / "principal-passkey.txt").read_text().strip()}))

        def windows(self, text, encoding=None, errors=None, newline=None):
            return self.write_bytes(text.replace("\n", "\r\n").encode(encoding or "utf-8"))
        with mock.patch.object(Path, "write_text", windows), contextlib.redirect_stdout(io.StringIO()):
            unpack.main(["unpack.py", str(tmp / "e.json"), str(RUN_B / "witness.json"), "claude-remote", str(tmp / "out"), "claude"])
        for name in ("receipts.jsonl", "receipt-public-key.txt", "principal-passkey.txt", "witness.json"):
            self.assertEqual((RUN_B / name).read_bytes().strip(), (tmp / "out" / name).read_bytes().strip(), name)
        self.assertEqual(ESTABLISHED, judge(tmp / "out", own_keys(RUN_B))[0][ENFORCED]["status"])


if __name__ == "__main__":
    unittest.main()
