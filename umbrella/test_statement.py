# Copyright (c) 2026 Valentyn Rukhaylo (ALTRU.dev). MIT licence: see ../LICENSE.
"""What the principal signed, and what nobody did (audit of 28 Dec 2026). Every check on the passkey's signature gets a
statement that breaks only that check: taking eight of them out used to leave all the tests passing. Each is sample R0
signed again with throwaway keys. Run from this folder: python3 -I -m unittest discover -v"""
import hashlib, json, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from read_umbrella import CLOCK_SKEW_SECONDS, b64url, canonical, judge, receipts
from check import CONTRADICTED, ESTABLISHED, NOT_ESTABLISHED
from test_checked_keys import ENFORCED, ISSUED, NO_EFFECT, R0, R5, WITNESS, own_keys
from test_gaps import b64, compact, sha, sign_head

HERE = Path(__file__).resolve().parent


def public(key):
    return b64(key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))


class Folder(unittest.TestCase):
    def copy(self, base):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        shutil.copytree(base, tmp / "run")
        return tmp / "run"

    def rows(self, run, change):
        """The witness rows changed and chained again, its head signed with a throwaway key, which is returned."""
        prev, lines = "0" * 64, []
        for n, r in enumerate(change([json.loads(r["line"]) for r in json.loads((run / "witness.json").read_text())["rows"]]), start=1):
            lines.append({"line": compact({**r, "n": n, "prev": prev})})
            prev = sha(lines[-1]["line"].encode())
        (run / "witness.json").write_text(json.dumps({"rows": lines, "head": {"n": len(lines), "hash": prev}}))
        sign_head(run, t="2026-12-10T23:45:00.000Z")
        return (run / "witness-public-key.txt").read_text()


class Statement(Folder):
    def signed(self, statement=None, client=None, flags=None, rp=None, write=canonical):
        """(R0 with its statement changed and everything signed again, its keys)."""
        run, phone, passkey = self.copy(R0), ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
        prev, out, at, anchored = "0" * 64, [], {}, None
        for r in receipts(run / "receipts.jsonl", (run / "receipt-public-key.txt").read_text()):
            b = {**r["body"], "prev": prev, "key": sha(b64url(public(phone)))[:32]}
            if b.get("rule") == "revocation-signed":
                text = write({**json.loads(b["statement"]), "receipt_hash": at[b["ref"]], **(statement or {})})
                digest = hashlib.sha256(text.encode()).digest()
                cdj = json.dumps({"type": "webauthn.get", "challenge": b64(digest), "origin": "https://altru.dev", **(client or {})}).encode()
                auth = bytearray(b64url(b["authenticator_data"]))
                auth[32] = auth[32] if flags is None else flags
                auth[:32] = auth[:32] if rp is None else hashlib.sha256(rp.encode()).digest()
                b.update(statement=text, statement_digest=digest.hex(), public_key=public(passkey), client_data_json=b64(cdj), authenticator_data=b64(bytes(auth)),
                         signature=b64(passkey.sign(bytes(auth) + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))))
            text = compact(b)
            out.append(compact({"body": text, "sig": b64(phone.sign(text.encode(), ec.ECDSA(hashes.SHA256())))}).encode())
            prev = at[b["seq"]] = sha(out[-1])
            anchored = prev if b.get("rule") == "revocation-signed" else anchored
        (run / "receipts.jsonl").write_bytes(b"\n".join(out) + b"\n")
        (run / "receipt-public-key.txt").write_text(public(phone))
        (run / "principal-passkey.txt").write_text(public(passkey))
        witness = self.rows(run, lambda rows: [{**r, "ref": anchored} if r["kind"] == "anchor" else r for r in rows])
        return run, {"principal": public(passkey), "phone": public(phone), "witness": witness, "sink_independent": True}

    def claim_1(self, **changes):
        got = judge(*self.signed(**changes))[0]
        self.assertEqual([ESTABLISHED] * 2, [got[ENFORCED]["status"], got[NO_EFFECT]["status"]])  # only claim 1 moves
        return got[ISSUED]["status"], got[ISSUED]["findings"]

    def test_control_signed_again_unchanged(self):
        self.assertEqual((ESTABLISHED, []), self.claim_1())

    def test_a_passkey_signature_made_for_something_else_isnt_valid(self):
        for name, changes in {
            "another challenge": {"client": {"challenge": b64(b"\x01" * 32)}},
            "made while registering a passkey": {"client": {"type": "webauthn.create"}},
            "another site": {"rp": "example.com"},
            "nobody present": {"flags": 0x04},
            "nobody verified": {"flags": 0x01},
        }.items():
            with self.subTest(name):
                self.assertEqual((NOT_ESTABLISHED, ["signature_invalid"]), self.claim_1(**changes))

    def test_a_statement_in_another_form_isnt_valid(self):
        self.assertEqual((NOT_ESTABLISHED, ["signature_invalid"]), self.claim_1(statement={"until": "2027"}))
        self.assertEqual((NOT_ESTABLISHED, ["signature_invalid"]), self.claim_1(write=lambda st: json.dumps(st, sort_keys=True)))

    def test_a_statement_about_another_agent_receipt_or_time_isnt_this_revocation(self):
        self.assertEqual((NOT_ESTABLISHED, ["names_another_agent"]), self.claim_1(statement={"agent": "other"}))
        for change in ({"receipt_hash": "0" * 64}, {"receipt_seq": "3"}, {"revoked_at": "2026-12-10T23:00:00.000Z"}):
            with self.subTest(change):
                self.assertEqual((NOT_ESTABLISHED, ["statement_backdated"]), self.claim_1(statement=change))

    def test_a_statement_that_revokes_less_than_everything_doesnt_establish_claim_1(self):
        for change, why in (({"v": "umbrella-revocation/2"}, "statement_version_unknown"), ({"scope": "network only"}, "statement_scope_not_all"),
                            ({"scope": ""}, "statement_scope_not_all"), ({"manifest_hash": "0" * 64}, "statement_names_another_manifest")):
            with self.subTest(change):
                self.assertEqual((NOT_ESTABLISHED, [why]), self.claim_1(statement=change))


class ClockSkew(Folder):
    """run.json isn't signed, so it can't say how far apart the clocks may be."""
    def says(self, run, seconds):
        config = json.loads((run / "run.json").read_text())
        (run / "run.json").write_text(json.dumps({**config, "clock_skew_seconds": seconds}))
        return run

    def early(self):
        """R0 with its anchor row half an hour before T: T or a clock is wrong."""
        run = self.copy(R0)
        key = self.rows(run, lambda rows: sorted([{**r, "t": "2026-12-10T23:00:00.000Z"} if r["kind"] == "anchor" else r for r in rows], key=lambda r: r["t"]))
        return run, {**own_keys(R0), "witness": key}

    def test_what_run_json_says_changes_no_result(self):
        run, keys = self.early()
        for folder, keys in ((run, keys), (self.copy(R0), own_keys(R0)), (self.copy(R5), own_keys(R5))):
            want = judge(folder, keys)[0]
            for seconds in (0, 300, 3600):
                with self.subTest(folder=folder, seconds=seconds):
                    got, case, notes = judge(self.says(folder, seconds), keys)
                    self.assertEqual((want, CLOCK_SKEW_SECONDS), (got, case["clock_skew_seconds"]))
                    self.assertTrue(any(f"run.json says {seconds}" in n for n in notes))

    def test_a_wide_skew_in_run_json_cant_pass_a_witness_row_from_before_t(self):
        run, keys = self.early()
        got = judge(self.says(run, 3600), keys)[0][ISSUED]
        self.assertEqual((NOT_ESTABLISHED, ["witnessed_before_stated_time"]), (got["status"], got["findings"]))
        self.assertEqual(ESTABLISHED, judge(run, keys, skew=3600)[0][ISSUED]["status"])  # the person checking can still allow it

    def test_a_wide_skew_in_run_json_cant_hide_an_effect(self):
        run = self.says(self.copy(R5), 300)
        self.assertEqual(CONTRADICTED, judge(run, own_keys(R5))[0][NO_EFFECT]["status"])
        self.assertEqual(NOT_ESTABLISHED, judge(run, own_keys(R5), skew=300)[0][NO_EFFECT]["status"])

    def test_a_folder_that_says_nothing_about_the_clocks_is_judged(self):
        run = self.copy(R0)
        config = json.loads((run / "run.json").read_text())
        del config["clock_skew_seconds"]
        (run / "run.json").write_text(json.dumps(config))
        self.assertEqual([ESTABLISHED] * 3, [c["status"] for c in judge(run, own_keys(R0))[0].values()])

    def test_the_command_takes_the_skew_from_the_person_checking(self):
        def cli(*args):
            r = subprocess.run([sys.executable, "-I", str(HERE / "read_umbrella.py"), str(R5), "--witness-key", str(WITNESS), *args], capture_output=True, text=True)
            return r.returncode, r.stdout + r.stderr
        for args, seconds, status in (((), 5, CONTRADICTED), (("--clock-skew", "300"), 300, NOT_ESTABLISHED), (("--clock-skew", "0.5"), 0.5, CONTRADICTED)):
            code, out = cli(*args)
            self.assertEqual((0, seconds, status), (code, json.loads(out)["derived_input"]["clock_skew_seconds"], json.loads(out)["result"][NO_EFFECT]["status"]))
        for bad in ("3601", "-1", "nan", "1e3", "", "five"):
            with self.subTest(bad):
                code, out = cli("--clock-skew", bad)
                self.assertEqual(2, code)
                self.assertIn("--clock-skew must be", out)
        self.assertEqual(1, cli("--clock-skew", "5", "--clock-skew", "6")[0])


if __name__ == "__main__":
    unittest.main()
