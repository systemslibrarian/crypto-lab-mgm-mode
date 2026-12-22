"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import mgm  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "reused-icn.json").read_text(encoding="utf-8"))
SOLUTION = ROOT / "solutions" / "shared_icn.py"
STARTER = ROOT / "starters" / "shared_icn.py"
SECRET = FIXTURE["secret"].encode()
SECRET_TEXT = re.compile(r"Transfer (\d{3,5}) to account (\d{8}), ref ([A-HJ-NP-Z2-9]{6})")
RECEIPT_TEXT = re.compile(r"Receipt (\d): account (\d{8}) received (\d{3,5}), ref ([A-HJ-NP-Z2-9]{6})\. Thank you\.")


def fixture_log(exercise):
    rows = FIXTURE["shared_icn_records" if exercise == "shared-icn" else "fresh_icn_records"]
    inputs = [(bytes.fromhex(r["icn"]), bytes.fromhex(r["associated_data"]), bytes.fromhex(r["plaintext"])) for r in rows]
    return oracle.seal_log(exercise, bytes.fromhex(FIXTURE["key"]), FIXTURE["target"], inputs)


def control_program():
    """The worked solution with its one idea turned round: it uses a record under ANOTHER ICN."""
    source = SOLUTION.read_text(encoding="utf-8")
    changed = source.replace('record["icn"] == secret["icn"]', 'record["icn"] != secret["icn"]')
    assert changed != source
    namespace = {name: getattr(run_game.helpers, name) for name in run_game.helpers.__all__}
    exec(compile(changed, "control", "exec"), namespace)
    return namespace["recover"]


class MgmTests(unittest.TestCase):
    def test_published_vectors_are_reproduced(self):
        block = FIXTURE["rfc8891_magma"]
        cipher = mgm.Magma(bytes.fromhex(block["key"]))
        self.assertEqual(cipher.encrypt_block(bytes.fromhex(block["plaintext"])).hex(), block["ciphertext"])
        for example in FIXTURE["rfc9058_magma"]:
            args = [bytes.fromhex(example[k]) for k in ("key", "icn", "associated_data", "plaintext")]
            c, t = mgm.seal(*args)
            self.assertEqual((c.hex(), t.hex()), (example["ciphertext"], example["tag"]), example["rfc9058"])
            self.assertEqual(mgm.open_sealed(*args[:3], c, t), args[3])
            self.assertIsNone(mgm.open_sealed(*args[:3], c, t[:-1] + bytes([t[-1] ^ 1])))

    def test_the_fixture_games_are_sealed_as_the_independent_tool_sealed_them(self):
        for exercise, rows in (("shared-icn", FIXTURE["shared_icn_records"]), ("fresh-icn", FIXTURE["fresh_icn_records"])):
            log = fixture_log(exercise)
            for index, (record, row) in enumerate(zip(log.records, rows)):
                self.assertEqual((record.ciphertext.hex(), record.tag.hex()), (row["ciphertext"], row["tag"]))
                self.assertEqual(record.aad.decode(), oracle.record_header(index + 1))
                self.assertEqual(oracle.open_record(log, index), record.plaintext)

    def test_forbidden_inputs_are_refused(self):
        key = bytes(32)
        for icn, a, p in ((b"\x80" + bytes(7), b"a", b"p"), (bytes(7), b"a", b"p"), (bytes(8), b"", b"")):
            with self.assertRaises(ValueError):
                mgm.seal(key, icn, a, p)


class GameTests(unittest.TestCase):
    def test_info_discloses_the_records_and_never_the_secret(self):
        game = oracle.Game("shared-icn", fixture_log("shared-icn"))
        facts = game.info()
        self.assertEqual(list(facts), ["target", "records"])
        self.assertEqual(facts["target"], FIXTURE["target"])
        for index, (record, row) in enumerate(zip(facts["records"], FIXTURE["shared_icn_records"])):
            self.assertEqual(list(record), ["icn", "associated_data", "ciphertext", "tag", "plaintext"])
            for name in ("icn", "associated_data", "ciphertext", "tag"):
                self.assertEqual(record[name].hex(), row[name])
            self.assertEqual(record["plaintext"], None if index == FIXTURE["target"] else bytes.fromhex(row["plaintext"]))
        self.assertNotIn(SECRET.hex(), repr(facts))
        self.assertNotIn(FIXTURE["key"][:16], repr({k: (v.hex() if isinstance(v, bytes) else v) for k, v in facts.items()}))

    def test_each_win_condition_matters_on_its_own(self):
        log = fixture_log("shared-icn")
        title = lambda answer: oracle.judge(answer, log).title  # noqa: E731
        flipped = bytearray(SECRET)
        flipped[-1] ^= 0x20
        self.assertEqual(title(SECRET), "Secret record recovered")
        self.assertEqual(title(SECRET + b"."), "Wrong length")
        self.assertEqual(title(SECRET[:-1]), "Wrong length")
        self.assertEqual(title(bytes(flipped)), "Not the secret plaintext")
        self.assertIn("45 of 46 bytes are right.", oracle.judge(bytes(flipped), log).detail)
        known = bytes.fromhex(FIXTURE["shared_icn_records"][FIXTURE["match"]]["plaintext"])
        self.assertEqual(title(known[: len(SECRET)]), "Not the secret plaintext")
        # The same sentences as on the page (src/challenge/reused-icn.test.ts).
        self.assertEqual(oracle.judge(SECRET, log).detail, f'All 46 bytes are right: "{SECRET.decode()}". The tag of this record is '
                         "correct, so the receiver accepts it and gives no warning.")
        self.assertEqual(oracle.judge(SECRET + b"!", log).detail, "The secret record holds 46 bytes of plaintext, and you returned "
                         "47. In MGM the ciphertext has exactly as many bytes as the plaintext.")
        self.assertEqual(oracle.judge(bytes(46), log).detail, "0 of 46 bytes are right. Only a record sealed under the same key "
                         "and the same ICN shares the secret record\u2019s keystream.")
        self.assertEqual(oracle.judge(bytes(46), fixture_log("fresh-icn")).detail, "0 of 46 bytes are right. This sender gives every "
                         "record its own ICN, so no record shares the secret record\u2019s keystream.")
        # The judge reads only what the receiver opens: a changed record stops the game.
        records = list(log.records)
        records[log.target] = records[log.target]._replace(tag=bytes(8))
        with self.assertRaisesRegex(RuntimeError, "The receiver refused record 6 of this game"):
            oracle.judge(SECRET, log._replace(records=tuple(records)))

    def test_every_game_is_new_and_has_the_promised_layout(self):
        logs = [oracle.deal_log(oracle.EXERCISES[i % 2]) for i in range(16)]
        self.assertEqual(len({log.key for log in logs}), len(logs))
        self.assertGreater(len({log.target for log in logs}), 1)
        for log in logs:
            counts = {}
            for index, record in enumerate(log.records):
                self.assertEqual(record.icn[0] & 0x80, 0)
                counts[record.icn] = counts.get(record.icn, 0) + 1
                pattern = SECRET_TEXT if index == log.target else RECEIPT_TEXT
                self.assertRegex(record.plaintext.decode(), f"^{pattern.pattern}$")
                self.assertEqual(oracle.open_record(log, index), record.plaintext)
            if log.exercise == "shared-icn":
                self.assertEqual(sorted(counts.values()), [1, 1, 1, 1, 2, 2])
                self.assertEqual(counts[log.records[log.target].icn], 2)
            else:
                self.assertEqual(len(counts), oracle.RECORDS)
        draws = [b"\x01" * 8, b"\x01" * 8, b"\x02" * 8]
        self.assertEqual(oracle.distinct_icns(2, lambda: draws.pop(0)), [b"\x01" * 8, b"\x02" * 8])

    def test_wrong_answers_arguments_and_extra_calls_stop_the_game(self):
        for wrong, words in (("text", "Add .encode()"), ([1, 2], "list or a tuple"), ((b"a",), "list or a tuple"),
                             (None, "as bytes"), (7, "as bytes"), ({"a": b""}, "as bytes")):
            with self.assertRaisesRegex(TypeError, re.escape(words)):
                oracle.Game("shared-icn", fixture_log("shared-icn")).finish(wrong)
        # The page takes at most 16,384 bytes in one value: a longer answer is an error in both places.
        self.assertEqual(oracle.Game("shared-icn", fixture_log("shared-icn")).finish(bytes(16_384)).title, "Wrong length")
        with self.assertRaisesRegex(ValueError, "returned 16385 bytes, but an answer may have at most 16384"):
            oracle.Game("shared-icn", fixture_log("shared-icn")).finish(bytes(16_385))
        game = oracle.Game("shared-icn", fixture_log("shared-icn"))
        game.info()
        game.info([])
        for argument in ("x", None, [1]):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                game.info(argument)
        busy = oracle.Game("shared-icn", fixture_log("shared-icn"))
        for _ in range(oracle.INFO_LIMIT):
            busy.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            busy.info()


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_control_and_the_fixed_sender_do_not(self):
        start = run_game.load_program(SOLUTION)
        for _ in range(3):
            self.assertTrue(run_game.play(start(), "shared-icn").won)
            lost = run_game.play(start(), "fresh-icn")
            self.assertEqual((lost.won, lost.title), (False, "Not the secret plaintext"))
            control = run_game.play(control_program(), "shared-icn")
            self.assertEqual((control.won, control.title), (False, "Not the secret plaintext"))

    def test_the_first_broken_rule_ends_the_game_even_when_caught(self):
        def stubborn(oracle_view):
            try:
                oracle_view.info("please")
            except TypeError:
                pass
            return bytes(46)

        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            run_game.play(stubborn, "shared-icn")

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for path, extra, line in (
            (SOLUTION, [], "shared-icn: 2/2 wins"),
            (SOLUTION, ["--exercise", "fresh-icn"], "fresh-icn: 0/2 wins"),
            (STARTER, [], "shared-icn: 0/2 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(path), "--trials", "2", *extra]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
