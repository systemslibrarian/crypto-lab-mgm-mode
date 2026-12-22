"""The MGM Mode game: eight records sealed under one key by a sender whose ICN repeats.

Every game makes a new 256-bit key and seals eight records with MGM over Magma. You know the plaintext
of seven of them. In the exercise "shared-icn" the secret record shares its ICN with one of the known
records; in "fresh-icn" (the fixed sender) every record has its own ICN. Return the secret plaintext.

This file is a separate Python version of the game on the page. It uses the Python standard library
and labkit/mgm.py.
"""

import secrets
from collections import namedtuple

from labkit import mgm

EXERCISES = ("shared-icn", "fresh-icn")
RECORDS = 8
INFO_LIMIT = 8
KEY_BYTES = 32
ICN_BYTES = 8
MAX_ANSWER = 16_384  # the page takes at most this many bytes in one value
REF_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

Record = namedtuple("Record", "icn aad plaintext ciphertext tag")
Log = namedtuple("Log", "exercise key target records")
Result = namedtuple("Result", "won title detail")


def _amount():
    return 100 + secrets.randbelow(99_900)


def _digits(count):
    return "".join(str(secrets.randbelow(10)) for _ in range(count))


def _reference():
    return "".join(secrets.choice(REF_ALPHABET) for _ in range(6))


def secret_message():
    """The secret record: 44 to 46 bytes of text."""
    return f"Transfer {_amount()} to account {_digits(8)}, ref {_reference()}"


def receipt_message(seq):
    """A known record: 64 to 66 bytes of text, always longer than the secret."""
    return f"Receipt {seq}: account {_digits(8)} received {_amount()}, ref {_reference()}. Thank you."


def record_header(seq):
    """The associated data of record number seq (1 to 8): authenticated, not encrypted."""
    return f"record header: seq={seq} type=application"


def fresh_icn():
    """A random ICN: one Magma block with its top bit 0, because MGM sets that bit itself."""
    icn = bytearray(secrets.token_bytes(ICN_BYTES))
    icn[0] &= 0x7F
    return bytes(icn)


def distinct_icns(count, draw=fresh_icn):
    """count ICNs that are all different. A repeated draw is thrown away and drawn again."""
    out = []
    while len(out) < count:
        icn = draw()
        if icn not in out:
            out.append(icn)
    return out


def deal_layout(exercise):
    """Positions and ICNs: (target, match, decoy, icns). Only the broken sender repeats an ICN."""
    order = list(range(RECORDS))
    for last in range(RECORDS - 1, 0, -1):
        other = secrets.randbelow(last + 1)
        order[last], order[other] = order[other], order[last]
    target = order[0]
    if exercise == "fresh-icn":
        return target, None, None, distinct_icns(RECORDS)
    match, first, second, *others = order[1:]
    values = distinct_icns(2 + len(others))
    icns = [None] * RECORDS
    icns[target] = icns[match] = values[0]
    icns[first] = icns[second] = values[1]
    for k, index in enumerate(others):
        icns[index] = values[2 + k]
    return target, match, (first, second), icns


def seal_log(exercise, key, target, inputs):
    """Seal every (icn, associated data, plaintext) with MGM over Magma and the full 8-byte tag."""
    records = []
    for icn, aad, plaintext in inputs:
        ciphertext, tag = mgm.seal(key, icn, aad, plaintext)
        records.append(Record(icn, aad, plaintext, ciphertext, tag))
    return Log(exercise, key, target, tuple(records))


def deal_log(exercise):
    """A new key, new ICNs, new positions and new messages."""
    key = secrets.token_bytes(KEY_BYTES)
    target, _, _, icns = deal_layout(exercise)
    inputs = []
    for index in range(RECORDS):
        text = secret_message() if index == target else receipt_message(index + 1)
        inputs.append((icns[index], record_header(index + 1).encode(), text.encode()))
    return seal_log(exercise, key, target, inputs)


def open_record(log, index):
    """Open one record as the receiver does: the tag is checked before anything is decrypted."""
    record = log.records[index]
    plaintext = mgm.open_sealed(log.key, record.icn, record.aad, record.ciphertext, record.tag)
    if plaintext is None:
        raise RuntimeError(f"The receiver refused record {index + 1} of this game. This is a fault in the game, not in your program.")
    return plaintext


def judge(answer, log):
    """Compare the answer with what the receiver opens, and name the first thing that went wrong."""
    secret = open_record(log, log.target)
    right = sum(1 for a, b in zip(answer, secret) if a == b)
    size = len(secret)
    if len(answer) == size and right == size:
        return Result(True, "Secret record recovered",
                      f'All {size} bytes are right: "{secret.decode()}". The tag of this record is correct, '
                      "so the receiver accepts it and gives no warning.")
    if len(answer) != size:
        return Result(False, "Wrong length",
                      f"The secret record holds {size} bytes of plaintext, and you returned {len(answer)}. "
                      "In MGM the ciphertext has exactly as many bytes as the plaintext.")
    if log.exercise == "fresh-icn":
        why = "This sender gives every record its own ICN, so no record shares the secret record\u2019s keystream."
    else:
        why = "Only a record sealed under the same key and the same ICN shares the secret record\u2019s keystream."
    return Result(False, "Not the secret plaintext", f"{right} of {size} bytes are right. {why}")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, log=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._log = log or deal_log(exercise)
        self._calls = 0

    def info(self, *arguments):
        """The public facts: the secret record's position and, for each record, its ICN, associated
        data, ciphertext, tag and, for the seven known records, the plaintext."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        # The page sends oracle.info() as an empty list, so it cannot tell info() from info([]).
        if arguments and not (len(arguments) == 1 and isinstance(arguments[0], (list, tuple)) and not arguments[0]):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        log = self._log
        return {
            "target": log.target,
            "records": [
                {
                    "icn": record.icn,
                    "associated_data": record.aad,
                    "ciphertext": record.ciphertext,
                    "tag": record.tag,
                    "plaintext": None if index == log.target else record.plaintext,
                }
                for index, record in enumerate(log.records)
            ],
        }

    def finish(self, answer):
        if isinstance(answer, str):
            raise TypeError("recover(oracle) must return bytes, but it returned text (str). Add .encode() to turn the text into bytes.")
        if isinstance(answer, (list, tuple)):
            raise TypeError("recover(oracle) must return bytes, but it returned a list or a tuple. Use bytes(...) to turn a list of numbers into bytes.")
        if not isinstance(answer, bytes):
            raise TypeError("recover(oracle) must return the secret plaintext as bytes.")
        if len(answer) > MAX_ANSWER:
            raise ValueError(f"recover(oracle) returned {len(answer)} bytes, but an answer may have at most {MAX_ANSWER}.")
        return judge(answer, self._log)


def create_game(exercise):
    return Game(exercise)
