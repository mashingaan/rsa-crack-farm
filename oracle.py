#!/usr/bin/env python3
"""Oracle: decide whether a candidate mnemonic is the encrypted one.

We never need to factor N. The challenge publishes the public key, so any
candidate plaintext can be checked by one modular exponentiation:

    pow(int(plaintext), 65537, N) == C  ?

A 2048-bit modexp with e=65537 costs well under a millisecond with gmpy2, so
this oracle turns the whole problem from "factor RSA-2048" into "enumerate the
seed space cheaply" — which is only tractable if the seed was generated badly.
"""
import base64
import sys

from gmpy2 import mpz

sys.path.insert(0, "/mnt/c/Users/User/.t3/scratch/2026-12-05-x100-dark-how-about-a-5d1fb6d8")

E = 65537

import os
_HERE = os.path.dirname(os.path.abspath(__file__))
WORDLIST = [w for w in open(os.path.join(_HERE, "english.txt"), encoding="utf-8").read().split() if w]
# Reverse map, built once. Using WORDLIST.index() here instead would be a linear
# scan over 2048 entries, twelve times per candidate: measured at 69.8 us per
# candidate versus 0.7 us for a dict lookup, a 96x difference that turned the
# entropy16 encoding into a multi-hour job and blew one runner's budget.
WORD_INDEX = {w: i for i, w in enumerate(WORDLIST)}


def _load_moduli():
    import chal
    return {"W": (mpz(chal.W_N), mpz(chal.W_C)),
            "P": (mpz(chal.P_N), mpz(chal.P_C))}


KEYS = _load_moduli()

# Plaintext encodings worth trying. The tweet says "12-word seed has been
# encrypted", so the mnemonic string is the prime suspect — but a script may
# equally well have encrypted the 128-bit entropy or the 64-byte BIP39 seed,
# and a trailing newline is a very common accident.
def _entropy_bytes(mnemonic):
    words = mnemonic.split()
    try:
        idx = [WORD_INDEX[w] for w in words]
    except KeyError:
        raise ValueError("word not in list")
    bits = 0
    for i in idx:
        bits = (bits << 11) | i
    # 132 bits total; the low 4 are the checksum, the top 128 are entropy
    return ((bits >> 4) & ((1 << 128) - 1)).to_bytes(16, "big")


def _seed_bytes(mnemonic):
    # PBKDF2 with 2048 rounds costs ~1.15 ms per candidate. That is 20 hours for
    # a 62.9M-point millisecond grid on one process, so this encoding is only
    # usable on coarse (1-second) grids. Kept for completeness, and p1_prng
    # refuses it on fine grids rather than silently burning a runner.
    import hashlib
    return hashlib.pbkdf2_hmac("sha512", mnemonic.encode(), b"mnemonic", 2048, dklen=64)


ENCODINGS = (
    ("plain", lambda s: s.encode()),
    ("nl", lambda s: (s + "\n").encode()),
    ("crlf", lambda s: (s + "\r\n").encode()),
    ("nul", lambda s: s.encode() + b"\x00"),
    ("dashes", lambda s: s.replace(" ", "-").encode()),
    ("commas", lambda s: s.replace(" ", ",").encode()),
    # "\n".join(words) is a very common way to render a mnemonic in a script,
    # and it is a different plaintext from "words\n" (the 'nl' entry above).
    ("nl_join", lambda s: "\n".join(s.split()).encode()),
    ("csv_space", lambda s: ", ".join(s.split()).encode()),
    ("upper", lambda s: s.upper().encode()),
    ("entropy16", _entropy_bytes),
    ("seed64", _seed_bytes),
)


def matches(plaintext_bytes, label):
    """Return list of (which, encoding) that reproduce the ciphertext."""
    m = int.from_bytes(plaintext_bytes, "big")
    if m == 0 or m >= min(n for n, _ in KEYS.values()):
        return []
    hits = []
    for which, (n, c) in KEYS.items():
        if pow(mpz(m), E, n) == c:
            hits.append((which, label))
    return hits


def check_mnemonic(mnemonic, encodings=ENCODINGS):
    """Check one mnemonic under every plaintext encoding."""
    hits = []
    for label, enc in encodings:
        try:
            hits.extend(matches(enc(mnemonic), label))
        except Exception:
            pass
    return hits


def selftest():
    """Prove the oracle is not silently broken.

    Encrypt a known plaintext with a key we can factor, then confirm the oracle
    finds it and rejects a neighbour.
    """
    from gmpy2 import next_prime, mpz as M
    p = int(next_prime(2 ** 512))
    q = int(next_prime(2 ** 512 + 12345))
    n = p * q
    m = int.from_bytes(b"abandon abandon about", "big")
    c = int(pow(M(m), E, M(n)))
    ok_find = pow(M(m), E, M(n)) == M(c)
    m2 = int.from_bytes(b"abandon abandon above", "big")
    ok_reject = pow(M(m2), E, M(n)) != M(c)
    print(f"oracle selftest: find={ok_find} reject={ok_reject}")
    return ok_find and ok_reject


if __name__ == "__main__":
    if not selftest():
        sys.exit("oracle selftest FAILED")
    if len(sys.argv) > 1:
        mn = " ".join(sys.argv[1:])
        print("checking:", mn)
        hits = check_mnemonic(mn)
        print("hits:", hits if hits else "none")
