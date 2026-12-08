#!/usr/bin/env python3
"""PHP / JS / LCG pseudorandom generators, byte-compatible where it matters.

Why this matters: Windscribe is a web company. A throwaway challenge script is
far more likely to be PHP or Node than Python, and each generator produces a
completely different word sequence from the same timestamp. Without these, a
PHP-generated seed is invisible to the scan no matter how long it runs.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WORDLIST = open(os.path.join(HERE, "english.txt"), encoding="utf-8").read().split()

M32 = 0xFFFFFFFF


# ---------------------------------------------------------------- PHP MT19937
class PHP_MT:
    """PHP 7.1+ mt_rand: standard MT19937 seeded with init_genrand(seed).

    php_mt_rand_range(0, 2047) reduces to (genrand_int32() >> 1) % 2048 with no
    rejection, because 2048 divides 2**31 exactly.
    """

    __slots__ = ("mt", "mti")

    def __init__(self, seed):
        seed = int(seed)
        mt = [0] * 624
        mt[0] = seed & M32
        for i in range(1, 624):
            prev = mt[i - 1]
            mt[i] = (1812433253 * (prev ^ (prev >> 30)) + i) & M32
        self.mt = mt
        self.mti = 624

    def _twist(self):
        mt = self.mt
        for i in range(624):
            y = (mt[i] & 0x80000000) + (mt[(i + 1) % 624] & 0x7FFFFFFF)
            mt[i] = mt[(i + 397) % 624] ^ (y >> 1)
            if y & 1:
                mt[i] ^= 0x9908B0DF
        self.mti = 0

    def next32(self):
        if self.mti >= 624:
            self._twist()
        y = self.mt[self.mti]
        self.mti += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        return y & M32

    def range2048(self):
        return (self.next32() >> 1) % 2048


def s_php_mt_randint(t):
    r = PHP_MT(t)
    return " ".join(WORDLIST[r.range2048()] for _ in range(12))


def s_php_mt_randint_micro(t):
    """mt_srand with a microsecond timestamp, truncated to 32 bits as PHP does."""
    r = PHP_MT((int(t) * 1000000) & M32)
    return " ".join(WORDLIST[r.range2048()] for _ in range(12))


# ---------------------------------------------------------------- JS LCGs
def _lcg_words(seed, mul, inc, mod):
    out = []
    s = int(seed) % mod
    for _ in range(12):
        s = (s * mul + inc) % mod
        out.append(WORDLIST[int(s / mod * 2048) % 2048])
    return " ".join(out)


def s_js_9301(t):
    """The classic `s = (s*9301+49297) % 233280; s/233280` snippet."""
    return _lcg_words(t, 9301, 49297, 233280)


def s_js_parkmiller(t):
    return _lcg_words(t, 16807, 0, 2147483647)


def s_c_glibc(t):
    return _lcg_words(t, 1103515245, 12345, 2 ** 31)


def s_c_ansi(t):
    return _lcg_words(t, 1103515245, 12345, 2 ** 32)


def s_msvc(t):
    return _lcg_words(t, 214013, 2531011, 2 ** 31)


def s_num_java(t):
    return _lcg_words(t, 0x5DEECE66D, 0xB, 2 ** 48)


def s_python_randbits_11(t):
    """random.getrandbits(11) per word, i.e. the naive 'random word' approach."""
    import random
    r = random.Random(t)
    return " ".join(WORDLIST[r.getrandbits(11)] for _ in range(12))


SCHEMES = [
    ("php_mt_randint", s_php_mt_randint),
    ("php_mt_micro", s_php_mt_randint_micro),
    ("js_9301", s_js_9301),
    ("js_parkmiller", s_js_parkmiller),
    ("c_glibc", s_c_glibc),
    ("c_ansi", s_c_ansi),
    ("msvc", s_msvc),
    ("java_lcg", s_num_java),
    ("py_randbits_11", s_python_randbits_11),
]


def selftest():
    """Sanity: MT19937 must reproduce the published reference vector."""
    ok = True
    # Reference: MT19937 seeded with 5489 yields 3499211612 first.
    mt = PHP_MT(5489)
    got = mt.next32()
    good = got == 3499211612
    ok &= good
    print(f"  {'OK  ' if good else 'FAIL'} MT19937(5489) first output = {got} (expect 3499211612)")

    W = set(WORDLIST)
    for name, fn in SCHEMES:
        mn = fn(1796433544)
        ws = mn.split()
        good = len(ws) == 12 and all(w in W for w in ws)
        ok &= good
        print(f"  {'OK  ' if good else 'BAD '} {name:<20} {ws[0]} {ws[1]} {ws[2]} ...")
    return ok


if __name__ == "__main__":
    print("selftest:")
    ok = selftest()
    print("SELFTEST:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)
