#!/usr/bin/env python3
"""P1: attack the seed's PRNG by timestamp.

If the mnemonic was produced with Python's `random` (Mersenne Twister) seeded
from the clock instead of `secrets`, the seed space collapses to the number of
seconds in the plausible window. We know the tweet time exactly, so the window
is small.

Each candidate costs one modular exponentiation (107 us), so a full year of
seconds is about an hour on one core.

Usage:
    python3 p1_prng.py --scheme 0 --start 1767225600 --end 1796499166 --workers 12
    python3 p1_prng.py --list
"""
import argparse
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from gmpy2 import mpz

import oracle

HERE = os.path.dirname(os.path.abspath(__file__))
WORDLIST = [w for w in open(os.path.join(HERE, "english.txt"), encoding="utf-8").read().split() if w]
assert len(WORDLIST) == 2048, f"wordlist has {len(WORDLIST)} words"

TWEET_W = 1796499166  # 2026-12-05 19:32:46 UTC
TWEET_P = 1796395853  # 2026-12-04 14:50:53 UTC


# ---------------------------------------------------------------- schemes
def s_randrange(t):
    r = random.Random(t)
    return " ".join(WORDLIST[r.randrange(2048)] for _ in range(12))


def s_randint(t):
    r = random.Random(t)
    return " ".join(WORDLIST[r.randint(0, 2047)] for _ in range(12))


def s_choices(t):
    r = random.Random(t)
    return " ".join(r.choices(WORDLIST, k=12))


def s_sample(t):
    r = random.Random(t)
    return " ".join(r.sample(WORDLIST, 12))


def s_shuffle(t):
    r = random.Random(t)
    wl = WORDLIST[:]
    r.shuffle(wl)
    return " ".join(wl[:12])


def _entropy_to_mnemonic(ent):
    """Standard BIP39: 128-bit entropy -> 12 words with checksum.

    Integer arithmetic instead of building a 132-character binary string and
    slicing it twelve times: 1.4 us vs 2.7 us, verified identical on the BIP39
    vectors (0x00 -> abandon..about, 0x7f -> legal..yellow, 0xff -> zoo..wrong).
    """
    import hashlib
    h = hashlib.sha256(ent.to_bytes(16, "big")).digest()
    v = (ent << 4) | (h[0] >> 4)
    return " ".join([WORDLIST[(v >> s) & 0x7FF] for s in
                     (121, 110, 99, 88, 77, 66, 55, 44, 33, 22, 11, 0)])


def s_getrandbits(t):
    r = random.Random(t)
    return _entropy_to_mnemonic(r.getrandbits(128))


def s_getrandbits_raw(t):
    r = random.Random(t)
    return " ".join(WORDLIST[r.getrandbits(11) % 2048] for _ in range(12))


def s_numpy(t):
    try:
        import numpy as np
    except ImportError:
        return None
    rs = np.random.RandomState(int(t) % (2 ** 32))
    return " ".join(WORDLIST[int(i)] for i in rs.randint(0, 2048, 12))


def s_numpy_choice(t):
    try:
        import numpy as np
    except ImportError:
        return None
    rs = np.random.RandomState(int(t) % (2 ** 32))
    return " ".join(rs.choice(WORDLIST, 12))


# Seeding by a *string* or *bytes* timestamp is very common in quick scripts
# (`random.seed(str(time.time()))`), and it produces a completely different
# stream from seeding by the integer, so these are separate schemes rather
# than another seed form.
def s_seed_str(t):
    r = random.Random(str(t))
    return " ".join(WORDLIST[r.randrange(2048)] for _ in range(12))


def s_seed_str_float(t):
    r = random.Random(str(float(t)))
    return " ".join(WORDLIST[r.randrange(2048)] for _ in range(12))


def s_seed_bytes(t):
    r = random.Random(int(t).to_bytes(8, "big"))
    return " ".join(WORDLIST[r.randrange(2048)] for _ in range(12))


def s_seed_ns(t):
    r = random.Random(t * 1_000_000_000)
    return " ".join(WORDLIST[r.randrange(2048)] for _ in range(12))


def s_seed_hex(t):
    r = random.Random(hex(int(t)))
    return " ".join(WORDLIST[r.randrange(2048)] for _ in range(12))


def s_urandom_shuffle(t):
    """random.shuffle seeded by time, on a fresh copy of the wordlist."""
    r = random.Random(t)
    wl = WORDLIST[:]
    r.shuffle(wl)
    return " ".join(wl[:12])


SCHEMES = [
    ("py_randrange", s_randrange),
    ("py_randint", s_randint),
    ("py_choices", s_choices),
    ("py_sample", s_sample),
    ("py_shuffle", s_shuffle),
    ("py_getrandbits_bip39", s_getrandbits),
    ("py_getrandbits_raw", s_getrandbits_raw),
    ("numpy_randint", s_numpy),
    ("numpy_choice", s_numpy_choice),
    ("py_seed_str", s_seed_str),
    ("py_seed_str_float", s_seed_str_float),
    ("py_seed_bytes", s_seed_bytes),
    ("py_seed_ns", s_seed_ns),
    ("py_seed_hex", s_seed_hex),
]

# Web-stack generators. A challenge script from a VPN company is at least as
# likely to be PHP or Node as Python, and each generator yields a completely
# different sequence from the same timestamp. The LCG family is also ~10x
# cheaper than Python's random, which is what makes millisecond-granularity
# sweeps affordable.
try:
    import prng_web
    SCHEMES += list(prng_web.SCHEMES)
except Exception as _e:  # pragma: no cover
    print(f"warning: prng_web unavailable ({_e}); web PRNGs not covered", flush=True)

SCHEME_FN = {name: fn for name, fn in SCHEMES}

# Seeding variants applied to the integer timestamp. Kept as a name->function
# dict (not inline lambdas) because multiprocessing has to pickle job specs.
SEED_FORMS = [
    ("int_seconds", lambda t: t),
    ("ms", lambda t: t * 1000),
    ("us", lambda t: t * 1000000),
    ("float", lambda t: float(t)),
]
SEED_FN = {name: fn for name, fn in SEED_FORMS}


# ---------------------------------------------------------------- worker
def _worker(job):
    scheme_name, seed_name, t0, t1, which, out_path, hide, enc_names, oracle_kind, budget = job
    scheme_fn = SCHEME_FN[scheme_name]
    seed_fn = SEED_FN[seed_name]
    if oracle_kind == "address":
        import addroracle
    else:
        N, C = oracle.KEYS[which]
    E = oracle.E
    encs = [(n, f) for n, f in oracle.ENCODINGS if n in enc_names]
    hits = []
    checked = 0
    t_start = time.time()
    truncated = False
    for t in range(t0, t1):
        # Hard wall-clock budget. Long jobs on a shared free runner get
        # reclaimed mid-flight ("The operation was canceled") and the work is
        # lost silently, so stop early and report the shortfall instead.
        if budget and (time.time() - t_start) > budget:
            truncated = True
            break
        try:
            mn = scheme_fn(seed_fn(t))
        except Exception:
            # A generator that raises mid-run would silently shrink coverage.
            # Preflight already rejected combinations that raise at the window
            # start, so reaching here means something genuinely unexpected:
            # fail loudly rather than skip the timestamp.
            raise RuntimeError(
                f"{scheme_name}/{seed_name} raised at t={t}; refusing to skip "
                f"timestamps silently (would leave a hole in coverage)") from None
        if mn is None:
            raise RuntimeError(
                f"{scheme_name}/{seed_name} returned None at t={t}")
        if oracle_kind == "address":
            # Padding-blind ground truth: derive the wallet address and compare.
            # Works no matter how the seed was encrypted (raw, PKCS#1, OAEP).
            checked += 1
            try:
                path = addroracle.check(mn)
                if path:
                    hits.append((t, None if hide else mn))
                    with open(out_path, "a") as f:
                        if hide:
                            f.write(f"HIT {scheme_name} {seed_name} address {path} t={t}\n")
                        else:
                            f.write(f"HIT {scheme_name} {seed_name} address {path} t={t} {mn}\n")
            except Exception:
                pass
            if checked % 20000 == 0:
                el = time.time() - t_start
                print(f"  [{scheme_name}/{seed_name}] t={t} checked={checked:,} "
                      f"({checked/el:,.0f}/s)", flush=True)
            continue
        for enc_name, enc_fn in encs:
            try:
                m = int.from_bytes(enc_fn(mn), "big")
            except Exception:
                continue
            if m == 0 or m >= N:
                continue
            checked += 1
            if pow(mpz(m), E, N) == C:
                # The mnemonic is the prize, so never print it in a public CI log:
                # record only (scheme, form, t) and regenerate it offline.
                hits.append((t, None if hide else mn))
                with open(out_path, "a") as f:
                    if hide:
                        f.write(f"HIT {scheme_name} {seed_name} {enc_name} t={t}\n")
                    else:
                        f.write(f"HIT {scheme_name} {seed_name} {enc_name} t={t} {mn}\n")
        if checked % 200000 == 0 and checked:
            el = time.time() - t_start
            print(f"  [{scheme_name}/{seed_name}] t={t} checked={checked:,} "
                  f"({checked/el:,.0f}/s)", flush=True)
    if truncated:
        print(f"  TRUNCATED {scheme_name}/{seed_name}: stopped at t={t} "
              f"after {time.time()-t_start:.0f}s budget ({checked:,} checked)", flush=True)
    return (scheme_name, seed_name, checked, hits)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scheme", default="all")
    ap.add_argument("--seed-form", default="all")
    ap.add_argument("--which", default="W", choices=["W", "P"])
    ap.add_argument("--start", type=int, default=TWEET_W - 365 * 86400)
    ap.add_argument("--end", type=int, default=TWEET_W)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--out", default=os.path.join(HERE, "p1_hits.txt"))
    ap.add_argument("--no-mnemonic", action="store_true",
                    help="never write the mnemonic to the hit file/log (for public CI logs)")
    ap.add_argument("--encodings", default="plain",
                    help="comma list of oracle.ENCODINGS names, e.g. plain,entropy16,seed64")
    ap.add_argument("--oracle", default="modexp", choices=["modexp", "address"],
                    help="modexp: pow(m,e,N)==C (fast, needs raw encryption); "
                         "address: derive the wallet address (slower, padding-blind, definitive)")
    ap.add_argument("--only", default="",
                    help="comma list of scheme names to run (default: all)")
    ap.add_argument("--budget-seconds", type=float, default=0,
                    help="refuse to start (and stop early) if the estimated or elapsed "
                         "work exceeds this many seconds; 0 = no limit")
    args = ap.parse_args()

    if args.list:
        for i, (n, _) in enumerate(SCHEMES):
            print(f"  {i}: {n}")
        print("seed forms:", [n for n, _ in SEED_FORMS])
        return

    sel = SCHEMES if args.scheme == "all" else [SCHEMES[int(args.scheme)]]
    if args.only:
        want = [s.strip() for s in args.only.split(",") if s.strip()]
        known = {n for n, _ in SCHEMES}
        bad = [w for w in want if w not in known]
        if bad:
            sys.exit(f"unknown schemes {bad}")
        sel = [(n, f) for n, f in SCHEMES if n in want]
    forms = SEED_FORMS if args.seed_form == "all" else [f for f in SEED_FORMS if f[0] == args.seed_form]
    enc_names = [e.strip() for e in args.encodings.split(",") if e.strip()]
    known = {n for n, _ in oracle.ENCODINGS}
    bad = [e for e in enc_names if e not in known]
    if bad:
        sys.exit(f"unknown encodings {bad}; known: {sorted(known)}")

    span = args.end - args.start
    print(f"target={args.which} window={args.start}..{args.end} ({span:,} points)")
    print(f"schemes={[n for n, _ in sel]} forms={[n for n, _ in forms]} encodings={enc_names}")
    print(f"workers={args.workers}  candidates={span*len(sel)*len(forms):,}")

    # Preflight every (scheme, form) pair. A scheme that returns None (missing
    # optional dependency) or raises used to be swallowed by the worker's
    # except/continue, which silently shrank coverage and reported "no hit" for
    # a window that was never scanned. Refuse up front instead: an unusable
    # combination is a configuration error, not a result.
    broken = []
    for name, fn in sel:
        for fname, ffn in forms:
            try:
                probe = fn(ffn(args.start))
            except Exception as e:
                broken.append(f"{name}/{fname}: {type(e).__name__}: {e}")
                continue
            if probe is None:
                broken.append(f"{name}/{fname}: scheme unavailable (missing dependency?)")
            elif len(probe.split()) != 12:
                broken.append(f"{name}/{fname}: produced {len(probe.split())} words, expected 12")
    if broken:
        sys.exit("PREFLIGHT FAILED — these combinations cannot run:\n  "
                 + "\n  ".join(broken)
                 + "\nRefusing to start; nothing was scanned and no coverage was lost.")

    # Cost model from measurement, per candidate, in seconds. Guards against the
    # failure that actually happened: an item whose true cost was hours got
    # launched anyway, the runner was reclaimed mid-flight, and the work was
    # lost with no result and no coverage record.
    ORACLE_COST = {"modexp": 107e-6, "address": 5.17e-3}
    ENC_COST = {"plain": 0.1e-6, "nl": 0.1e-6, "crlf": 0.1e-6, "nul": 0.1e-6,
                "dashes": 0.3e-6, "commas": 0.2e-6,
                "entropy16": 1.5e-6, "seed64": 1150e-6}
    GEN_COST = {}
    for _n, _f in sel:
        try:
            _t0 = time.time()
            for _i in range(200):
                _f(1796374253000 + _i)
            GEN_COST[_n] = (time.time() - _t0) / 200
        except Exception:
            GEN_COST[_n] = 50e-6

    per_cand = sum(ENC_COST.get(e, 50e-6) for e in enc_names) + ORACLE_COST[args.oracle]
    worst_gen = max(GEN_COST.values()) if GEN_COST else 0.0
    per_cand += worst_gen
    est_total = span * len(sel) * len(forms) * per_cand / max(1, args.workers)
    print(f"per candidate ~{per_cand*1e6:.1f} us (gen {worst_gen*1e6:.1f} + enc + oracle)")
    print(f"estimated wall time: {est_total/60:.1f} min on {args.workers} workers")

    budget = args.budget_seconds
    if budget and est_total > budget:
        need = int(est_total / budget) + 1
        heavy_enc = [e for e in enc_names if ENC_COST.get(e, 0) > 1e-4]
        hint = (f"drop the expensive encoding ({heavy_enc})" if heavy_enc
                else "narrow the window or use fewer schemes")
        sys.exit(
            f"REFUSING: estimated {est_total/60:.1f} min exceeds the {budget/60:.1f} min budget.\n"
            f"Split the window into at least {need} shards, or {hint}.\n"
            f"Nothing was scanned; no coverage was silently lost."
        )

    jobs = []
    for scheme_name, _ in sel:
        for seed_name, _ in forms:
            # shard this (scheme, form) pair across workers by contiguous time slices
            n = args.workers
            step = max(1, span // n)
            for k in range(n):
                a = args.start + k * step
                b = args.end if k == n - 1 else args.start + (k + 1) * step
                jobs.append((scheme_name, seed_name, a, b, args.which, args.out,
                             args.no_mnemonic, enc_names, args.oracle, budget))

    total = 0
    found = []
    t0 = time.time()
    if args.workers <= 1:
        results = [_worker(j) for j in jobs]
    else:
        from multiprocessing import Pool
        with Pool(args.workers) as pool:
            results = pool.map(_worker, jobs)
    for name, form, cnt, hits in results:
        total += cnt
        found.extend(hits)
        if hits:
            print(f"*** HIT {name}/{form}: {hits}")
    dt = time.time() - t0
    print(f"checked {total:,} in {dt/60:.1f} min ({total/max(dt,1e-9):,.0f}/s)")
    # Coverage accounting: a run that stopped early must never look complete.
    expected = span * len(sel) * len(forms) * len(enc_names)
    cov = 100.0 * total / expected if expected else 100.0
    print(f"COVERAGE: {cov:.2f}% of {expected:,} expected candidates")
    if cov < 99.9:
        print("RESULT: INCOMPLETE — the window was NOT fully covered; rerun this item")
        sys.exit(3)
    print("RESULT:", "HIT — see " + args.out if found else "no hit in this window")


if __name__ == "__main__":
    main()
