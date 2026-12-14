"""Single source of truth for turning a tier into concrete work items.

The workflow used to carry three near-identical copies of this logic (plan,
resolve, next). Every divergence between them was a potential silent gap: one
step computing a different item list from another means a window that looks
covered but is not. This module is imported by all three, so they cannot drift.

A "work item" is one (scheme, seed form, encoding, time slice) tuple. Splitting
each tier into time slices is what lets a small item list fill all 18 job slots
instead of leaving 48 of 72 cores idle.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import p1_prng as P

# Seed forms. On a millisecond grid only int_seconds is meaningful: it already
# seeds the generator with millisecond values, while 'ms' would multiply by 1000
# again and land in microseconds.
DEFAULT_FORM = "int_seconds"


def _split_csv(value):
    return [s.strip() for s in (value or "").split(",") if s.strip()]


def tier_params(tier_index, overrides=None):
    """Resolve a tier index into concrete scan parameters.

    Explicit overrides (from workflow inputs) win over the tier table, so a tier
    can be re-run with different settings without editing the queue.
    """
    import p1_tiers

    t = p1_tiers.get(tier_index)
    if t is None:
        return None

    params = {
        "name": t["name"],
        "start": t["start"],
        "end": t["end"],
        "oracle": t["oracle"],
        "only": t["only"],
        "encs": t["encs"],
        "shards": t["shards"],
        "count": t["count"],
        "budget": t["budget"],
        "form": DEFAULT_FORM,
    }
    for key, value in (overrides or {}).items():
        if value in (None, "", []):
            continue
        params[key] = value
    return params


def build_items(params):
    """Expand parameters into the ordered list of work items.

    Order is scheme-major so that a batch of `count` items covers whole schemes
    first: if a run is cut short, the missing work is a contiguous suffix rather
    than scattered holes across every scheme.

    Shards are raised automatically when a tier would otherwise exceed its
    per-job budget. Hand-written shard counts in the tier table are a trap: they
    are a second place to get the arithmetic wrong, and getting it wrong means
    either a refused run or, worse, a job that dies mid-window. Only the floor
    set in the table is honoured.
    """
    schemes = [n for n, _ in P.SCHEMES]
    if params["only"]:
        wanted = params["only"]
        schemes = [s for s in schemes if s in wanted]
        if not schemes:
            raise ValueError(f"no known scheme in {wanted}")

    form = params["form"]
    if form not in [n for n, _ in P.SEED_FORMS]:
        raise ValueError(f"unknown seed form {form}")

    start, end = int(params["start"]), int(params["end"])
    if end <= start:
        raise ValueError(f"empty window {start}..{end}")

    shards = max(1, int(params["shards"]))
    shards = max(shards, needed_shards(params))
    step = max(1, (end - start) // shards)

    items = []
    for scheme in schemes:
        for enc in params["encs"]:
            for k in range(shards):
                a = start + k * step
                b = end if k == shards - 1 else start + (k + 1) * step
                items.append((scheme, form, enc, a, b))
    return items


# Cost model, per candidate, in seconds. Measured, not guessed: the modexp is
# ~107 us, the address oracle ~3.8 ms across 17 paths, and the priciest
# encodings are PBKDF2 (seed64) and the entropy conversion.
ORACLE_COST = {"modexp": 107e-6, "address": 3.84e-3}
ENC_COST = {"plain": 0.1e-6, "nl": 0.1e-6, "crlf": 0.1e-6, "nul": 0.1e-6,
            "dashes": 0.3e-6, "commas": 0.2e-6, "nl_join": 0.3e-6,
            "csv_space": 0.3e-6, "upper": 0.3e-6,
            "entropy16": 1.5e-6, "seed64": 1150e-6}
GEN_COST_DEFAULT = 15e-6      # conservative: slowest affordable generator
PROCS_PER_JOB = 4

# Safety factor on the offline cost model. Measured on the runner, tier 4 came
# out at 64.9 min where this model predicted 48.3 -- a 35% underestimate. The
# model cannot see runner variance, CPU contention or interpreter differences,
# so it must over-estimate rather than let a job be refused after it starts.
SAFETY = 1.6


def needed_shards(params, procs=PROCS_PER_JOB):
    """How many time slices keep one job inside its wall-clock budget."""
    budget = float(params.get("budget") or 0)
    if budget <= 0:
        return 1
    span = int(params["end"]) - int(params["start"])
    enc = sum(ENC_COST.get(e, 50e-6) for e in params["encs"])
    per_cand = (GEN_COST_DEFAULT + enc + ORACLE_COST.get(params["oracle"], 1e-3)) * SAFETY
    per_point = per_cand / max(1, procs)
    need = int(span * per_point / budget) + 1
    return max(1, need)


def plan(tier_index, idx, count, overrides=None):
    """What this invocation should run, and what comes next."""
    params = tier_params(tier_index, overrides)
    if params is None:
        return None
    items = build_items(params)
    total = len(items)
    idx = max(0, int(idx))
    count = max(1, int(count))
    batch = list(range(idx, min(idx + count, total)))
    return {
        "params": params,
        "items": items,
        "matrix": batch,
        "nxt": idx + count,
        "total": total,
        "tier": tier_index,
    }


def next_tier(tier_index):
    import p1_tiers
    nxt = tier_index + 1
    return nxt if p1_tiers.get(nxt) is not None else None


def describe(params):
    schemes = params["only"] or [n for n, _ in P.SCHEMES]
    return (f"{params['name']}: {len(schemes)} schemes x {len(params['encs'])} enc "
            f"x {params['shards']} shards, window {params['start']}..{params['end']}, "
            f"oracle={params['oracle']}")
