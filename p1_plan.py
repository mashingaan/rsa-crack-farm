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
    step = max(1, (end - start) // shards)

    items = []
    for scheme in schemes:
        for enc in params["encs"]:
            for k in range(shards):
                a = start + k * step
                b = end if k == shards - 1 else start + (k + 1) * step
                items.append((scheme, form, enc, a, b))
    return items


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
