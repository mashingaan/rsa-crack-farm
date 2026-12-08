"""The p1 scan queue: an ordered list of tiers, each a self-contained sweep.

The workflow walks this list automatically. A tier is done when every work item
in it reports 100% coverage, then the next tier starts on its own. That is what
makes the scan unattended: no human dispatch per batch, and no silent gaps
between tiers.

Ordering principle: most probable first. A seed made from a timestamp is most
likely a Python or JS one-liner run in the hours before the announcement, at
millisecond granularity, encrypting the mnemonic string as-is. Each tier widens
one dimension from that centre.

Fields:
  name    label for logs
  start   window start (unix ms for an ms grid, seconds for a 1 s grid)
  end     window end
  oracle  'modexp' (fast, needs raw encryption) or 'address' (definitive)
  only    scheme names, or None for all
  encs    plaintext encodings
  shards  time slices per work item, to fill every job slot
  count   work items per invocation
  budget  per-job wall-clock budget, seconds
"""

TWEET = 1796499166          # 2026-12-05 19:32:46 UTC
PROTON = 1796395853         # 2026-12-04 14:50:53 UTC
FUNDING = 1796433544        # 2026-12-05 01:19:04 UTC  (wallet funded)
NOV1 = 1793491200
DEC1 = 1796083200

# Generators that are cheap enough for a millisecond grid.
FAST = ["c_ansi", "c_glibc", "java_lcg", "js_9301", "js_parkmiller", "msvc",
        "py_choices", "py_getrandbits_bip39", "py_getrandbits_raw",
        "py_randbits_11", "py_randint", "py_randrange", "py_sample",
        "py_seed_bytes", "py_seed_hex", "py_seed_ns", "py_seed_str",
        "py_seed_str_float"]

# The generators a quick challenge script would realistically use.
LIKELY = ["js_9301", "js_parkmiller", "c_glibc", "c_ansi", "msvc", "java_lcg",
          "py_randrange", "py_randint", "py_choices", "py_getrandbits_bip39"]

TIERS = [
    # 1. Tight window, millisecond grid, every affordable scheme, plaintext as-is.
    #    This is the single most likely cell: made after Proton's dare, before the
    #    wallet was funded, at ms resolution, mnemonic encrypted raw.
    dict(name="ms-tight-plain",
         start=FUNDING * 1000 - 59291 * 1000, end=FUNDING * 1000 + 3600 * 1000,
         oracle="modexp", only=FAST, encs=["plain"], shards=1, count=18, budget=3000),

    # 2. Same window, 128-bit entropy as the plaintext instead of the words.
    dict(name="ms-tight-entropy",
         start=FUNDING * 1000 - 59291 * 1000, end=FUNDING * 1000 + 3600 * 1000,
         oracle="modexp", only=FAST, encs=["entropy16"], shards=1, count=18, budget=3000),

    # 3. Wider: the whole day of Dec 1 onward, likely schemes only (cost control),
    #    mnemonic string, ms grid. Covers a challenge prepared days in advance.
    dict(name="ms-dec1-plain",
         start=DEC1 * 1000, end=TWEET * 1000,
         oracle="modexp", only=LIKELY, encs=["plain"], shards=1, count=18, budget=3000),

    # 4. Same window, entropy plaintext.
    dict(name="ms-dec1-entropy",
         start=DEC1 * 1000, end=TWEET * 1000,
         oracle="modexp", only=LIKELY, encs=["entropy16"], shards=1, count=18, budget=3000),

    # 5. 1-second grid back to Nov 1 with the definitive address oracle: padding
    #    agnostic, so it catches a seed even if PKCS#1 or OAEP was used.
    dict(name="s-nov1-address",
         start=NOV1, end=TWEET,
         oracle="address", only=None, encs=["plain"], shards=1, count=18, budget=3000),

    # 6. Wider ms grid, one week before the tweet, likely schemes, plaintext.
    #    Shards keep each job under the 355-minute cap.
    dict(name="ms-week-plain",
         start=(TWEET - 7 * 86400) * 1000, end=TWEET * 1000,
         oracle="modexp", only=LIKELY, encs=["plain"], shards=6, count=18, budget=3000),

    # 7. Final broad sweep: Nov 1 -> tweet at ms resolution, likely schemes.
    #    24 shards => ~44 min per job instead of 17 h.
    dict(name="ms-nov1-plain",
         start=NOV1 * 1000, end=TWEET * 1000,
         oracle="modexp", only=LIKELY, encs=["plain"], shards=24, count=18, budget=3000),
]


def get(index):
    if 0 <= index < len(TIERS):
        return TIERS[index]
    return None
