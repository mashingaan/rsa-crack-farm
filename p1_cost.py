"""Shared cost model, in seconds per candidate.

p1_plan (shard sizing) and p1_prng (pre-flight refusal) must use the same
numbers, or one will accept work the other knows does not fit. They cannot
import each other (p1_plan imports p1_prng), so the constants live here.

Measured on GitHub-hosted runners, not the dev box. Tier 4 (Dec 14) showed the
address oracle running at ~464 cand/s per 4-worker job => ~8.6 ms per
candidate, versus 3.8 ms measured locally; the local number let jobs start and
then die at 90% coverage. The modexp oracle measures ~107 us.
"""

# Oracle cost per candidate. The address oracle derives the wallet address
# across 17 derivation paths; the modexp oracle is one pow(m, e, N).
ORACLE_COST = {"modexp": 107e-6, "address": 9e-3}

# Plaintext encoding cost per candidate. The priciest are PBKDF2 (seed64) and
# the 128-bit entropy conversion.
ENC_COST = {"plain": 0.1e-6, "nl": 0.1e-6, "crlf": 0.1e-6, "nul": 0.1e-6,
            "dashes": 0.3e-6, "commas": 0.2e-6, "nl_join": 0.3e-6,
            "csv_space": 0.3e-6, "upper": 0.3e-6,
            "entropy16": 1.5e-6, "seed64": 1150e-6}

# Fallback generator cost per candidate when the runner measurement fails.
# Conservative: the slowest generator we would still accept.
GEN_COST_DEFAULT = 15e-6

# Safety factor on the offline cost model. The model cannot see runner
# variance, CPU contention or interpreter differences, so it must
# over-estimate rather than let a job be refused after it starts.
SAFETY = 1.6