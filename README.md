# rsa-crack-farm

Free-cloud ECM farm for two public RSA-2048 challenges (Windscribe 0.1 BTC
and Proton VPN), run as GitHub Actions jobs so the local 12-core box stays
100% devoted to CADO-NFS.

- `n_w.txt` — Windscribe challenge modulus (617 digits, FactorDB status C)
- `n_p.txt` — Proton VPN challenge modulus (617 digits, FactorDB status C)
- `.github/workflows/ecm.yml` — GMP-ECM wave runner: 4 independent curves
  per job on a 4-vCPU runner; a curve is a stateless lottery ticket
  (N, sigma, B1, B2) — a hit anywhere ends the race immediately.
- `debs/` — gmp-ecm 7.0.4 + libecm1 Ubuntu debs, committed so every job
  `dpkg -x`s the exact binaries the local ECM chain uses (no toolchain,
  no network fetch, plus a smoke curve before the real work).

Dispatch: **Actions → ecm-farm → Run workflow**; `seed` must be distinct
per wave (it multiplies into every sigma).

Public repo ⇒ unlimited Actions minutes on the Free plan.

Pipeline after a factor: factors → `crack.py` (P·Q → 12-word BIP39 seed) →
`verify.py` (BIP32 + bech32 address match vs the published prize address).