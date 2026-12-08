#!/usr/bin/env python3
"""Fast universal oracle: mnemonic -> address, padding-blind.

Uses coincurve (libsecp256k1 C bindings) for the point multiplication, which is
the only expensive part. Everything else is stdlib hashlib.

This oracle is the ground truth for the challenge: it does not care how the seed
was encrypted (raw, PKCS#1 v1.5, OAEP), only whether the candidate mnemonic
controls the prize wallet.
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

TARGET = "bc1q9cw623fgvxxkgyn4cy2gqujtc0z7dv2w2v8qq3"
HARDENED = 0x80000000

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def bech32_encode(hrp, witver, witprog):
    data = [witver] + _convertbits(witprog, 8, 5)
    chk = _polymod(_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(chk >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)


def hash160(b):
    from Crypto.Hash import RIPEMD160
    return RIPEMD160.new(hashlib.sha256(b).digest()).digest()


# ---------------------------------------------------------------- secp256k1
# Own implementation on gmpy2 instead of coincurve: the C library failed to
# build on the runner (cffi metadata bug), and the dependency buys nothing —
# measurement showed PBKDF2 is 5.15 ms of the 5.36 ms total, so the EC part
# only has to stay under ~1 ms. Jacobian coordinates with gmpy2 clear that
# easily, and this keeps the repo to gmpy2 + pycryptodome, both already used.
import gmpy2
from gmpy2 import mpz as _mpz, invert as _invert

_P = _mpz(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F)
_N = _mpz(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141)
_GX = _mpz(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798)
_GY = _mpz(0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _jac_double(P_):
    X1, Y1, Z1 = P_
    if Y1 == 0:
        return (0, 0, 0)
    A = (X1 * X1) % _P
    B = (Y1 * Y1) % _P
    C = (B * B) % _P
    t = ((X1 + B) * (X1 + B) - A - C) % _P
    D = (2 * t) % _P
    E = (3 * A) % _P
    F = (E * E) % _P
    X3 = (F - 2 * D) % _P
    Y3 = (E * (D - X3) - 8 * C) % _P
    Z3 = (2 * Y1 * Z1) % _P
    return (X3, Y3, Z3)


def _jac_add(P1, P2):
    X1, Y1, Z1 = P1
    X2, Y2, Z2 = P2
    if Z1 == 0:
        return P2
    if Z2 == 0:
        return P1
    Z1Z1 = (Z1 * Z1) % _P
    Z2Z2 = (Z2 * Z2) % _P
    U1 = (X1 * Z2Z2) % _P
    U2 = (X2 * Z1Z1) % _P
    S1 = (Y1 * Z2 * Z2Z2) % _P
    S2 = (Y2 * Z1 * Z1Z1) % _P
    H = (U2 - U1) % _P
    if H == 0:
        if (S2 - S1) % _P == 0:
            return _jac_double(P1)
        return (0, 0, 0)
    I = (2 * H) * (2 * H) % _P
    J = (H * I) % _P
    r = (2 * (S2 - S1)) % _P
    V = (U1 * I) % _P
    X3 = (r * r - J - 2 * V) % _P
    Y3 = (r * (V - X3) - 2 * S1 * J) % _P
    Z3 = (((Z1 + Z2) * (Z1 + Z2) - Z1Z1 - Z2Z2) * H) % _P
    return (X3, Y3, Z3)


def _mul_g(k):
    """Affine (x, y) of k*G."""
    k = int(k) % int(_N)
    if k == 0:
        raise ValueError("zero scalar")
    result = (0, 0, 0)
    addend = (_GX, _GY, _mpz(1))
    while k:
        if k & 1:
            result = _jac_add(result, addend)
        addend = _jac_double(addend)
        k >>= 1
    X, Y, Z = result
    zi = _invert(Z, _P)
    zi2 = (zi * zi) % _P
    x = (X * zi2) % _P
    y = (Y * zi2 % _P) * zi % _P
    return x, y


def _pubkey_gmpy2(k_int):
    """Compressed public key bytes, pure gmpy2 Jacobian implementation."""
    x, y = _mul_g(k_int)
    prefix = b"\x03" if int(y) & 1 else b"\x02"
    return prefix + int(x).to_bytes(32, "big")


# Backend selection: libsecp256k1 is ~40x faster than the alternatives and the
# difference decides how wide a time window we can sweep, so prefer it. The
# fallbacks exist because coincurve's cffi dependency sometimes fails to build
# on a fresh runner; the scan must never die for want of a speed optimisation.
BACKEND = "gmpy2"

try:
    from coincurve import PrivateKey as _CCPrivateKey
    _SER = None
    BACKEND = "coincurve"

    def _pubkey(k_int):
        return _CCPrivateKey(int(k_int).to_bytes(32, "big")).public_key.format(compressed=True)
except Exception:
    try:
        from cryptography.hazmat.primitives.asymmetric import ec as _ec
        from cryptography.hazmat.primitives.serialization import (
            Encoding as _Enc, PublicFormat as _PF)

        _CURVE = _ec.SECP256K1()

        def _pubkey(k_int):
            return _ec.derive_private_key(int(k_int), _CURVE).public_key().public_bytes(
                encoding=_Enc.X962, format=_PF.CompressedPoint)
        BACKEND = "cryptography"
    except Exception:
        _pubkey = _pubkey_gmpy2


def master_from_seed(seed):
    import hmac
    d = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return int.from_bytes(d[:32], "big"), d[32:]


def ckd_priv(k, chain, index):
    import hmac
    if index >= HARDENED:
        data = b"\x00" + k.to_bytes(32, "big") + index.to_bytes(4, "big")
    else:
        data = _pubkey(k) + index.to_bytes(4, "big")
    d = hmac.new(chain, data, hashlib.sha512).digest()
    il = int.from_bytes(d[:32], "big")
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    kk = (il + k) % n
    return kk, d[32:]


def derive_path(k, chain, path):
    for idx in path:
        k, chain = ckd_priv(k, chain, idx)
    return k, chain


# Derivation paths that a real wallet might use for a bc1q (P2WPKH) address.
#
# This list matters more than speed. The announcement tells the winner to "slap
# the 12 seed words into Electrum", and Electrum's native-segwit wallet derives
# receive addresses at m/0'/0/i -- NOT the BIP84 m/84'/0'/0'/0/i that most other
# wallets use. Checking only one path silently declares "no hit" for a seed that
# is in fact correct, so every candidate is tested against all of these.
#
# Paths are grouped by shared prefix so the prefix is derived once per candidate:
# that is the difference between ~30 point multiplications and ~60.
PATH_FAMILIES = [
    # (label, prefix, [(change, index), ...])
    ("bip84",    [84 + HARDENED, HARDENED, HARDENED],
     [(0, 0), (0, 1), (0, 2), (0, 3), (1, 0), (1, 1)]),
    ("electrum", [HARDENED],
     [(0, 0), (0, 1), (0, 2), (0, 3), (1, 0)]),
    ("bip49",    [49 + HARDENED, HARDENED, HARDENED], [(0, 0), (0, 1)]),
    ("bip44",    [44 + HARDENED, HARDENED, HARDENED], [(0, 0), (0, 1)]),
    ("legacy",   [], [(0, 0), (0, 1)]),
]

PRIMARY_PATH = PATH_FAMILIES[0][1] + [0, 0]
ALT_PATHS = [pf[1] + list(leaf) for pf in PATH_FAMILIES for leaf in pf[2] if
             pf[1] + list(leaf) != PRIMARY_PATH]


def mnemonic_to_seed(mnemonic, passphrase=""):
    return hashlib.pbkdf2_hmac("sha512", mnemonic.encode(), ("mnemonic" + passphrase).encode(), 2048, dklen=64)


def addr_for_path(mnemonic, path, passphrase=""):
    seed = mnemonic_to_seed(mnemonic, passphrase)
    k, chain = master_from_seed(seed)
    kk, _ = derive_path(k, chain, path)
    return bech32_encode("bc", 0, hash160(_pubkey(kk)))


def check(mnemonic, passphrase=""):
    """Return the derivation path that controls the target wallet, or None.

    Tries every path family, sharing the prefix derivation so the extra paths
    cost point multiplications only, not extra PBKDF2 rounds.
    """
    seed = mnemonic_to_seed(mnemonic, passphrase)
    k, chain = master_from_seed(seed)
    for label, prefix, leaves in PATH_FAMILIES:
        kp, cp = derive_path(k, chain, prefix)
        for change, index in leaves:
            kk, _ = derive_path(kp, cp, [change, index])
            if bech32_encode("bc", 0, hash160(_pubkey(kk))) == TARGET:
                return f"{label}:m/" + "/".join(
                    str(x - HARDENED) + "'" if x >= HARDENED else str(x)
                    for x in prefix + [change, index])
    return None


def check_bool(mnemonic, passphrase=""):
    return check(mnemonic, passphrase) is not None


def selftest():
    """Must reproduce published addresses, else every negative is void.

    Covers both the BIP84 path and the Electrum m/0'/0/i path, because the
    announcement points at Electrum and a wrong path means silent false negatives.
    """
    mn = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    cases = [
        (PRIMARY_PATH, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"),
        ([84 + HARDENED, HARDENED, HARDENED, 0, 1], "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"),
        ([HARDENED, 0, 0], "bc1qgv52mt89gpev6p56huggl970sppqkgftxakv7f"),
    ]
    ok = True
    for path, exp in cases:
        got = addr_for_path(mn, path)
        good = got == exp
        ok &= good
        label = "m/" + "/".join(
            str(x - HARDENED) + "'" if x >= HARDENED else str(x) for x in path)
        print(f"  {'OK  ' if good else 'FAIL'} {label:<20} {got} (expect {exp})")
    return ok


if __name__ == "__main__":
    print(f"EC backend: {BACKEND}")
    print("selftest:")
    if not selftest():
        sys.exit("SELFTEST FAILED")
    print("SELFTEST PASS")
    if len(sys.argv) > 1:
        mn = " ".join(sys.argv[1:])
        print("addr:", addr_for_path(mn, PRIMARY_PATH))
        print("target match:", check(mn))
