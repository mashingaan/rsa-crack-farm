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

from coincurve import PrivateKey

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


def master_from_seed(seed):
    import hmac
    d = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return int.from_bytes(d[:32], "big"), d[32:]


def _pubkey(k_int):
    """Compressed public key bytes for private key k_int."""
    return PrivateKey(k_int.to_bytes(32, "big")).public_key.format(compressed=True)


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


# The overwhelmingly most common receive path for a bech32 wallet.
PRIMARY_PATH = [84 + HARDENED, HARDENED, HARDENED, 0, 0]
# A short set of alternates, tried only after the primary misses.
ALT_PATHS = [
    [84 + HARDENED, HARDENED, HARDENED, 0, 1],
    [84 + HARDENED, HARDENED, HARDENED, 1, 0],
    [49 + HARDENED, HARDENED, HARDENED, 0, 0],
    [44 + HARDENED, HARDENED, HARDENED, 0, 0],
    [HARDENED, 0, 0],
    [HARDENED, HARDENED, 0],
    [0, 0],
]


def mnemonic_to_seed(mnemonic, passphrase=""):
    return hashlib.pbkdf2_hmac("sha512", mnemonic.encode(), ("mnemonic" + passphrase).encode(), 2048, dklen=64)


def addr_for_path(mnemonic, path, passphrase=""):
    seed = mnemonic_to_seed(mnemonic, passphrase)
    k, chain = master_from_seed(seed)
    kk, _ = derive_path(k, chain, path)
    return bech32_encode("bc", 0, hash160(_pubkey(kk)))


def check(mnemonic, passphrase=""):
    """True if this mnemonic controls the target wallet on the primary path."""
    return addr_for_path(mnemonic, PRIMARY_PATH, passphrase) == TARGET


def selftest():
    """Must reproduce a published BIP84 address, else every negative is void."""
    mn = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    cases = [
        (PRIMARY_PATH, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"),
        (ALT_PATHS[0], "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"),
    ]
    ok = True
    for path, exp in cases:
        got = addr_for_path(mn, path)
        good = got == exp
        ok &= good
        print(f"  {'OK  ' if good else 'FAIL'} {got}  expected {exp}")
    return ok


if __name__ == "__main__":
    print("selftest:")
    if not selftest():
        sys.exit("SELFTEST FAILED")
    print("SELFTEST PASS")
    if len(sys.argv) > 1:
        mn = " ".join(sys.argv[1:])
        print("addr:", addr_for_path(mn, PRIMARY_PATH))
        print("target match:", check(mn))
