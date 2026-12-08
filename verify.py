"""Verify a cracked BIP39 seed: words -> seed -> HD addresses -> bech32 match.

Usage: python verify.py "word1 word2 ... word12"
Pure Python + pycryptodome (RipeMD160) + optional fetched BIP39 wordlist.
"""
import sys, hashlib, hmac
from Crypto.Hash import RIPEMD160

TARGET = "bc1q9cw623fgvxxkgyn4cy2gqujtc0z7dv2w2v8qq3"

# ---------- secp256k1 ----------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (Gx, Gy)


def pt_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        l = 3 * p[0] * p[0] * pow(2 * p[1], -1, P) % P
    else:
        l = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (l * l - p[0] - q[0]) % P
    y = (l * (p[0] - x) - p[1]) % P
    return (x, y)


def pt_mul(k, pt):
    r = None
    while k:
        if k & 1:
            r = pt_add(r, pt)
        pt = pt_add(pt, pt)
        k >>= 1
    return r


def ser256(k):
    return k.to_bytes(32, "big")


def ser32(i):
    return i.to_bytes(4, "big")


def pub_from_priv(k):
    return pt_mul(k, G)


def hash160(b):
    return RIPEMD160.new(hashlib.sha256(b).digest()).digest()


# ---------- bech32 ----------
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def convertbits(data, frombits, tobits, pad=True):
    acc, bits, ret = 0, 0, []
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
    data = [witver] + convertbits(witprog, 8, 5)
    checksum_input = bech32_hrp_expand(hrp) + data
    polymod = bech32_polymod(checksum_input + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)


def p2wpkh_address(pubkey_bytes):
    return bech32_encode("bc", 0, hash160(pubkey_bytes))


def compressed(pk):
    x, y = pk
    return b"\x02" + x.to_bytes(32, "big") if y % 2 == 0 else b"\x03" + x.to_bytes(32, "big")


# ---------- BIP32 ----------
def master_from_seed(seed):
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return int.from_bytes(I[:32], "big"), I[32:]


def ckd_priv(k, chain, index):
    if index >= 0x80000000:
        data = b"\x00" + ser256(k) + ser32(index)
    else:
        data = compressed(pub_from_priv(k)) + ser32(index)
    I = hmac.new(chain, data, hashlib.sha512).digest()
    IL = int.from_bytes(I[:32], "big")
    return (IL + k) % N, I[32:]


def derive_path(k, chain, path):
    for idx in path:
        k, chain = ckd_priv(k, chain, idx)
    return k


H = 0x80000000

# ---------- BIP39 ----------
def mnemonic_to_seed(mn, passphrase=""):
    return hashlib.pbkdf2_hmac("sha512", mn.encode("utf-8"),
                               ("mnemonic" + passphrase).encode("utf-8"), 2048)


def check_wordlist(mn):
    try:
        words = open("english.txt", encoding="utf-8").read().split()
    except OSError:
        return None
    ws = mn.split()
    unknown = [w for w in ws if w not in set(words)]
    if unknown:
        return f"unknown words: {unknown}"
    # checksum
    idx = [words.index(w) for w in ws]
    bits = "".join(f"{i:011b}" for i in idx)
    ent = bits[:-len(ws) // 3 * 4 // 3 * 3] if False else bits[:len(bits) - (len(ws) // 3)]
    ent_len = len(bits) - len(ws) // 3
    ent_bits, chk_bits = bits[:ent_len], bits[ent_len:]
    h = hashlib.sha256(int(ent_bits, 2).to_bytes(ent_len // 8, "big")).digest()
    ok = h[0] >> (8 - len(chk_bits)) == int(chk_bits, 2) if chk_bits else True
    return f"checksum {'OK' if ok else 'BAD'} ({ent_len} entropy bits)" if True else None


def main():
    mn = sys.argv[1] if len(sys.argv) > 1 else None
    if not mn:
        print("usage: python verify.py \"12 words\"")
        return
    print("words:", len(mn.split()))
    wl = check_wordlist(mn)
    print("wordlist:", wl if wl else "(english.txt not found)")
    seed = mnemonic_to_seed(mn)
    print("seed:", seed.hex()[:32], "...")
    k, chain = master_from_seed(seed)
    found = False
    paths = []
    for base in (44, 49, 84):
        for acct in range(3):
            for change in range(2):
                for i in range(10):
                    paths.append([base + H, H, acct * H + (acct and 1 or 0) * 0 + H * 0 + (H if False else 0), change, i])
    # simpler explicit paths
    paths = []
    for base in (44, 49, 84):
        for i in range(10):
            paths.append(([base + H, H, H, 0, i], f"m/{base}'/0'/0'/{i}"))
            paths.append(([base + H, H, H, 1, i], f"m/{base}'/0'/0'/1/{i}"))
    paths.append(([H, 0, 0], "m/0'/0/0"))
    paths.append(([0, 0], "m/0/0"))
    paths.append(([H, H], "m/0'/0'"))
    for path, label in paths:
        kk = derive_path(k, chain, path)
        addr = p2wpkh_address(compressed(pub_from_priv(kk)))
        if addr == TARGET:
            print(f"MATCH at {label}: {addr}")
            found = True
            break
    if not found:
        print("no match on tried paths; first few addresses:")
        for path, label in paths[:6]:
            kk = derive_path(k, chain, path)
            print(" ", label, p2wpkh_address(compressed(pub_from_priv(kk))))
        print("target:", TARGET)


if __name__ == "__main__":
    main()