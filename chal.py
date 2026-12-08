"""Published challenge data — the only constants the scan needs.

Both moduli and both ciphertexts are public: Windscribe posted them in the
announcement tweet. Nothing secret lives here; the seed never does.
"""
import base64
import os

from gmpy2 import mpz

_HERE = os.path.dirname(os.path.abspath(__file__))

E = 65537


def _read_int(name):
    """Find the modulus file next to us, or in the sibling repo checkout."""
    candidates = [
        os.path.join(_HERE, name),
        os.path.join(_HERE, "ecmfarm", name),
        os.path.join(_HERE, "..", "ecmfarm", name),
    ]
    for path in candidates:
        if os.path.exists(path):
            with open(path) as f:
                digits = "".join(ch for ch in f.read() if ch.isdigit())
            return mpz(int(digits))
    raise FileNotFoundError(f"{name} not found in {candidates}")


W_N = _read_int("n_w.txt")
P_N = _read_int("n_p.txt")

W_C = mpz(int.from_bytes(base64.b64decode(
    "qfdVS/wT1hRJ6Xkv09MbczQe2nq4w5JSML4EStsOYht43nLmzNYORFw0u5NvESq8YXyjQGb"
    "/Gv6qzs7dFEAhjqiILUl5piY/en6+sZIMI4NHSdBiIm1AehFZfH15AXbI3eEQM+uAbK2TZ"
    "8iC65NvuyWhYmRL3P/kr/TB8KDZg92icx6hST/NbfsuLAF0s69OcvD5ZYsNEckbzop+UoEE"
    "fHn3EgMqvl/YTOWXu81USxl2o4bEfSQvdqLqkMyz2aXPYZbZnFxQ4T7PUJ8ONODqSxDJ2uc8"
    "3CTIYfTGiIW1Zbhf5PcOrC849mMbPOIjpVLvwoAOZJLPM9sPLnwfy8AqMA=="
), "big"))

P_C = mpz(int.from_bytes(base64.b64decode(
    "LWzBMDoUwqR73KnvukHKQ8OUBC4tHHTlfmGkhPUqN2m6iK4+mA1AX2oEjmtTOtGQSSi2ag"
    "WRGREosXUsDF4gwedDDV0GFuocx3mVKFPARdz7Sd9duZSJk11pRj89SR2Y82z8aoFA9lk"
    "wQXTh+5KoibOg3//0jSyoTO2MiLEk7CYEoNS5053RBabFumJHyBEzNrh+i89Jd0HOyMaf"
    "keIyujRIh8WPM30S4xKkWMfQIZwDCoK83JQutV1TQTlwq1pfEousmTBTq76SHVeIMfvr"
    "PnBqhA7KSnLPsH8k7Ul4MBUgYn6wQWcv7+/yQdZvjrnglln5LqelY70+68PhUj+SpQ=="
), "big"))

KEYS = {"W": (W_N, W_C), "P": (P_N, P_C)}
