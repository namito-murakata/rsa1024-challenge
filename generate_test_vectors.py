#!/usr/bin/env python3
"""Generate test vectors for cross-language verification of CHAOSXYZ canonical spec.

Usage:
    python3 generate_test_vectors.py          # writes test_vectors.json
    python3 generate_test_vectors.py --check  # verify against existing test_vectors.json

These vectors let you verify a port of the spec to another language
by comparing intermediate values: C0, Cn, sigma_n, theta, lambda, H, k.
"""
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rsa1024_verify import canonical_step, keccak256, M


def generate():
    vectors = {}
    for n in [1, 2, 3, 5, 10, 100]:
        r = canonical_step("ZERO_ANONYMOUS_KERNEL", n, "tag")
        vectors[f"n={n}"] = {
            "D0": "ZERO_ANONYMOUS_KERNEL",
            "C0": r["C0"],
            "Cn": r["Cn"],
            "sigma_n": r["sigma_n"],
            "Hn": r["Hn"],
            "kn": r["kn"],
            "telescoping_final": r["telescoping_final"],
            "steps": [
                {
                    "n": h["n"],
                    "C_prev": hex(h["C_prev"]),
                    "C_next": h["C_next"],
                    "delta": h["delta"],
                    "sigma": h["sigma"],
                    "telescoping_ok": h["telescoping_ok"],
                    "theta": h["theta"],
                    "lambda": h["lambda"],
                    "H": h["H"],
                    "k": h["k"],
                }
                for h in r["history"]
            ],
        }

    vectors["keccak256_kat"] = [
        {"input": "", "hex": keccak256(b"").hex()},
        {"input": "abc", "hex": keccak256(b"abc").hex()},
        {"input": "ZERO_ANONYMOUS_KERNEL", "hex": keccak256(b"ZERO_ANONYMOUS_KERNEL").hex()},
    ]

    vectors["exp_mode"] = {
        "phi": 1814,
        "sig": 75928,
        "pow_result": pow(1814, 75928, M),
        "v2_1814": (1814 & -1814).bit_length() - 1,
    }

    return vectors


def main():
    vectors = generate()
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_vectors.json")

    if "--check" in sys.argv:
        with open(out_path) as f:
            existing = json.load(f)
        if existing == vectors:
            print("PASS: test_vectors.json matches generated vectors")
            return 0
        else:
            print("FAIL: test_vectors.json does not match")
            return 1

    with open(out_path, "w") as f:
        json.dump(vectors, f, indent=2, ensure_ascii=False)
    print(f"Written: {out_path}")
    print(f"  n values: 1, 2, 3, 5, 10, 100")
    print(f"  Keccak-256 KATs: 3")
    return 0


if __name__ == "__main__":
    sys.exit(main())
