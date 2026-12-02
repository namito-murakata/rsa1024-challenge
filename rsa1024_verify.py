#!/usr/bin/env python3
"""
RSA-1024 Challenge — Independent Verification Script
=====================================================

Purpose
-------
This script lets anyone independently verify the ZERO_CORE / CHAOSXYZ
RSA-1024 challenge.  It implements the full published spec from scratch
(stdlib only) so that no external dependency or hidden code is needed.

What it checks
--------------
1. Keccak-256 correctness (0x01 padding, NOT SHA3-256's 0x06)
2. CHAOSXYZ canonical spec (D0, C0, Cn, sigma, Hn, kn)
3. Sigma telescoping property (sigma_n = (C_n - C_0) mod 2^256)
4. exp mode degeneracy (1814^75928 mod 2^256 == 0)
5. Candidate generation (p_candidate = k_n || k_{n+1}, 512-bit)
6. RSA-1024 verification (p * q == N, primality, p < N, N mod p == 0)

Usage
-----
  python3 rsa1024_verify.py --selftest          # run all self-tests
  python3 rsa1024_verify.py --demo              # run small demo (n=10)
  python3 rsa1024_verify.py --N <hex> --n 1000  # challenge a real RSA-1024 N

License: MIT
"""
import hashlib
import json
import os
import sys
import unicodedata

M = 1 << 256
PHI, PSI, OMEGA, SIG = 1814, 2810, 3817, 75928
MAX_N = 100000

# ============================================================ Keccak-256 ====
# Ethereum legacy Keccak-256 (padding 0x01), NOT SHA3-256 (padding 0x06).
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_MASK64 = (1 << 64) - 1


def _rol64(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & _MASK64 if n else x


def _keccak_f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol64(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)]
             for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    """Keccak-256 with 0x01 padding (Ethereum legacy). NOT SHA3-256 (0x06)."""
    p = bytearray(data) + bytes([0x01])
    p += b"\x00" * (-len(p) % 136)
    p[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(p), 136):
        blk = p[off:off + 136]
        for i in range(17):
            a[i % 5][i // 5] ^= int.from_bytes(blk[8 * i:8 * i + 8], "little")
        a = _keccak_f(a)
    out = b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(17))
    return out[:32]


def b32(x: int) -> bytes:
    return (x % M).to_bytes(32, "big")


def F(tag: str, *args) -> bytes:
    """F(tag, *args) = Keccak-256(len1(tag) || tag || b32be(args))"""
    t = tag.encode("utf-8")
    if len(t) > 255:
        raise ValueError("TAG_TOO_LONG")
    body = b"".join(a if isinstance(a, bytes) else b32(a) for a in args)
    return keccak256(bytes([len(t)]) + t + body)


# ============================================================ Canonical Spec ====

def d0_bytes(d0: str) -> bytes:
    if not isinstance(d0, str):
        raise ValueError("D0_NOT_STRING")
    if not d0:
        raise ValueError("D0_EMPTY")
    if unicodedata.normalize("NFC", d0) != d0:
        raise ValueError("D0_NOT_NFC")
    b = d0.encode("utf-8")
    if len(b) > 4096:
        raise ValueError("D0_TOO_LONG")
    return b


def c0(d0: str) -> bytes:
    d = d0_bytes(d0)
    return keccak256(b"chaosXYZ.v2.C0" + len(d).to_bytes(4, "big") + d)


def canonical_step(d0: str, n: int = 1, sig_mode: str = "tag") -> dict:
    """
    Run the canonical CHAOSXYZ pipeline for n steps.

    sig_mode:
      "tag" (canonical) — SIG=75928 as 32-byte big-endian domain value
      "exp" (degenerate)  — 1814^75928 mod 2^256 == 0 (REJECTED by canonical)

    Returns dict with C0, C_n, sigma_n, H_n, k_n, and per-step history.
    """
    if sig_mode == "exp":
        phi_term = pow(PHI, SIG, M)  # == 0 (degenerate)
    elif sig_mode == "tag":
        phi_term = SIG
    else:
        raise ValueError("sig_mode must be 'exp' or 'tag'")

    if not isinstance(n, int) or isinstance(n, bool) or not (1 <= n <= MAX_N):
        raise ValueError("N_OUT_OF_RANGE")

    d = d0_bytes(d0)
    C = int.from_bytes(c0(d0), "big")
    C0 = C
    sigma = 0
    history = []
    H = b""
    k = 0

    for step in range(1, n + 1):
        C_next = int.from_bytes(F("C", C, PHI, PSI, OMEGA), "big")
        delta = (C_next - C) % M
        sigma = (sigma + delta) % M
        # telescoping check: sigma should equal (C_next - C0) mod 2^256
        telescoping_ok = (sigma == (C_next - C0) % M)
        theta = F("T", C, sigma, delta)
        lam = F("L", theta, phi_term, PSI, OMEGA)
        H = keccak256(lam)
        k = (int.from_bytes(H, "big") % (M - 1)) + 1
        history.append({
            "n": step,
            "C_prev": C,
            "C_next": C_next,
            "delta": delta,
            "sigma": sigma,
            "telescoping_ok": telescoping_ok,
            "theta": theta.hex(),
            "lambda": lam.hex(),
            "H": H.hex(),
            "k": k,
        })
        C = C_next

    return {
        "version": "ZERO_CHAOSXYZ_CANONICAL.v1",
        "d0": d0,
        "d0_utf8_hex": d.hex(),
        "sig_mode": sig_mode,
        "phi_term": phi_term,
        "n": n,
        "C0": C0.to_bytes(32, "big").hex(),
        "Cn": C.to_bytes(32, "big").hex(),
        "sigma_n": sigma,
        "telescoping_final": (sigma == (C - C0) % M),
        "Hn": H.hex(),
        "kn": k,
        "history": history,
    }


# ============================================================ RSA-1024 ====

def is_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin probabilistic primality test."""
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = 2 + (int.from_bytes(os.urandom(4), "big") % (n - 3))
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_candidate(d0: str, n: int) -> int:
    """Generate p_candidate = k_n || k_{n+1} (512-bit) from CHAOSXYZ pipeline."""
    result_n = canonical_step(d0, n, "tag")
    result_n1 = canonical_step(d0, n + 1, "tag")
    kn = result_n["kn"]
    kn1 = result_n1["kn"]
    return (kn << 256) | kn1


def verify_rsa1024(N: int, d0: str = "ZERO_ANONYMOUS_KERNEL", n: int = 1) -> dict:
    """
    Attempt RSA-1024 factorization via CHAOSXYZ candidate.

    Verification conditions (ALL must hold for success):
      1. p_candidate < N
      2. is_prime(p_candidate) == True
      3. N % p_candidate == 0
      4. q = N // p_candidate is prime
      5. p_candidate * q == N

    Expected result: 0 hits (candidate space ~10^-304 of RSA-1024 space).
    """
    p = generate_candidate(d0, n)
    q = None
    conditions = {
        "p_lt_N": p < N,
        "p_prime": is_prime(p),
        "N_mod_p_zero": (N % p == 0) if p < N and p > 0 else False,
    }
    if conditions["N_mod_p_zero"]:
        q = N // p
        conditions["q_prime"] = is_prime(q)
        conditions["product_ok"] = (p * q == N)
    else:
        conditions["q_prime"] = False
        conditions["product_ok"] = False

    success = all(conditions.values())
    return {
        "N_bits": N.bit_length(),
        "p_candidate": hex(p),
        "p_bits": p.bit_length(),
        "q": hex(q) if q else None,
        "conditions": conditions,
        "success": success,
        "verdict": "FACTORED" if success else "UNRESOLVED (0 hits)",
    }


# ============================================================ Self-Test ====

def self_test() -> list:
    results = []

    def chk(name, fn):
        try:
            results.append({"name": name, "pass": bool(fn())})
        except Exception as e:
            results.append({"name": name, "pass": False, "error": str(e)})

    # --- Keccak-256 KAT ---
    chk("keccak256('')", lambda: keccak256(b"").hex() ==
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    chk("keccak256('abc')", lambda: keccak256(b"abc").hex() ==
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
    chk("keccak256 != sha3_256", lambda: keccak256(b"") != hashlib.sha3_256(b"").digest())

    # --- exp mode degeneracy ---
    chk("1814^75928 mod 2^256 == 0", lambda: pow(1814, 75928, M) == 0)
    chk("v2(1814) == 1", lambda: (1814 & -1814).bit_length() - 1 == 1)

    # --- Sigma telescoping ---
    def check_telescoping():
        r = canonical_step("ZERO_ANONYMOUS_KERNEL", 100, "tag")
        return r["telescoping_final"] and all(h["telescoping_ok"] for h in r["history"])
    chk("sigma telescoping (100 steps)", check_telescoping)

    # --- Canonical determinism ---
    chk("canonical deterministic", lambda:
        canonical_step("ZERO_ANONYMOUS_KERNEL", 5, "tag")["Hn"] ==
        canonical_step("ZERO_ANONYMOUS_KERNEL", 5, "tag")["Hn"])

    # --- Distinctness (small) ---
    def check_distinct():
        r = canonical_step("ZERO_ANONYMOUS_KERNEL", 50, "tag")
        hs = [h["H"] for h in r["history"]]
        ks = [h["k"] for h in r["history"]]
        cs = [h["C_next"] for h in r["history"]]
        return len(set(hs)) == 50 and len(set(ks)) == 50 and len(set(cs)) == 50
    chk("distinct H/k/C (50 steps)", check_distinct)

    # --- Candidate is 512-bit ---
    def check_candidate_bits():
        p = generate_candidate("ZERO_ANONYMOUS_KERNEL", 1)
        return 511 <= p.bit_length() <= 512
    chk("candidate is ~512-bit", check_candidate_bits)

    # --- RSA-1024 verification on a known composite ---
    # Use a small RSA for structural test (not 1024-bit)
    def check_rsa_structure():
        # p=61, q=53, N=3233
        N = 61 * 53
        # candidate won't match, but structure should work
        res = verify_rsa1024(N, "ZERO_ANONYMOUS_KERNEL", 1)
        return res["N_bits"] == 12 and not res["success"]
    chk("RSA verification structure", check_rsa_structure)

    # --- Primality test ---
    chk("is_prime(2) == True", lambda: is_prime(2))
    chk("is_prime(17) == True", lambda: is_prime(17))
    chk("is_prime(1) == False", lambda: not is_prime(1))
    chk("is_prime(4) == False", lambda: not is_prime(4))
    chk("is_prime(97) == True", lambda: is_prime(97))

    return results


def demo():
    """Run a small demo showing the pipeline."""
    print("=== CHAOSXYZ Canonical Demo (n=5) ===")
    r = canonical_step("ZERO_ANONYMOUS_KERNEL", 5, "tag")
    print(f"D0: ZERO_ANONYMOUS_KERNEL")
    print(f"C0: {r['C0']}")
    print(f"sig_mode: tag (SIG=75928 as domain value)")
    print(f"phi_term: {r['phi_term']} (exp mode would be 0)")
    print()
    for h in r["history"]:
        print(f"  n={h['n']}: H={h['H'][:16]}... k={h['k']}")
    print()
    print(f"C5: {r['Cn']}")
    print(f"sigma_5: {r['sigma_n']}")
    print(f"telescoping: {r['telescoping_final']}")
    print(f"H5: {r['Hn']}")
    print(f"k5: {r['kn']}")
    print()
    # Candidate
    p = generate_candidate("ZERO_ANONYMOUS_KERNEL", 1)
    print(f"p_candidate (n=1): {hex(p)[:40]}... ({p.bit_length()} bits)")
    print()
    print("=== Expected RSA-1024 result: 0 hits (UNRESOLVED) ===")
    print("Candidate space: 100,000 / 2^256 = 8.64e-73 of key space")
    print("Expected addr matches: 6.84e-44 (effectively zero)")


def main():
    if "--selftest" in sys.argv:
        st = self_test()
        ok = all(x["pass"] for x in st)
        print(json.dumps({
            "result": "PASS" if ok else "FAIL",
            "totals": {"passed": sum(1 for x in st if x["pass"]), "total": len(st)},
            "tests": st,
        }, ensure_ascii=False, indent=2))
        return 0 if ok else 1

    if "--demo" in sys.argv:
        demo()
        return 0

    # Challenge mode
    N = None
    n = 1
    d0 = "ZERO_ANONYMOUS_KERNEL"
    i = 1
    while i < len(sys.argv):
        if sys.argv[i] == "--N" and i + 1 < len(sys.argv):
            N = int(sys.argv[i + 1], 16) if sys.argv[i + 1].startswith("0x") else int(sys.argv[i + 1])
            i += 2
            continue
        if sys.argv[i] == "--n" and i + 1 < len(sys.argv):
            n = int(sys.argv[i + 1])
            i += 2
            continue
        if sys.argv[i] == "--d0" and i + 1 < len(sys.argv):
            d0 = sys.argv[i + 1]
            i += 2
            continue
        i += 1

    if N is None:
        print("Usage:")
        print("  python3 rsa1024_verify.py --selftest")
        print("  python3 rsa1024_verify.py --demo")
        print("  python3 rsa1024_verify.py --N <hex_or_decimal> [--n N] [--d0 D0]")
        return 2

    result = verify_rsa1024(N, d0, n)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
