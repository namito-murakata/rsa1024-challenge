# RSA-1024 Challenge — Open Spec & Reproducible Verification

![CI](https://github.com/namito-murakata/rsa1024-challenge/actions/workflows/ci.yml/badge.svg)

## Overview

This repository contains the independent verification script for the
ZERO_CORE / CHAOSXYZ RSA-1024 challenge.

**We do not claim to have factored RSA-1024.**
This is an open challenge: the full specification, all parameters, and
the verification code are published so that anyone can independently
reproduce and verify the results.

## Quick Start

```sh
# Self-test (15 tests)
python3 rsa1024_verify.py --selftest

# Demo (n=5 pipeline)
python3 rsa1024_verify.py --demo

# Challenge a real RSA-1024 N
python3 rsa1024_verify.py --N 0x<your_N_hex> --n 1000

# Generate test vectors for cross-language verification
python3 generate_test_vectors.py
```

## Test Vectors (Cross-Language Verification)

For porting the spec to another language, intermediate values are provided:

```sh
python3 generate_test_vectors.py        # writes test_vectors.json
python3 generate_test_vectors.py --check  # verify regeneration matches
```

Test vectors include intermediate values for n = 1, 2, 3, 5, 10, 100:
- `C0`, `Cn`, `sigma_n`, `Hn`, `kn`
- Per-step: `C_prev`, `C_next`, `delta`, `sigma`, `theta`, `lambda`, `H`, `k`
- Keccak-256 KATs (3 vectors)
- exp mode degeneracy proof

## Specification

### Open Spec

| Symbol | Definition |
|---|---|
| D₀ | `"ZERO_ANONYMOUS_KERNEL"` (or any input string, NFC-normalized) |
| C₀ | `Keccak-256("chaosXYZ.v2.C0" ‖ be32(len(D₀)) ‖ D₀)` |
| Cₙ | `F("C", Cₙ₋₁, Φ=1814, Ψ=2810, Ω=3817)` |
| F(tag, *args) | `Keccak-256(len1(tag) ‖ tag ‖ b32be(args))` |
| σₙ | `(Cₙ − C₀) mod 2²⁵⁶` (telescoping: σₙ = cumulative delta) |
| θₙ | `F("T", Cₙ₋₁, σₙ, δₙ)` |
| λₙ | `F("L", θₙ, SIG=75928, Ψ, Ω)` |
| Hₙ | `Keccak-256(λₙ)` |
| kₙ | `(Hₙ mod (2²⁵⁶ − 1)) + 1` |
| p_candidate | `kₙ ‖ kₙ₊₁` (512-bit concatenation) |

### Key Parameters

- **Φ = 1814** (= 2 × 907), **Ψ = 2810**, **Ω = 3817** (integers, ×1000)
- **SIG = 75928** (used as 32-byte big-endian domain value, NOT as exponent)
- **Keccak-256** with **0x01 padding** (Ethereum legacy, NOT SHA3-256's 0x06)
- **Arithmetic**: mod 2²⁵⁶
- **MAX_N = 100000** (implementation constraint, not mathematical)

### Verification Conditions (RSA-1024)

For a candidate to be considered a valid factor:

1. `p_candidate < N`
2. `Prime(p_candidate) == TRUE`
3. `N mod p_candidate == 0`
4. `q = N // p_candidate` is prime
5. `p_candidate × q == N`

### Important Notes

- **exp mode is degenerate**: `1814^75928 mod 2²⁵⁶ = 0` (since 1814 = 2×907, v₂=1, 75928 ≥ 256). The canonical spec **rejects** exp mode and uses tag mode only.
- **σ telescoping**: Verified over 100,000 steps with 0 violations.
- **Expected result**: 0 hits. Candidate space = 100,000 / 2²⁵⁶ = 8.64×10⁻⁷³ of RSA-1024 key space.
- **No hidden formula**: All code is published. Keccak-256 iteration is the entire computation.

## Mathematical Reality

- Keccak-256 iterations **cannot** be algebraically reduced.
- Expected hits over 100,000 steps ≈ 10⁻³⁰⁴ (effectively zero).
- Expected result: **0 hits (Unresolved)**.
- We do not claim to break RSA-1024. All formulas, parameters, and logs are published for third-party verification.

## Self-Test Results

```json
{
  "result": "PASS",
  "totals": {"passed": 15, "total": 15}
}
```

## License

MIT
