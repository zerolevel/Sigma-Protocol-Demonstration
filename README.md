# Sigma-Protocol Demo in C++

This project demonstrates three classic sigma-protocol constructions over a small discrete-log group using plain C++:

- Interactive Schnorr identification
- Schnorr signatures via the Fiat-Shamir transform
- Proof of equality of discrete logs (DLEQ / DH-tuple proof)

The implementation is intentionally minimal and educational. It uses a tiny subgroup of integers modulo a prime so the transcript values are easy to inspect by hand.

The project is split into:

- a reusable protocol library in `src/sigma_protocol.h` and `src/sigma_protocol.cpp`
- a CLI demo in `src/main.cpp`
- a unit test binary in `tests/test_sigma.cpp`

## What This Shows

The demo builds a cyclic group API over integers modulo `p`, then uses it to show:

- A prover convincing a verifier that it knows `x` such that `y = g^x mod p`
- Turning the interactive Schnorr protocol into a signature by deriving the challenge from a hash
- Proving that two public values share the same hidden exponent without revealing that exponent
- Verification and negative tests, where tampering with the transcript or message causes failure

## Group Parameters

The demo uses a small subgroup:

- `p = 23`
- `q = 11`
- `g = 2`
- `h = 4`

Here `g` and `h` both lie in the subgroup of order `q`. This is not secure for production cryptography; it is only chosen so the arithmetic stays small and readable.

## Build

Requirements:

- A C++17 compiler
- CMake 3.16+

Build commands:

```bash
cmake -S . -B build
cmake --build build
```

This produces:

```bash
./build/demo
./build/test_sigma
```

## Run Tests

After building, run either the test binary directly:

```bash
./build/test_sigma
```

Or run the registered CTest suite:

```bash
ctest --test-dir build --output-on-failure
```

The unit tests cover:

- modular arithmetic helpers and subgroup properties
- key generation
- valid interactive Schnorr transcripts
- rejection of tampered Schnorr transcripts
- valid Fiat-Shamir signatures
- rejection of modified messages and modified signature fields
- valid DLEQ proofs
- rejection of tampered DLEQ statements and responses

## Commands

### Interactive Schnorr proof

```bash
./build/demo prove-dlog
```

This prints:

- the group parameters
- the prover secret and public key
- the transcript `(t, c, s)`
- a verification result
- a tampered transcript test that must fail

### Schnorr signature via Fiat-Shamir

```bash
./build/demo sign
./build/demo sign "hello"
```

This prints:

- the message
- the public key
- the signature `(R, c, s)`
- verification on the original message
- verification on a modified message, which must fail

### Signature verification demo

```bash
./build/demo verify
./build/demo verify "hello"
```

This reconstructs a demo signature, verifies it, then modifies one signature field and shows that verification fails.

### Equality of discrete logs

```bash
./build/demo prove-equal
```

This proves knowledge of one secret `x` such that:

- `Y1 = g^x mod p`
- `Y2 = h^x mod p`

The output includes the DLEQ proof transcript and a negative test where one target is tampered with.

## Protocol Summary

### 1. Interactive Schnorr identification

Public statement:

- group `(G, q, g)`
- public key `y = g^x`

Protocol:

1. Prover samples random `r` and sends `t = g^r`
2. Verifier sends random challenge `c`
3. Prover responds with `s = r + c*x mod q`
4. Verifier checks `g^s = t * y^c`

### 2. Fiat-Shamir Schnorr signature

Replace the verifier’s random challenge with:

- `c = H(g, y, R, m) mod q`

Then the signer outputs:

- `R = g^k`
- `s = k + c*x mod q`

Verification recomputes `c` from the message and checks:

- `g^s = R * y^c`

### 3. Equality of discrete logs (DLEQ)

For bases `g1`, `g2` and public values `y1 = g1^x`, `y2 = g2^x`, the prover shows both use the same secret `x`.

Protocol transcript:

- commitments `a1 = g1^k`, `a2 = g2^k`
- challenge `c = H(statement, commitments) mod q`
- response `s = k + c*x mod q`

Verifier checks:

- `g1^s = a1 * y1^c`
- `g2^s = a2 * y2^c`

## Notes

- The code uses `std::hash` to derive Fiat-Shamir challenges. That is acceptable for a toy demo, but not for real cryptographic use.
- The nonces are fixed in the CLI so the output is deterministic and easy to compare between runs.
- The unit tests call the protocol library directly rather than parsing CLI output, which keeps the coverage focused on proof and verification logic.
- If you want to upgrade this into a real cryptographic implementation, the natural next step is to replace the toy modular group with a proper prime-order group or elliptic-curve library and use a real hash function.
