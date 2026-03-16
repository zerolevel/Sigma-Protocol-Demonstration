#pragma once

#include <cstdint>
#include <random>
#include <string>
#include <vector>

namespace sigma {

using i64 = std::int64_t;
using u64 = std::uint64_t;

struct GroupParams {
    i64 p;
    i64 q;
    i64 g;
    i64 h;
};

extern const GroupParams kGroup;

i64 mod(i64 value, i64 modulus);
i64 mul_mod(i64 a, i64 b, i64 modulus);
i64 pow_mod(i64 base, i64 exp, i64 modulus);
std::string join_fields(const std::vector<std::string>& fields);
i64 hash_to_scalar(const GroupParams& group, const std::vector<std::string>& fields);

struct Random {
    explicit Random(u64 seed = 0xC0FFEEULL);
    i64 scalar(i64 modulus);

    std::mt19937_64 engine;
};

struct KeyPair {
    i64 secret;
    i64 public_key;
};

KeyPair make_keypair(const GroupParams& group, Random& rng);

struct SchnorrTranscript {
    i64 commitment;
    i64 challenge;
    i64 response;
};

SchnorrTranscript schnorr_prove_interactive(
    const GroupParams& group,
    i64 secret,
    i64 witness_randomness,
    i64 verifier_challenge
);

bool schnorr_verify_interactive(
    const GroupParams& group,
    i64 public_key,
    const SchnorrTranscript& transcript
);

struct SchnorrSignature {
    i64 commitment;
    i64 challenge;
    i64 response;
};

SchnorrSignature schnorr_sign(
    const GroupParams& group,
    i64 secret,
    i64 public_key,
    const std::string& message,
    i64 nonce
);

bool schnorr_verify(
    const GroupParams& group,
    i64 public_key,
    const std::string& message,
    const SchnorrSignature& sig
);

struct DleqStatement {
    i64 base_1;
    i64 base_2;
    i64 target_1;
    i64 target_2;
};

struct DleqProof {
    i64 commitment_1;
    i64 commitment_2;
    i64 challenge;
    i64 response;
};

DleqProof dleq_prove(
    const GroupParams& group,
    const DleqStatement& stmt,
    i64 secret,
    i64 nonce
);

bool dleq_verify(const GroupParams& group, const DleqStatement& stmt, const DleqProof& proof);

}  // namespace sigma
