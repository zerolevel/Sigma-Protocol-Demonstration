#include "sigma_protocol.h"

#include <sstream>

namespace sigma {

const GroupParams kGroup{23, 11, 2, 4};

i64 mod(i64 value, i64 modulus) {
    i64 result = value % modulus;
    return result < 0 ? result + modulus : result;
}

i64 mul_mod(i64 a, i64 b, i64 modulus) {
    return mod(a * b, modulus);
}

i64 pow_mod(i64 base, i64 exp, i64 modulus) {
    i64 result = 1;
    i64 cur = mod(base, modulus);
    i64 e = exp;
    while (e > 0) {
        if (e & 1) {
            result = mul_mod(result, cur, modulus);
        }
        cur = mul_mod(cur, cur, modulus);
        e >>= 1;
    }
    return result;
}

std::string join_fields(const std::vector<std::string>& fields) {
    std::ostringstream out;
    for (std::size_t i = 0; i < fields.size(); ++i) {
        if (i != 0) {
            out << '|';
        }
        out << fields[i];
    }
    return out.str();
}

i64 hash_to_scalar(const GroupParams& group, const std::vector<std::string>& fields) {
    const std::string material = join_fields(fields);
    const u64 hash = std::hash<std::string>{}(material);
    return static_cast<i64>(hash % static_cast<u64>(group.q));
}

Random::Random(u64 seed) : engine(seed) {}

i64 Random::scalar(i64 modulus) {
    std::uniform_int_distribution<i64> dist(0, modulus - 1);
    return dist(engine);
}

KeyPair make_keypair(const GroupParams& group, Random& rng) {
    i64 secret = 0;
    while (secret == 0) {
        secret = rng.scalar(group.q);
    }
    return KeyPair{secret, pow_mod(group.g, secret, group.p)};
}

SchnorrTranscript schnorr_prove_interactive(
    const GroupParams& group,
    i64 secret,
    i64 witness_randomness,
    i64 verifier_challenge
) {
    const i64 commitment = pow_mod(group.g, witness_randomness, group.p);
    const i64 response = mod(witness_randomness + verifier_challenge * secret, group.q);
    return SchnorrTranscript{commitment, verifier_challenge, response};
}

bool schnorr_verify_interactive(
    const GroupParams& group,
    i64 public_key,
    const SchnorrTranscript& transcript
) {
    const i64 lhs = pow_mod(group.g, transcript.response, group.p);
    const i64 rhs = mul_mod(
        transcript.commitment,
        pow_mod(public_key, transcript.challenge, group.p),
        group.p
    );
    return lhs == rhs;
}

SchnorrSignature schnorr_sign(
    const GroupParams& group,
    i64 secret,
    i64 public_key,
    const std::string& message,
    i64 nonce
) {
    const i64 commitment = pow_mod(group.g, nonce, group.p);
    const i64 challenge = hash_to_scalar(
        group,
        {"schnorr-sign", std::to_string(group.p), std::to_string(group.q), std::to_string(group.g),
         std::to_string(public_key), std::to_string(commitment), message}
    );
    const i64 response = mod(nonce + challenge * secret, group.q);
    return SchnorrSignature{commitment, challenge, response};
}

bool schnorr_verify(
    const GroupParams& group,
    i64 public_key,
    const std::string& message,
    const SchnorrSignature& sig
) {
    const i64 recomputed_challenge = hash_to_scalar(
        group,
        {"schnorr-sign", std::to_string(group.p), std::to_string(group.q), std::to_string(group.g),
         std::to_string(public_key), std::to_string(sig.commitment), message}
    );
    if (recomputed_challenge != sig.challenge) {
        return false;
    }
    const i64 lhs = pow_mod(group.g, sig.response, group.p);
    const i64 rhs = mul_mod(sig.commitment, pow_mod(public_key, sig.challenge, group.p), group.p);
    return lhs == rhs;
}

DleqProof dleq_prove(
    const GroupParams& group,
    const DleqStatement& stmt,
    i64 secret,
    i64 nonce
) {
    const i64 commitment_1 = pow_mod(stmt.base_1, nonce, group.p);
    const i64 commitment_2 = pow_mod(stmt.base_2, nonce, group.p);
    const i64 challenge = hash_to_scalar(
        group,
        {"dleq", std::to_string(stmt.base_1), std::to_string(stmt.base_2),
         std::to_string(stmt.target_1), std::to_string(stmt.target_2),
         std::to_string(commitment_1), std::to_string(commitment_2)}
    );
    const i64 response = mod(nonce + challenge * secret, group.q);
    return DleqProof{commitment_1, commitment_2, challenge, response};
}

bool dleq_verify(const GroupParams& group, const DleqStatement& stmt, const DleqProof& proof) {
    const i64 recomputed_challenge = hash_to_scalar(
        group,
        {"dleq", std::to_string(stmt.base_1), std::to_string(stmt.base_2),
         std::to_string(stmt.target_1), std::to_string(stmt.target_2),
         std::to_string(proof.commitment_1), std::to_string(proof.commitment_2)}
    );
    if (recomputed_challenge != proof.challenge) {
        return false;
    }

    const i64 lhs_1 = pow_mod(stmt.base_1, proof.response, group.p);
    const i64 rhs_1 = mul_mod(
        proof.commitment_1,
        pow_mod(stmt.target_1, proof.challenge, group.p),
        group.p
    );
    const i64 lhs_2 = pow_mod(stmt.base_2, proof.response, group.p);
    const i64 rhs_2 = mul_mod(
        proof.commitment_2,
        pow_mod(stmt.target_2, proof.challenge, group.p),
        group.p
    );

    return lhs_1 == rhs_1 && lhs_2 == rhs_2;
}

}  // namespace sigma
