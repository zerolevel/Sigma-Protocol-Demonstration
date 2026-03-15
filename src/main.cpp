#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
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

constexpr GroupParams kGroup{23, 11, 2, 4};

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

struct Random {
    explicit Random(u64 seed = 0xC0FFEEULL) : engine(seed) {}

    i64 scalar(i64 modulus) {
        std::uniform_int_distribution<i64> dist(0, modulus - 1);
        return dist(engine);
    }

    std::mt19937_64 engine;
};

struct KeyPair {
    i64 secret;
    i64 public_key;
};

KeyPair make_keypair(const GroupParams& group, Random& rng) {
    i64 secret = 0;
    while (secret == 0) {
        secret = rng.scalar(group.q);
    }
    return KeyPair{secret, pow_mod(group.g, secret, group.p)};
}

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

void print_group_info(const GroupParams& group) {
    std::cout << "Group parameters:\n";
    std::cout << "  p = " << group.p << '\n';
    std::cout << "  q = " << group.q << '\n';
    std::cout << "  g = " << group.g << " (order q subgroup generator)\n";
    std::cout << "  h = " << group.h << " (second base for DLEQ demo)\n";
}

void run_prove_dlog() {
    const GroupParams group = kGroup;
    Random rng(7);
    const KeyPair kp = make_keypair(group, rng);
    const i64 witness_randomness = 5;
    const i64 verifier_challenge = 8;
    const SchnorrTranscript transcript = schnorr_prove_interactive(
        group, kp.secret, witness_randomness, verifier_challenge
    );

    std::cout << "Interactive Schnorr identification\n";
    print_group_info(group);
    std::cout << "Prover secret x = " << kp.secret << '\n';
    std::cout << "Public key y = g^x mod p = " << kp.public_key << "\n\n";
    std::cout << "Transcript:\n";
    std::cout << "  commitment t = g^r mod p = " << transcript.commitment << '\n';
    std::cout << "  challenge c = " << transcript.challenge << '\n';
    std::cout << "  response s = r + c*x mod q = " << transcript.response << "\n\n";
    std::cout << "Verification: "
              << (schnorr_verify_interactive(group, kp.public_key, transcript) ? "PASS" : "FAIL")
              << '\n';

    SchnorrTranscript tampered = transcript;
    tampered.response = mod(tampered.response + 1, group.q);
    std::cout << "Tampered transcript (response + 1): "
              << (schnorr_verify_interactive(group, kp.public_key, tampered) ? "UNEXPECTED PASS"
                                                                            : "EXPECTED FAIL")
              << '\n';
}

void run_sign(const std::string& message) {
    const GroupParams group = kGroup;
    Random rng(11);
    const KeyPair kp = make_keypair(group, rng);
    const i64 nonce = 4;
    const SchnorrSignature sig = schnorr_sign(group, kp.secret, kp.public_key, message, nonce);

    std::cout << "Schnorr signature via Fiat-Shamir\n";
    print_group_info(group);
    std::cout << "Message: " << message << '\n';
    std::cout << "Secret x = " << kp.secret << '\n';
    std::cout << "Public key y = " << kp.public_key << "\n\n";
    std::cout << "Signature:\n";
    std::cout << "  R = " << sig.commitment << '\n';
    std::cout << "  c = H(g, y, R, m) mod q = " << sig.challenge << '\n';
    std::cout << "  s = k + c*x mod q = " << sig.response << "\n\n";
    std::cout << "Verification on original message: "
              << (schnorr_verify(group, kp.public_key, message, sig) ? "PASS" : "FAIL") << '\n';
    std::cout << "Verification on tampered message: "
              << (schnorr_verify(group, kp.public_key, message + "!", sig) ? "UNEXPECTED PASS"
                                                                            : "EXPECTED FAIL")
              << '\n';
}

void run_verify(const std::string& message) {
    const GroupParams group = kGroup;
    Random rng(11);
    const KeyPair kp = make_keypair(group, rng);
    const i64 nonce = 4;
    const SchnorrSignature sig = schnorr_sign(group, kp.secret, kp.public_key, message, nonce);

    std::cout << "Standalone verification demo\n";
    std::cout << "Public key y = " << kp.public_key << '\n';
    std::cout << "Message: " << message << '\n';
    std::cout << "Signature (R, c, s) = (" << sig.commitment << ", " << sig.challenge << ", "
              << sig.response << ")\n";
    std::cout << "Verify: " << (schnorr_verify(group, kp.public_key, message, sig) ? "PASS" : "FAIL")
              << '\n';

    SchnorrSignature tampered = sig;
    tampered.challenge = mod(tampered.challenge + 1, group.q);
    std::cout << "Verify tampered signature: "
              << (schnorr_verify(group, kp.public_key, message, tampered) ? "UNEXPECTED PASS"
                                                                          : "EXPECTED FAIL")
              << '\n';
}

void run_prove_equal() {
    const GroupParams group = kGroup;
    Random rng(19);
    const KeyPair kp = make_keypair(group, rng);
    const DleqStatement stmt{
        group.g,
        group.h,
        pow_mod(group.g, kp.secret, group.p),
        pow_mod(group.h, kp.secret, group.p),
    };
    const i64 nonce = 3;
    const DleqProof proof = dleq_prove(group, stmt, kp.secret, nonce);

    std::cout << "Proof of equality of discrete logs (DLEQ)\n";
    print_group_info(group);
    std::cout << "Secret x = " << kp.secret << '\n';
    std::cout << "Target 1 = g^x mod p = " << stmt.target_1 << '\n';
    std::cout << "Target 2 = h^x mod p = " << stmt.target_2 << "\n\n";
    std::cout << "Proof:\n";
    std::cout << "  a1 = g^k mod p = " << proof.commitment_1 << '\n';
    std::cout << "  a2 = h^k mod p = " << proof.commitment_2 << '\n';
    std::cout << "  c = H(statement, commitments) mod q = " << proof.challenge << '\n';
    std::cout << "  s = k + c*x mod q = " << proof.response << "\n\n";
    std::cout << "Verification: " << (dleq_verify(group, stmt, proof) ? "PASS" : "FAIL") << '\n';

    DleqStatement tampered = stmt;
    tampered.target_2 = mul_mod(tampered.target_2, group.h, group.p);
    std::cout << "Tampered statement verification: "
              << (dleq_verify(group, tampered, proof) ? "UNEXPECTED PASS" : "EXPECTED FAIL")
              << '\n';
}

void print_usage(const char* argv0) {
    std::cout << "Usage:\n";
    std::cout << "  " << argv0 << " prove-dlog\n";
    std::cout << "  " << argv0 << " sign [message]\n";
    std::cout << "  " << argv0 << " verify [message]\n";
    std::cout << "  " << argv0 << " prove-equal\n";
}

}  // namespace sigma

int main(int argc, char** argv) {
    using namespace sigma;

    try {
        if (argc < 2) {
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }

        const std::string command = argv[1];
        const std::string default_message = "sigma-protocol-demo";

        if (command == "prove-dlog") {
            run_prove_dlog();
            return EXIT_SUCCESS;
        }
        if (command == "sign") {
            run_sign(argc >= 3 ? argv[2] : default_message);
            return EXIT_SUCCESS;
        }
        if (command == "verify") {
            run_verify(argc >= 3 ? argv[2] : default_message);
            return EXIT_SUCCESS;
        }
        if (command == "prove-equal") {
            run_prove_equal();
            return EXIT_SUCCESS;
        }

        print_usage(argv[0]);
        return EXIT_FAILURE;
    } catch (const std::exception& ex) {
        std::cerr << "error: " << ex.what() << '\n';
        return EXIT_FAILURE;
    }
}
