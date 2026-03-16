#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include "sigma_protocol.h"

namespace sigma {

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
