#include "sigma_protocol.h"

#include <exception>
#include <iostream>
#include <string>

namespace {

using sigma::DleqProof;
using sigma::DleqStatement;
using sigma::GroupParams;
using sigma::KeyPair;
using sigma::Random;
using sigma::SchnorrSignature;
using sigma::SchnorrTranscript;
using sigma::i64;

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void test_group_helpers() {
    require(sigma::mod(-1, 11) == 10, "mod should wrap negatives");
    require(sigma::pow_mod(2, 11, 23) == 1, "generator should have order q");
    require(sigma::pow_mod(4, 11, 23) == 1, "second base should have order q");
}

void test_key_generation() {
    Random rng(42);
    const KeyPair kp = sigma::make_keypair(sigma::kGroup, rng);
    require(kp.secret > 0 && kp.secret < sigma::kGroup.q, "secret should be in [1, q-1]");
    require(
        kp.public_key == sigma::pow_mod(sigma::kGroup.g, kp.secret, sigma::kGroup.p),
        "public key should be g^x mod p"
    );
}

void test_interactive_schnorr_accepts_valid_transcript() {
    const GroupParams group = sigma::kGroup;
    const i64 secret = 7;
    const i64 public_key = sigma::pow_mod(group.g, secret, group.p);
    const SchnorrTranscript transcript = sigma::schnorr_prove_interactive(group, secret, 5, 8);
    require(
        sigma::schnorr_verify_interactive(group, public_key, transcript),
        "valid interactive Schnorr transcript should verify"
    );
}

void test_interactive_schnorr_rejects_tampered_transcript() {
    const GroupParams group = sigma::kGroup;
    const i64 secret = 7;
    const i64 public_key = sigma::pow_mod(group.g, secret, group.p);
    SchnorrTranscript transcript = sigma::schnorr_prove_interactive(group, secret, 5, 8);
    transcript.response = sigma::mod(transcript.response + 1, group.q);
    require(
        !sigma::schnorr_verify_interactive(group, public_key, transcript),
        "tampered interactive Schnorr transcript should fail"
    );
}

void test_fiat_shamir_signature_accepts_valid_signature() {
    const GroupParams group = sigma::kGroup;
    const i64 secret = 3;
    const i64 public_key = sigma::pow_mod(group.g, secret, group.p);
    const SchnorrSignature sig = sigma::schnorr_sign(group, secret, public_key, "hello", 4);
    require(
        sigma::schnorr_verify(group, public_key, "hello", sig),
        "valid Schnorr signature should verify"
    );
}

void test_fiat_shamir_signature_rejects_tampered_message() {
    const GroupParams group = sigma::kGroup;
    const i64 secret = 3;
    const i64 public_key = sigma::pow_mod(group.g, secret, group.p);
    const SchnorrSignature sig = sigma::schnorr_sign(group, secret, public_key, "hello", 4);
    require(
        !sigma::schnorr_verify(group, public_key, "hello!", sig),
        "signature should fail on a different message"
    );
}

void test_fiat_shamir_signature_rejects_tampered_challenge() {
    const GroupParams group = sigma::kGroup;
    const i64 secret = 3;
    const i64 public_key = sigma::pow_mod(group.g, secret, group.p);
    SchnorrSignature sig = sigma::schnorr_sign(group, secret, public_key, "hello", 4);
    sig.challenge = sigma::mod(sig.challenge + 1, group.q);
    require(
        !sigma::schnorr_verify(group, public_key, "hello", sig),
        "signature should fail when the challenge is modified"
    );
}

void test_dleq_accepts_valid_proof() {
    const GroupParams group = sigma::kGroup;
    const i64 secret = 3;
    const DleqStatement stmt{
        group.g,
        group.h,
        sigma::pow_mod(group.g, secret, group.p),
        sigma::pow_mod(group.h, secret, group.p),
    };
    const DleqProof proof = sigma::dleq_prove(group, stmt, secret, 3);
    require(sigma::dleq_verify(group, stmt, proof), "valid DLEQ proof should verify");
}

void test_dleq_rejects_tampered_statement() {
    const GroupParams group = sigma::kGroup;
    const i64 secret = 3;
    const DleqStatement stmt{
        group.g,
        group.h,
        sigma::pow_mod(group.g, secret, group.p),
        sigma::pow_mod(group.h, secret, group.p),
    };
    const DleqProof proof = sigma::dleq_prove(group, stmt, secret, 3);
    DleqStatement tampered = stmt;
    tampered.target_2 = sigma::mul_mod(tampered.target_2, group.h, group.p);
    require(!sigma::dleq_verify(group, tampered, proof), "tampered DLEQ statement should fail");
}

void test_dleq_rejects_tampered_response() {
    const GroupParams group = sigma::kGroup;
    const i64 secret = 3;
    const DleqStatement stmt{
        group.g,
        group.h,
        sigma::pow_mod(group.g, secret, group.p),
        sigma::pow_mod(group.h, secret, group.p),
    };
    DleqProof proof = sigma::dleq_prove(group, stmt, secret, 3);
    proof.response = sigma::mod(proof.response + 1, group.q);
    require(!sigma::dleq_verify(group, stmt, proof), "tampered DLEQ response should fail");
}

}  // namespace

int main() {
    try {
        test_group_helpers();
        test_key_generation();
        test_interactive_schnorr_accepts_valid_transcript();
        test_interactive_schnorr_rejects_tampered_transcript();
        test_fiat_shamir_signature_accepts_valid_signature();
        test_fiat_shamir_signature_rejects_tampered_message();
        test_fiat_shamir_signature_rejects_tampered_challenge();
        test_dleq_accepts_valid_proof();
        test_dleq_rejects_tampered_statement();
        test_dleq_rejects_tampered_response();
        std::cout << "All sigma protocol tests passed.\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "Test failure: " << ex.what() << '\n';
        return 1;
    }
}
