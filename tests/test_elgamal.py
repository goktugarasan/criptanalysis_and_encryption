import random

from attacks.elgamal_attack import ElGamalAttacker
from ciphers.elgamal import ElGamalCipher


def test_elgamal_roundtrip_and_bsgs_crack():
    cipher = ElGamalCipher()
    attacker = ElGamalAttacker()

    pub, priv = cipher.generate_keypair(bits=24)
    plaintext = "ElGamal şifreleme testi! 123"
    ciphertext = cipher.encrypt(plaintext, pub)

    assert cipher.decrypt(ciphertext, priv) == plaintext

    result = attacker.crack(ciphertext, mode="bsgs", public_key=pub)
    assert result.recovered_key == priv["x"]
    assert result.recovered_plaintext == plaintext


def test_elgamal_nonce_reuse_crack():
    cipher = ElGamalCipher()
    attacker = ElGamalAttacker()

    # 64-bit prime: too large for BSGS, but instantly broken by nonce reuse
    pub, _ = cipher.generate_keypair(bits=64)
    reused_k = random.randrange(2, pub["p"] - 2)

    known_msg = "Known header message"
    secret_msg = "Gizli mesaj: 42!"

    known_ct = cipher.encrypt(known_msg, pub, fixed_nonce=reused_k)
    target_ct = cipher.encrypt(secret_msg, pub, fixed_nonce=reused_k)

    result = attacker.crack(
        target_ct,
        mode="nonce_reuse",
        public_key=pub,
        known_plaintext=known_msg,
        known_ciphertext=known_ct,
    )
    assert result.recovered_plaintext == secret_msg


def test_elgamal_invalid_ciphertexts_report_error():
    cipher = ElGamalCipher()
    attacker = ElGamalAttacker()

    pub, priv = cipher.generate_keypair(bits=16)

    bsgs_result = attacker.crack("not json", mode="bsgs", public_key=pub)
    assert bsgs_result.recovered_key == priv["x"]
    assert bsgs_result.recovered_plaintext is None
    assert "error" in bsgs_result.metadata

    nonce_result = attacker.crack(
        "not json",
        mode="nonce_reuse",
        public_key=pub,
        known_plaintext="abc",
        known_ciphertext="[[1, 2]]",
    )
    assert nonce_result.recovered_key is None
    assert nonce_result.recovered_plaintext is None
    assert "error" in nonce_result.metadata
