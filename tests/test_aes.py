import pytest

from attacks.aes_attack import AESAttacker
from ciphers.aes import AESCipher


@pytest.mark.parametrize(
    ("key_hex", "pt_hex", "ct_hex"),
    [
        # NIST FIPS 197 Appendix B
        (
            "2b7e151628aed2a6abf7158809cf4f3c",
            "3243f6a8885a308d313198a2e0370734",
            "3925841d02dc09fbdc118597196a0b32",
        ),
        # NIST FIPS 197 Appendix C.1 (AES-128)
        (
            "000102030405060708090a0b0c0d0e0f",
            "00112233445566778899aabbccddeeff",
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        ),
        # NIST FIPS 197 Appendix C.2 (AES-192)
        (
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "00112233445566778899aabbccddeeff",
            "dda97ca4864cdfe06eaf70a0ec0d7191",
        ),
        # NIST FIPS 197 Appendix C.3 (AES-256)
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "00112233445566778899aabbccddeeff",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
    ],
)
def test_aes_matches_nist_fips_197_vectors(key_hex, pt_hex, ct_hex):
    cipher = AESCipher()
    pt_bytes = bytes.fromhex(pt_hex)
    expected_ct = bytes.fromhex(ct_hex)

    actual_ct = cipher.encrypt_block(pt_bytes, key_hex)
    assert actual_ct == expected_ct
    assert cipher.decrypt_block(actual_ct, key_hex) == pt_bytes


@pytest.mark.parametrize("key_bits", [128, 192, 256])
@pytest.mark.parametrize(
    "plaintext",
    [
        "",
        "Sixteen byte msg",
        "Türkçe AES testi: ıİğüşöç 2026!",
        b"\x00\x01\x02\xff\xfe\xfdbinary-payload",
    ],
)
def test_aes_cbc_roundtrip(key_bits, plaintext):
    cipher = AESCipher()
    key = cipher.generate_key(key_bits)
    ct = cipher.encrypt(plaintext, key)

    expected = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
    assert cipher.decrypt_bytes(ct, key) == expected
    if isinstance(plaintext, str):
        assert cipher.decrypt(ct, key) == plaintext


def test_aes_validation_errors():
    cipher = AESCipher()
    valid_key = cipher.generate_key(128)

    with pytest.raises(ValueError, match="16, 24, or 32 bytes"):
        cipher.encrypt("hello", "00112233")
    with pytest.raises(ValueError, match="16 bytes"):
        cipher.encrypt("hello", valid_key, iv="abcd")
    with pytest.raises(ValueError, match="16-byte IV"):
        cipher.decrypt("00" * 16, valid_key)


def test_aes_cbc_padding_oracle_recovers_plaintext():
    cipher = AESCipher()
    key = cipher.generate_key(128)
    secret = "Padding oracle: exact block + Türkçe!"
    ct = cipher.encrypt(secret, key)

    def oracle(candidate: bytes) -> bool:
        try:
            cipher.decrypt_bytes(candidate, key)
            return True
        except ValueError:
            return False

    result = AESAttacker().crack(ct, mode="padding_oracle", oracle=oracle, timeout_sec=10)
    assert "error" not in result.metadata
    assert result.recovered_plaintext == secret
    assert result.metadata["padding_valid"] is True
    assert result.metadata["oracle_queries"] > 0


def test_aes_cbc_iv_reuse_detects_shared_prefix():
    cipher = AESCipher()
    key = cipher.generate_key(128)
    fixed_iv = cipher.generate_iv()

    msg1 = "HEADER-BLOCK-001secret-alpha-payload"
    msg2 = "HEADER-BLOCK-001public-other-payload"
    ct1 = cipher.encrypt(msg1, key, iv=fixed_iv)
    ct2 = cipher.encrypt(msg2, key, iv=fixed_iv)

    reused_res = AESAttacker().crack(
        ct1,
        mode="iv_reuse",
        other_ciphertext=ct2,
        known_plaintext=msg2,
    )
    assert "error" not in reused_res.metadata
    assert reused_res.metadata["iv_reused"] is True
    assert reused_res.metadata["shared_prefix_blocks"] == 1
    assert reused_res.recovered_plaintext == "HEADER-BLOCK-001"

    ct_fresh = cipher.encrypt(msg2, key)
    fresh_res = AESAttacker().crack(ct1, mode="iv_reuse", other_ciphertext=ct_fresh)
    assert fresh_res.metadata["iv_reused"] is False
    assert fresh_res.metadata["shared_prefix_blocks"] == 0
