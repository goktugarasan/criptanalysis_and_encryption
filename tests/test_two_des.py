import pytest

from attacks.two_des_attack import TwoDESAttacker
from ciphers.two_des import (
    TwoDESCipher,
    _key_schedule,
    _transform_block,
)


def test_des_matches_standard_known_answer_vector():
    key = bytes.fromhex("133457799BBCDFF1")
    plaintext = 0x0123456789ABCDEF

    subkeys = _key_schedule(key)
    ciphertext = _transform_block(plaintext, subkeys)

    assert ciphertext == 0x85E813540F0AB405
    assert _transform_block(ciphertext, tuple(reversed(subkeys))) == plaintext


@pytest.mark.parametrize(
    "plaintext",
    [
        "Double DES encrypts each block twice.",
        "Türkçe şifreleme: ıİğüşöç",
        b"\x00\x01\x02\xffbinary",
        "",
    ],
)
def test_two_des_roundtrip(plaintext):
    cipher = TwoDESCipher()
    keys = ("133457799BBCDFF1", "0E329232EA6D0D73")

    ciphertext = cipher.encrypt(plaintext, keys)

    assert cipher.decrypt_bytes(ciphertext, keys) == (
        plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
    )
    if isinstance(plaintext, str):
        assert cipher.decrypt(ciphertext, keys) == plaintext


def test_two_des_rejects_invalid_keys_and_ciphertext():
    cipher = TwoDESCipher()

    with pytest.raises(ValueError, match="two DES keys"):
        cipher.encrypt("text", ("133457799BBCDFF1",))
    with pytest.raises(ValueError, match="exactly 8 bytes"):
        cipher.encrypt("text", ("1234", "133457799BBCDFF1"))
    with pytest.raises(ValueError, match="complete 8-byte blocks"):
        cipher.decrypt("00", ("133457799BBCDFF1", "0E329232EA6D0D73"))


def test_two_des_meet_in_the_middle_recovers_reduced_key_pair():
    cipher = TwoDESCipher()
    keys = (
        cipher.key_from_index(0x5A, 8),
        cipher.key_from_index(0xC3, 8),
    )
    known_plaintext = "Known plaintext for the 2DES attack."
    target_plaintext = "Meet-in-the-middle recovered this message."
    known_ciphertext = cipher.encrypt(known_plaintext, keys)
    target_ciphertext = cipher.encrypt(target_plaintext, keys)

    result = TwoDESAttacker().crack(
        target_ciphertext,
        known_plaintext=known_plaintext,
        known_ciphertext=known_ciphertext,
        key_bits=8,
        timeout_sec=10,
    )

    assert result.recovered_plaintext == target_plaintext
    assert result.recovered_key == keys
    assert result.metadata["mode"] == "meet_in_the_middle"
    assert result.metadata["timed_out"] is False


def test_two_des_meet_in_the_middle_requires_matching_known_pair():
    cipher = TwoDESCipher()
    keys = cipher.generate_keypair(4)
    target = cipher.encrypt("target", keys)
    known_ciphertext = cipher.encrypt("other plaintext", keys)

    result = TwoDESAttacker().crack(
        target,
        known_plaintext="different text",
        known_ciphertext=known_ciphertext,
        key_bits=4,
        timeout_sec=10,
    )

    assert result.recovered_plaintext is None
    assert "No matching key pair" in result.metadata["error"]
