import pytest

from attacks.columnar_transposition_attack import ColumnarTranspositionAttacker
from ciphers.columnar_transposition import ColumnarTranspositionCipher


@pytest.mark.parametrize(
    ("language", "plaintext", "key"),
    [
        ("en", "Meet me at the old bridge!", "ZEBRAS"),
        ("tr", "Şifreleme Türkçe harfleri korur.", "ZEBRA"),
        ("en", "A! b? C.", "BALLOON"),
        ("en", "", "KEY"),
    ],
)
def test_columnar_transposition_roundtrip(language, plaintext, key):
    cipher = ColumnarTranspositionCipher(language)
    ciphertext = cipher.encrypt(plaintext, key)

    assert cipher.decrypt(ciphertext, key) == plaintext


@pytest.mark.parametrize("key", ["", "123", "!!!"])
def test_columnar_transposition_rejects_empty_keyword(key):
    cipher = ColumnarTranspositionCipher()

    with pytest.raises(ValueError, match="Key must contain"):
        cipher.encrypt("HELLO", key)


def test_columnar_transposition_standard_vector():
    cipher = ColumnarTranspositionCipher()

    assert cipher.encrypt("WEAREDISCOVEREDFLEEATONCE", "ZEBRAS") == (
        "EVLNACDTESEAROFODEECWIREE"
    )


def test_columnar_transposition_attack_returns_ranked_candidates():
    plaintext = (
        "Columnar transposition rearranges the letters by writing a message in rows "
        "and reading its columns in the order determined by a keyword. "
        "Longer natural text gives language scoring more evidence."
    )
    ciphertext = ColumnarTranspositionCipher().encrypt(plaintext, "ZEBRA")

    result = ColumnarTranspositionAttacker().crack(
        ciphertext,
        max_key_length=5,
        timeout_sec=2,
        restarts=3,
        iterations=400,
        seed=7,
    )

    assert result.recovered_plaintext == plaintext
    assert result.recovered_key
    assert result.metadata["top_candidates"]
    assert result.metadata["top_candidates"][0]["width"] == 5
    assert result.metadata["candidates_evaluated"] > 0
    assert result.metadata["timed_out"] is False
    assert "canonical equivalent" in result.metadata["warning"].lower()


def test_columnar_transposition_attack_reports_short_text():
    result = ColumnarTranspositionAttacker().crack("A!!")

    assert result.metadata["error"] == "At least four valid letters are required."
