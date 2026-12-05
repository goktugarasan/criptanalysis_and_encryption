import json

import pytest

from attacks.hill_attack import HillAttacker
from ciphers.hill import HillCipher


KEYS = {2: [[3, 3], [2, 5]], 3: [[6, 24, 1], [13, 16, 10], [20, 17, 15]]}


@pytest.mark.parametrize("language", ["en", "tr"])
@pytest.mark.parametrize("size", [2, 3])
def test_hill_roundtrip_formatting_and_padding(language, size):
    cipher = HillCipher(language)
    for text in ["", "123!? 🙂", "A", "AB", "ABC", "ABCD", "ABCABC",
                 "Hello, World! 2026", "İyi günler! Işık, çığ, ÖÜŞ; 42 🙂", "Ends in BBCCC"]:
        encrypted = cipher.encrypt(text, KEYS[size])
        assert cipher.decrypt(encrypted, KEYS[size]) == text
        letters = cipher.lang.normalize_letters(text)
        if letters:
            extra = size - len(letters) % size
            assert len(encrypted) == len(text) + extra
            assert len(cipher.lang.normalize_letters(encrypted)) % size == 0
            for plain, hidden in zip(text, encrypted):
                if plain in cipher.lang.upper:
                    assert hidden in cipher.lang.upper
                elif plain in cipher.lang.lower:
                    assert hidden in cipher.lang.lower
                else:
                    assert hidden == plain


def test_hill_standard_vectors_without_padding():
    cipher = HillCipher()
    assert cipher.encrypt("HELP", KEYS[2], padding=False) == "HIAT"
    assert cipher.decrypt("HIAT", KEYS[2], padding=False) == "HELP"
    assert cipher.encrypt("ACT", KEYS[3], padding=False) == "POH"
    assert cipher.decrypt("POH", KEYS[3], padding=False) == "ACT"


@pytest.mark.parametrize("language", ["en", "tr"])
@pytest.mark.parametrize("size", [2, 3])
def test_hill_random_keys_have_exact_modular_inverse(language, size):
    cipher = HillCipher(language)
    for _ in range(10):
        matrix = cipher.generate_key(size)
        assert cipher.parse_key(json.dumps(matrix)) == matrix
        inverse = cipher._inverse_matrix(matrix)
        product = [[sum(matrix[r][k] * inverse[k][c] for k in range(size))
                    % cipher.lang.alphabet_size for c in range(size)] for r in range(size)]
        assert product == [[int(r == c) for c in range(size)] for r in range(size)]
        plaintext = "Hill testi: İıIişŞ, ÇĞÖÜ! 123"
        assert cipher.decrypt(cipher.encrypt(plaintext, matrix), matrix) == plaintext


@pytest.mark.parametrize("language", ["en", "tr"])
@pytest.mark.parametrize("size", [2, 3])
def test_hill_known_plaintext_recovers_key_and_separate_target(language, size):
    cipher = HillCipher(language)
    # Identity basis columns supply independent known blocks in either alphabet.
    known = "BAAB" if size == 2 else "BAAABAAAB"
    plaintext = "Secret message!" if language == "en" else "Gizli mesaj: İyi akşamlar!"
    ciphertext = cipher.encrypt(plaintext, KEYS[size])
    result = HillAttacker(language).crack(
        ciphertext, known_plaintext=known, known_ciphertext=cipher.encrypt(known, KEYS[size]),
        block_size=size,
    )
    assert "error" not in result.metadata
    assert result.recovered_key == KEYS[size]
    assert result.recovered_plaintext == plaintext
    assert result.metadata["known_blocks_used"] == size
    assert result.metadata["modulus"] == cipher.lang.alphabet_size


@pytest.mark.parametrize("padding", [True, False])
def test_hill_known_prefix_and_partial_final_block(padding):
    cipher = HillCipher()
    plaintext = "Help! Send supplies now."
    if not padding and len(cipher.lang.normalize_letters(plaintext)) % 2:
        plaintext += "A"
    ciphertext = cipher.encrypt(plaintext, KEYS[2], padding=padding)
    # Only HELP is a full known block set; the final S is not used.
    result = HillAttacker().crack(ciphertext, known_plaintext="Help! S", padding=padding)
    assert result.recovered_key == KEYS[2]
    assert result.recovered_plaintext == plaintext
    assert result.metadata["unused_partial_letters"] == 1


def test_hill_crt_uses_all_blocks_when_no_subset_is_invertible_modulo_26():
    cipher = HillCipher()
    # Rows (1,0), (0,13), (0,2): no pair has determinant coprime to 26.
    # Together they have full rank over both F_2 and F_13.
    known = "BAANAC"
    ciphertext = cipher.encrypt(known, KEYS[2])
    result = HillAttacker().crack(ciphertext, known_plaintext=known)
    assert result.recovered_key == KEYS[2]
    assert result.recovered_plaintext == known
    assert result.metadata["known_blocks_used"] == 3


@pytest.mark.parametrize("key", [
    "not json", "{}", [], [[1]], [[1, 2, 3], [4, 5, 6]],
    [[1, 2], [3]], [[1, 2], [3, "4"]], [[1, 0], [0, True]],
    [[1.0, 0], [0, 1]], [[1, 2], [2, 4]], [[2, 0], [0, 1]],
])
def test_hill_invalid_keys(key):
    with pytest.raises(ValueError):
        HillCipher().encrypt("Hello", key)


def test_hill_invertibility_depends_on_language_and_values_are_modular():
    matrix = [[2, 0], [0, 1]]
    assert HillCipher("tr").parse_key(matrix) == matrix
    assert HillCipher().parse_key([[29, 3], [2, -21]]) == KEYS[2]


def test_hill_rejects_bad_block_lengths_and_padding():
    cipher = HillCipher()
    with pytest.raises(ValueError):
        cipher.encrypt("ABC", KEYS[2], padding=False)
    with pytest.raises(ValueError):
        cipher.decrypt("ABC", KEYS[2])
    with pytest.raises(ValueError, match="padding"):
        cipher.decrypt("AA", [[1, 0], [0, 1]])
    encrypted = cipher.encrypt("Hello", KEYS[2])
    with pytest.raises(ValueError, match="padding"):
        cipher.decrypt(encrypted[:-1] + encrypted[-1].lower(), KEYS[2])
    with pytest.raises(ValueError):
        cipher.generate_key(4)


@pytest.mark.parametrize("known,paired,expected_error", [
    ("", "", "at least"), ("ABC", "ABCD", "at least"),
    ("AAAA", "AAAA", "not independent"), ("BAAB", "AB", "shorter"),
    ("BAABBA", "BAABBB", "inconsistent"),
])
def test_hill_attack_failures_are_reported(known, paired, expected_error):
    result = HillAttacker().crack("AAAA", known_plaintext=known, known_ciphertext=paired)
    assert result.recovered_key is None
    assert result.recovered_plaintext is None
    assert expected_error in result.metadata["error"]


def test_hill_attack_block_size_and_language_override():
    assert "error" in HillAttacker().crack("ABC", block_size=4).metadata
    assert "error" in HillAttacker().crack("ABC", known_plaintext=None).metadata
    cipher = HillCipher("tr")
    ciphertext = cipher.encrypt("BAAB Türkçe!", KEYS[2])
    result = HillAttacker().crack(ciphertext, known_plaintext="BAAB", language="tr")
    assert result.recovered_key == KEYS[2]
    assert result.recovered_plaintext == "BAAB Türkçe!"


CIPHERTEXT_ONLY_TEXTS = {
    "en": (
        "The research team spent the afternoon comparing several methods of protecting information. "
        "Every student wrote a short message and passed it to a friend across the room. "
        "The messages contained ordinary descriptions of daily life, including plans for the weekend "
        "and stories about a recent journey. Although the secret keys were different, each method "
        "followed a clear mathematical rule. The students discovered that natural language contains "
        "patterns which can help an observer recover a message without knowing its original key. "
        "They recorded the results carefully and discussed why longer texts provided more useful evidence."
    ),
    "tr": (
        "Araştırma grubu öğleden sonra bilgileri korumak için kullanılan farklı yöntemleri karşılaştırdı. "
        "Her öğrenci kısa bir mesaj yazdı ve odanın diğer tarafındaki arkadaşına gönderdi. "
        "Mesajlarda hafta sonu planları ve yakın zamanda yapılan bir yolculuk gibi günlük yaşamdan "
        "konular anlatılıyordu. Gizli anahtarlar farklı olsa da her yöntem belirli bir matematiksel "
        "kurala dayanıyordu. Öğrenciler doğal dildeki örüntülerin anahtarı bilmeden bir mesajın "
        "çözülmesine yardımcı olabileceğini gördüler. Sonuçları dikkatle kaydettiler ve uzun "
        "metinlerin neden daha fazla bilgi sağladığını tartıştılar."
    ),
}


@pytest.mark.parametrize("language", ["en", "tr"])
@pytest.mark.parametrize("key", [KEYS[2], [[7, 8], [11, 11]]])
@pytest.mark.parametrize("padding", [True, False])
def test_hill_ciphertext_only_recovers_natural_text(language, key, padding):
    cipher = HillCipher(language)
    plaintext = CIPHERTEXT_ONLY_TEXTS[language]
    if not padding and len(cipher.lang.normalize_letters(plaintext)) % 2:
        plaintext += "A"
    ciphertext = cipher.encrypt(plaintext, key, padding=padding)
    # No plaintext or encryption key is supplied to the attack.
    result = HillAttacker(language).crack(ciphertext, mode="ciphertext_only", padding=padding)
    assert "error" not in result.metadata
    assert result.recovered_key == key  # encryption key, not the inverse matrix
    assert result.recovered_plaintext == plaintext
    assert result.metadata["candidates_evaluated"] > 0
    assert not result.metadata["timed_out"]
    scores = [candidate["score"] for candidate in result.metadata["top_candidates"]]
    assert scores == sorted(scores, reverse=True)
    for candidate in result.metadata["top_candidates"]:
        assert cipher.parse_key(candidate["key"]) == candidate["key"]
        assert cipher.decrypt(ciphertext, candidate["key"], padding=padding).startswith(candidate["preview"])


def test_hill_ciphertext_only_ignores_known_inputs_and_supports_language_override():
    cipher = HillCipher("tr")
    plaintext = CIPHERTEXT_ONLY_TEXTS["tr"]
    result = HillAttacker().crack(
        cipher.encrypt(plaintext, KEYS[2]), mode="ciphertext_only", language="tr",
        known_plaintext=object(), known_ciphertext=object(),
    )
    assert result.recovered_plaintext == plaintext
    assert result.recovered_key == KEYS[2]
    assert "known_blocks_used" not in result.metadata


@pytest.mark.parametrize("options", [
    {"block_size": 3}, {"block_size": True}, {"row_candidates": 0},
    {"row_candidates": 677}, {"row_candidates": 1.5}, {"row_candidates": True},
    {"timeout_sec": 0}, {"timeout_sec": -1}, {"timeout_sec": 121},
    {"timeout_sec": float("nan")}, {"timeout_sec": float("inf")},
    {"timeout_sec": None}, {"padding": "yes"},
])
def test_hill_ciphertext_only_rejects_invalid_options(options):
    result = HillAttacker().crack("ABCD", mode="ciphertext_only", **options)
    assert result.recovered_plaintext is None
    assert result.recovered_key is None
    assert "error" in result.metadata


@pytest.mark.parametrize("ciphertext", ["", "123!?", "AB", "ABCDE", "abcd"])
def test_hill_ciphertext_only_invalid_ciphertext(ciphertext):
    result = HillAttacker().crack(ciphertext, mode="ciphertext_only")
    assert "error" in result.metadata
    assert result.recovered_key is None


def test_hill_ciphertext_only_short_input_is_an_estimate():
    result = HillAttacker().crack("HIAT", mode="ciphertext_only", padding=False)
    assert "error" not in result.metadata
    assert "Fewer than 100" in result.metadata["warning"]
    assert HillCipher().decrypt("HIAT", result.recovered_key, padding=False) == result.recovered_plaintext


def test_hill_ciphertext_only_too_narrow_or_expired_search():
    cipher = HillCipher()
    ciphertext = cipher.encrypt(CIPHERTEXT_ONLY_TEXTS["en"], KEYS[2])
    narrow = HillAttacker().crack(ciphertext, mode="ciphertext_only", row_candidates=1)
    assert "error" in narrow.metadata  # a matrix cannot have two identical rows
    expired = HillAttacker().crack(ciphertext, mode="ciphertext_only", timeout_sec=1e-9)
    assert expired.metadata["timed_out"]
    assert expired.recovered_key is None
    assert "error" in expired.metadata


def test_hill_ciphertext_only_timeout_preserves_best_scored_candidate(monkeypatch):
    from types import SimpleNamespace
    from attacks import hill_attack

    cipher = HillCipher()
    plaintext = CIPHERTEXT_ONLY_TEXTS["en"]
    if len(cipher.lang.normalize_letters(plaintext)) % 2:
        plaintext += "A"
    ciphertext = cipher.encrypt(plaintext, KEYS[2], padding=False)
    ticks = iter(range(10000))
    monkeypatch.setattr(hill_attack, "time", SimpleNamespace(perf_counter=lambda: next(ticks)))
    result = HillAttacker().crack(ciphertext, mode="ciphertext_only", padding=False, timeout_sec=100)
    assert result.metadata["timed_out"]
    assert result.metadata["candidates_evaluated"] > 0
    assert result.recovered_key is not None
    assert cipher.decrypt(ciphertext, result.recovered_key, padding=False) == result.recovered_plaintext


def test_hill_ciphertext_only_reports_missing_model(monkeypatch):
    from attacks import hill_attack

    def missing(language):
        raise FileNotFoundError("missing model")

    monkeypatch.setattr(hill_attack, "_load_model", missing)
    result = HillAttacker().crack("ABCD", mode="ciphertext_only", padding=False)
    assert "n-gram model" in result.metadata["error"]


def test_hill_unknown_attack_mode_is_reported():
    result = HillAttacker().crack("ABCD", mode="unknown")
    assert "attack mode" in result.metadata["error"]
