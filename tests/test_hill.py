import json
import random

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


def _recovery_case(language, size, seed, padding, length):
    cipher = HillCipher(language)
    text = CIPHERTEXT_ONLY_TEXTS[language]
    if length == "short":
        text = text.split(".")[0] + "."
    # Force compatibility with BOTH 2 and 3, including the existing full-block padding rule.
    while True:
        count = len(cipher.lang.normalize_letters(text))
        encrypted_count = count + (size - count % size if padding else 0)
        if count % size == 0 or padding:
            if encrypted_count % 6 == 0:
                break
        text += "a"
    rng = random.Random(seed)
    while True:
        key = [[rng.randrange(cipher.lang.alphabet_size) for _ in range(size)] for _ in range(size)]
        try:
            key = cipher.parse_key(key)
            break
        except ValueError:
            pass
    return cipher, text, key, cipher.encrypt(text, key, padding=padding)


@pytest.mark.parametrize("language,size", [("en", 2), ("en", 3), ("tr", 2), ("tr", 3)])
@pytest.mark.parametrize("seed", [11, 37, 89])
@pytest.mark.parametrize("padding", [True, False])
@pytest.mark.parametrize("length", ["short", "long"])
def test_hill_automatic_random_key_recovery_measurements(language, size, seed, padding, length,
                                                        record_property):
    cipher, text, key, ciphertext = _recovery_case(language, size, seed, padding, length)
    assert len(cipher.lang.normalize_letters(ciphertext)) % 6 == 0
    # Neither the key, plaintext nor size is supplied to the search.
    result = HillAttacker(language).crack(ciphertext, mode="ciphertext_only", padding=padding)
    expected = cipher.lang.normalize_letters(text)
    actual = cipher.lang.normalize_letters(result.recovered_plaintext or "")
    accuracy = sum(a == b for a, b in zip(expected, actual)) / max(len(expected), len(actual), 1)
    observation = {"language": language, "size": size, "seed": seed, "padding": padding,
                   "length": length, "letter_accuracy": accuracy,
                   "plaintext_exact": result.recovered_plaintext == text,
                   "size_correct": result.metadata.get("estimated_block_size") == size,
                   "estimated_size": result.metadata.get("estimated_block_size"),
                   "key_correct": result.recovered_key == key, "elapsed_ms": result.elapsed_ms,
                   "timed_out": result.metadata.get("timed_out", False),
                   "error": result.metadata.get("error")}
    record_property("hill_recovery", json.dumps(observation))
    assert result.metadata["attempted_sizes"] == [2, 3]
    if length == "long":
        assert accuracy >= 0.95, observation
        assert observation["size_correct"], observation
        assert observation["key_correct"], observation
    # Short cases measure failures as well as successes, not an artificial guarantee.
    if result.recovered_key is not None:
        assert cipher.decrypt(ciphertext, result.recovered_key, padding=padding) == result.recovered_plaintext
        assert "Statistical" in result.metadata["warning"]
    else:
        assert "error" in result.metadata


@pytest.mark.parametrize("language", ["en", "tr"])
@pytest.mark.parametrize("size", [2, 3])
def test_hill_known_plaintext_automatic_size(language, size):
    cipher, text, key, ciphertext = _recovery_case(language, size, 37, True, "long")
    known = "HELPBAAABAAABMEETATTHELIBRARY"
    result = HillAttacker(language).crack(ciphertext, known_plaintext=known,
                                         known_ciphertext=cipher.encrypt(known, key))
    assert result.metadata["attempted_sizes"] == [2, 3]
    assert result.metadata["estimated_block_size"] == size
    assert result.recovered_key == key
    assert result.recovered_plaintext == text


def test_hill_known_plaintext_reports_real_size_ambiguity():
    cipher = HillCipher()
    text = CIPHERTEXT_ONLY_TEXTS["en"]
    while len(cipher.lang.normalize_letters(text)) % 6:
        text += "a"
    # Identity encryption is indistinguishable across block sizes without padding.
    result = HillAttacker().crack(text, known_plaintext=text, padding=False)
    assert result.recovered_plaintext == text
    assert result.metadata["ambiguous_sizes"] == [2, 3]
    assert "not uniquely determined" in result.metadata["warning"]


def test_hill_automatic_budget_reserves_time_for_both_sizes(monkeypatch):
    from types import SimpleNamespace
    from attacks import hill_attack
    from core.base_attacker import AttackResult

    clock = {"now": 0.0}
    budgets = []

    def consume_budget(self, ciphertext, **options):
        size = options["block_size"]
        budgets.append((size, options["timeout_sec"]))
        clock["now"] += options["timeout_sec"]
        key = [[int(r == c) for c in range(size)] for r in range(size)]
        return AttackResult(ciphertext, key, options["timeout_sec"] * 1000,
                            metadata={"timed_out": True, "candidates_evaluated": 1})

    monkeypatch.setattr(hill_attack, "time", SimpleNamespace(perf_counter=lambda: clock["now"]))
    monkeypatch.setattr(HillAttacker, "_crack_single", consume_budget)
    result = HillAttacker().crack("ABCDEF", mode="ciphertext_only", padding=False, timeout_sec=10)
    assert budgets == [(2, 5.0), (3, 5.0)]
    assert result.metadata["attempted_sizes"] == [2, 3]
    assert result.metadata["timed_out"]
    assert result.recovered_key is not None  # best candidate survives a timed-out size attempt


def test_hill_3x3_timeout_keeps_scored_candidates(monkeypatch):
    from types import SimpleNamespace
    from attacks import hill_attack

    cipher, _, _, ciphertext = _recovery_case("en", 3, 11, False, "long")
    ticks = iter(range(100000))
    monkeypatch.setattr(hill_attack, "time", SimpleNamespace(perf_counter=lambda: next(ticks) / 10))
    result = HillAttacker().crack(ciphertext, mode="ciphertext_only", block_size=3, padding=False,
                                 row_candidates=16, timeout_sec=100)
    assert result.metadata["timed_out"]
    assert result.metadata["candidates_evaluated"] > 0
    assert cipher.decrypt(ciphertext, result.recovered_key, padding=False) == result.recovered_plaintext


def test_hill_short_wrong_candidate_is_not_presented_as_proof():
    result = HillAttacker().crack("HIAT", mode="ciphertext_only", padding=False)
    assert result.recovered_plaintext != "HELP"  # a known actual failure of this short-text ranking
    assert "Fewer than 100" in result.metadata["warning"]
    assert "not guaranteed" in result.metadata["warning"] or "not confirmed" in result.metadata["warning"]


def test_hill_correct_short_plaintext_does_not_prove_original_key():
    cipher, _, key, _ = _recovery_case("en", 2, 37, True, "long")
    text = "See you soon."
    result = HillAttacker().crack(cipher.encrypt(text, key), mode="ciphertext_only")
    assert result.recovered_plaintext == text
    assert result.metadata["score_gap"] == 0
    assert "original key is not uniquely established" in result.metadata["warning"]


def test_hill_automatic_wrong_score_can_choose_wrong_size(monkeypatch):
    from core.base_attacker import AttackResult

    cipher, text, _, ciphertext = _recovery_case("en", 3, 11, False, "long")
    keys = {2: KEYS[2], 3: KEYS[3]}
    wrong_plaintext = cipher.decrypt(ciphertext, keys[2], padding=False)

    def candidates(self, target, **options):
        key = keys[options["block_size"]]
        return AttackResult(cipher.decrypt(target, key, padding=False), key,
                            metadata={"timed_out": False, "candidates_evaluated": 1})

    monkeypatch.setattr(HillAttacker, "_crack_single", candidates)
    monkeypatch.setattr(HillAttacker, "_plaintext_score", lambda self, value: float(value == wrong_plaintext))
    result = HillAttacker().crack(ciphertext, mode="ciphertext_only", padding=False)
    assert result.metadata["estimated_block_size"] == 2  # deliberately misleading evidence
    assert result.recovered_plaintext != text
    assert "estimates" in result.metadata["warning"]


@pytest.mark.parametrize("language,size", [("en", 2), ("en", 3), ("tr", 2), ("tr", 3)])
def test_hill_automatic_attack_isolated_from_encryption_session(language, size):
    import subprocess
    import sys
    from pathlib import Path

    _, text, key, ciphertext = _recovery_case(language, size, 89, True, "long")
    # Fresh interpreter: no parent memory, key, plaintext, matrix size or Streamlit session.
    request = {"language": language, "ciphertext": ciphertext}
    script = '''
import json, sys
sys.path.insert(0, "src")
from attacks.hill_attack import HillAttacker
from ciphers.hill import HillCipher
def forbidden(*args, **kwargs):
    raise AssertionError("Encryption/key generation must not be used during cryptanalysis")
HillCipher.encrypt = forbidden
HillCipher.generate_key = forbidden
request = json.load(sys.stdin)
result = HillAttacker(request["language"]).crack(request["ciphertext"], mode="ciphertext_only")
print(json.dumps({"key": result.recovered_key, "plaintext": result.recovered_plaintext,
                  "size": result.metadata.get("estimated_block_size")}))
'''
    completed = subprocess.run([sys.executable, "-B", "-c", script], input=json.dumps(request),
                               text=True, capture_output=True, check=True, timeout=30,
                               cwd=Path(__file__).resolve().parents[1])
    result = json.loads(completed.stdout)
    assert result == {"key": key, "plaintext": text, "size": size}
