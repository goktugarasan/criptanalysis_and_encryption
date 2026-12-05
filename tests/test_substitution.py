import random
from collections import Counter

import pytest

from attacks.substitution_attack import SubstitutionAttacker, _SubstitutionSearch
from ciphers.substitution import SubstitutionCipher

# Original held-out paragraphs; not used to build the language models.
ENGLISH = (
    "The students arrived at the library early in the morning and found a quiet table near the window. "
    "They were preparing a small research project about the history of communication. "
    "Before computers became common, people often sent important information in handwritten letters. "
    "A messenger could carry those letters across the country, but the journey was sometimes dangerous. "
    "To protect their messages, writers replaced ordinary letters with secret symbols. "
    "Today the tools have changed, yet the basic question remains the same: how can we share information "
    "with our friends while keeping strangers from reading it? The group discussed several possible "
    "answers and wrote down the strengths and weaknesses of each approach."
)
TURKISH = (
    "Öğrenciler sabah erkenden kütüphaneye geldiler ve pencerenin yanında sessiz bir masa buldular. "
    "İletişimin tarihi üzerine küçük bir araştırma projesi hazırlıyorlardı. Bilgisayarlar yaygınlaşmadan "
    "önce insanlar önemli bilgileri çoğunlukla el yazısıyla yazılmış mektuplarla gönderirdi. "
    "Bir haberci bu mektupları ülkenin bir ucundan diğerine taşıyabilirdi ancak yolculuk bazen tehlikeli olurdu. "
    "Mesajlarını korumak isteyen kişiler normal harflerin yerine gizli işaretler kullanırdı. "
    "Günümüzde kullanılan araçlar değişti fakat temel soru aynı kaldı: arkadaşlarımızla bilgi paylaşırken "
    "başkalarının bu bilgileri okumasını nasıl engelleyebiliriz? Grup farklı çözüm yollarını tartıştı ve "
    "her yöntemin güçlü ve zayıf yönlerini defterlerine yazdı."
)


@pytest.mark.parametrize("language", ["en", "tr"])
def test_roundtrip_and_known_plaintext(language):
    cipher = SubstitutionCipher(language)
    key = cipher.lang.upper[::-1]
    plaintext = cipher.lang.upper + " " + cipher.lang.lower + " 123!? 🙂"
    ciphertext = cipher.encrypt(plaintext, key)
    assert ciphertext != plaintext
    assert cipher.decrypt(ciphertext, key) == plaintext
    assert cipher.encrypt(cipher.lang.upper, key) == key
    result = SubstitutionAttacker(language).crack(
        ciphertext, mode="known_plaintext", known_plaintext=plaintext,
    )
    assert result.recovered_key == key
    assert result.recovered_plaintext == plaintext
    assert result.metadata["key_fully_confirmed"] is True
    assert cipher.validate_key(cipher.generate_key())


@pytest.mark.parametrize("language", ["en", "tr"])
def test_frequency_attack_with_representative_distribution(language):
    cipher = SubstitutionCipher(language)
    # A controlled distribution checks the actual ranking algorithm, not natural-language accuracy.
    plaintext = "".join(ch * round(freq * 1000) for ch, freq in cipher.lang.frequencies.items())
    key = cipher.lang.upper[5:] + cipher.lang.upper[:5]
    result = SubstitutionAttacker(language).crack(cipher.encrypt(plaintext, key), mode="frequency")
    # Equal-frequency letters are inherently ambiguous (e.g. Turkish C and V).
    assert Counter(result.recovered_plaintext) == Counter(plaintext)
    assert cipher.decrypt(cipher.encrypt(plaintext, key), result.recovered_key) == result.recovered_plaintext
    assert result.metadata["key_fully_confirmed"] is False


@pytest.mark.parametrize("key", ["", "A" * 26, "ABCDEFGHIJKLMNOPQRSTUVWXYZ!", "ABCDEFGHIJKLMNOPQRSTUVWXY1"])
def test_invalid_keys(key):
    with pytest.raises(ValueError):
        SubstitutionCipher().encrypt("hello", key)


def test_empty_input_and_partial_known_key():
    cipher = SubstitutionCipher()
    assert cipher.encrypt("", cipher.lang.upper) == ""
    assert "error" in SubstitutionAttacker().crack("123!?").metadata
    result = SubstitutionAttacker().crack("ZZZ", mode="known_plaintext", known_plaintext="aaa")
    assert result.recovered_plaintext == "AAA"
    assert result.metadata["confirmed_mappings"] == 1
    assert not result.metadata["key_fully_confirmed"]


@pytest.mark.parametrize("plaintext,ciphertext", [("AA", "BC"), ("AB", "CC"), ("A!", "BC"), ("ABC", "AB")])
def test_inconsistent_known_plaintext(plaintext, ciphertext):
    with pytest.raises(ValueError):
        SubstitutionAttacker().crack(ciphertext, mode="known_plaintext", known_plaintext=plaintext)


def test_invalid_mode():
    with pytest.raises(ValueError):
        SubstitutionAttacker().crack("ABC", mode="unknown")


@pytest.mark.parametrize("language,plaintext", [("en", ENGLISH), ("tr", TURKISH)])
@pytest.mark.parametrize("key_seed", [7, 31])
def test_annealing_recovers_held_out_natural_paragraph(language, plaintext, key_seed):
    cipher = SubstitutionCipher(language)
    key = list(cipher.lang.upper)
    random.Random(key_seed).shuffle(key)
    ciphertext = cipher.encrypt(plaintext, "".join(key))
    result = SubstitutionAttacker(language).crack(ciphertext, seed=42, timeout_sec=120)
    expected = cipher.lang.normalize_letters(plaintext)
    actual = cipher.lang.normalize_letters(result.recovered_plaintext)
    assert sum(a == b for a, b in zip(actual, expected)) / len(expected) >= 0.95
    assert result.metadata["score"] >= result.metadata["initial_score"] - 1e-5
    assert cipher.decrypt(ciphertext, result.recovered_key) == result.recovered_plaintext
    scores = [row["score"] for row in result.metadata["top_candidates"]]
    assert scores == sorted(scores, reverse=True)
    assert result.metadata["restarts_completed"] == 12
    assert not result.metadata["key_fully_confirmed"]


@pytest.mark.parametrize("language,text", [("en", "Repeated letters: a letter and a little note."),
                                           ("tr", "İyi bir çalışma için ılık bir çay içelim.")])
def test_incremental_scores_match_full_rescoring(language, text):
    cipher = SubstitutionCipher(language)
    search = _SubstitutionSearch(text, cipher.lang)
    key = list(range(search.size))
    codes = search.codes(key)
    rng = random.Random(21)
    for _ in range(100):
        a, b = rng.choice(search.pairs)
        before = search.score(key)
        delta = search.delta(codes, key, a, b)
        search.swap(codes, key, a, b)
        assert search.score(key) == pytest.approx(before + delta)
        assert codes == search.codes(key)
        assert key[-1] == search.size - 1  # word boundary is never substituted


def test_expired_search_returns_frequency_baseline():
    cipher = SubstitutionCipher()
    text = cipher.encrypt(ENGLISH, cipher.lang.upper[::-1])
    baseline = SubstitutionAttacker().crack(text, mode="frequency")
    result = SubstitutionAttacker().crack(text, timeout_sec=1e-9, seed=1)
    assert result.metadata["timed_out"]
    assert result.metadata["restarts_completed"] == 0
    assert result.recovered_key == baseline.recovered_key
    assert result.recovered_plaintext == baseline.recovered_plaintext


@pytest.mark.parametrize("options", [
    {"timeout_sec": 0}, {"timeout_sec": float("nan")}, {"timeout_sec": float("inf")},
    {"restarts": 0}, {"restarts": 1.5}, {"iterations": 0}, {"iterations": 100001},
])
def test_invalid_search_options(options):
    with pytest.raises(ValueError):
        SubstitutionAttacker().crack("ABC", **options)


def test_short_text_returns_valid_estimate():
    result = SubstitutionAttacker("tr").crack("İ!", seed=3, restarts=1, iterations=50)
    assert SubstitutionCipher("tr").validate_key(result.recovered_key)
    assert result.recovered_plaintext.endswith("!")
    assert not result.metadata["key_fully_confirmed"]
