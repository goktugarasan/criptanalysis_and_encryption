import pytest

from attacks.xor_attack import XORAttacker
from ciphers.xor import XORCipher


@pytest.mark.parametrize("plaintext", ["", "Meet me at noon.", "İyi günler, ışık ve çığ!",
                                         "Hello 🙂 Dünya 🌍", " 123!?\n\t\x00"])
def test_xor_utf8_roundtrip(plaintext):
    cipher = XORCipher()
    key = cipher.generate_key(max(1, len(plaintext.encode("utf-8"))))
    ciphertext = cipher.encrypt(plaintext, key)
    assert len(ciphertext) == 2 * len(plaintext.encode("utf-8"))
    assert cipher.decrypt(ciphertext, key) == plaintext


def test_xor_standard_vector_and_binary_bytes():
    cipher = XORCipher()
    assert cipher.encrypt("ABC", "000102") == "414341"
    assert cipher.decrypt("41 43 41", b"\x00\x01\x02") == "ABC"
    assert cipher.encrypt(b"\x00\x01\xff", "ff80aa") == "ff8155"
    assert cipher.decrypt_bytes("ff8155", "ff80aa") == b"\x00\x01\xff"
    with pytest.raises(ValueError, match="UTF-8"):
        cipher.decrypt("ff", "00")


@pytest.mark.parametrize("key", ["", "0", "zz", b"", None, 123, True])
def test_xor_invalid_keys(key):
    with pytest.raises(ValueError):
        XORCipher().encrypt("A", key)


@pytest.mark.parametrize("ciphertext", ["z1", "abc", "0x11", None, [1, 2]])
def test_xor_invalid_ciphertext(ciphertext):
    with pytest.raises(ValueError):
        XORCipher().decrypt(ciphertext, "0000")


def test_xor_key_length_and_generation():
    cipher = XORCipher()
    assert len(bytes.fromhex(cipher.generate_key(32))) == 32
    for size in [0, -1, True, 1.5]:
        with pytest.raises(ValueError):
            cipher.generate_key(size)
    with pytest.raises(ValueError, match="too short"):
        cipher.encrypt("ç", "00")
    with pytest.raises(ValueError, match="too short"):
        cipher.decrypt("0001", "00")
    with pytest.raises(ValueError):
        cipher.encrypt(None, "00")
    assert cipher.encrypt("A", "000102") == "41"  # unused keystream suffix is allowed


def test_xor_reuse_cancels_the_keystream():
    cipher = XORCipher()
    first, second = "A short message.", "A much longer message including Türkçe!"
    key = cipher.generate_key(max(len(first.encode()), len(second.encode())))
    c1 = bytes.fromhex(cipher.encrypt(first, key))
    c2 = bytes.fromhex(cipher.encrypt(second, key))
    assert bytes(a ^ b for a, b in zip(c1, c2)) == bytes(a ^ b for a, b in zip(first.encode(), second.encode()))


@pytest.mark.parametrize("target,other", [
    ("Meet me at noon.", "Known header and a longer message covering every byte."),
    ("İyi akşamlar! 🙂", "Bilinen mesaj, hedefin tüm UTF-8 baytlarından daha uzundur."),
])
def test_xor_known_plaintext_recovers_target_without_key(target, other):
    cipher = XORCipher()
    key = cipher.generate_key(max(len(target.encode()), len(other.encode())))
    result = XORAttacker().crack(cipher.encrypt(target, key), mode="known_plaintext",
                                other_ciphertext=cipher.encrypt(other, key), known_plaintext=other)
    assert result.recovered_plaintext == target
    assert result.recovered_key == key[:len(target.encode()) * 2]
    assert result.metadata["recovery_complete"]
    assert result.metadata["coverage_percent"] == 100


def test_xor_partial_known_text_does_not_invent_unknown_bytes():
    cipher = XORCipher()
    target, other = "Never share a keystream across messages!", "Known header with a secret footer"
    key = cipher.generate_key(len(target))
    result = XORAttacker().crack(cipher.encrypt(target, key), mode="known_plaintext",
                                other_ciphertext=cipher.encrypt(other, key), known_plaintext="Known header")
    length = len("Known header")
    assert result.recovered_plaintext == target[:length] + "·" * (len(target) - length)
    assert result.metadata["known_byte_mask"] == [True] * length + [False] * (len(target) - length)
    assert result.recovered_key == key[:length * 2] + "??" * (len(target) - length)
    assert not result.metadata["recovery_complete"]


def test_xor_offsets_are_bytes_and_incomplete_utf8_is_escaped():
    cipher = XORCipher()
    key = cipher.generate_key(10)
    result = XORAttacker().crack(cipher.encrypt("İ", key), mode="known_plaintext",
                                other_ciphertext=cipher.encrypt("AB", key), known_plaintext="B", offset=1)
    assert result.metadata["recovered_hex"] == "??b0"
    assert result.recovered_plaintext == "·\\xb0"
    assert result.metadata["recovered_byte_count"] == 1


def test_xor_crib_scoring_keeps_valid_utf8_interior_at_byte_boundaries():
    attacker = XORAttacker("tr")
    score, complete = attacker._fragment_score(b"\xb1" + " yarın sabah".encode() + b"\xc4")
    assert score > float("-inf")
    assert not complete
    score, _ = attacker._fragment_score(b"hello\xffworld")
    assert score == float("-inf")  # internal invalid bytes cannot be hidden as boundaries


def test_xor_crib_dragging_at_known_position():
    cipher = XORCipher()
    target, other = "Meet me at the library.", "Send me the final report."
    key = cipher.generate_key(max(len(target), len(other)))
    offset, crib = 8, "the final"
    result = XORAttacker().crack(cipher.encrypt(target, key), mode="crib_dragging",
                                other_ciphertext=cipher.encrypt(other, key), crib=crib, offset=offset)
    assert result.metadata["offset"] == offset
    assert result.metadata["recovered_hex"][offset * 2:(offset + len(crib)) * 2] == target.encode()[offset:offset + len(crib)].hex()
    assert result.metadata["positions_evaluated"] == 1
    assert "hypotheses" in result.metadata["warning"]


@pytest.mark.parametrize("language,target,other,crib", [
    ("en", "Meet at the library entrance tonight.", "Send me the final report tomorrow.", "the final report"),
    ("tr", "Toplantı yarın sabah burada yapılacak.", "Lütfen gizli mesajı hemen göndermeyin.", "gizli mesajı"),
])
def test_xor_crib_scans_positions_with_existing_models(language, target, other, crib):
    cipher = XORCipher()
    key = cipher.generate_key(max(len(target.encode()), len(other.encode())))
    result = XORAttacker(language).crack(cipher.encrypt(target, key), mode="crib_dragging",
                                        other_ciphertext=cipher.encrypt(other, key), crib=crib, max_candidates=100)
    true_offset = other.encode().index(crib.encode())
    candidate = next(row for row in result.metadata["top_candidates"] if row["offset"] == true_offset)
    assert candidate["target_hex"] == target.encode()[true_offset:true_offset + len(crib.encode())].hex()
    assert candidate["keystream_hex"] == key[true_offset * 2:(true_offset + len(crib.encode())) * 2]
    scores = [row["score"] for row in result.metadata["top_candidates"]]
    assert scores == sorted(scores, reverse=True)


def test_xor_space_voting_recovers_supported_bytes_and_leaves_others_unknown():
    cipher = XORCipher()
    # At each position exactly one message has a space and the others have ASCII letters.
    # The final punctuation gives no space-voting evidence and must stay unknown.
    texts = [" ab!", "c d!", "ef !"]
    key = cipher.generate_key(4)
    ciphertexts = [cipher.encrypt(text, key) for text in texts]
    result = XORAttacker().crack(ciphertexts[0], mode="many_time_pad", ciphertexts=ciphertexts[1:])
    assert result.recovered_plaintext == " ab·"
    assert result.recovered_key == key[:6] + "??"
    assert result.metadata["coverage_percent"] == 75
    assert not result.metadata["recovery_complete"]


def test_xor_space_voting_no_evidence_is_not_a_success():
    cipher = XORCipher()
    key = cipher.generate_key(4)
    ciphertexts = [cipher.encrypt(text, key) for text in ["1234", "5678", "9012"]]
    result = XORAttacker().crack(ciphertexts[0], mode="many_time_pad", ciphertexts=ciphertexts[1:])
    assert result.metadata["coverage_percent"] == 0
    assert result.recovered_plaintext == "····"


@pytest.mark.parametrize("options", [
    {"mode": "unknown"}, {"other_ciphertext": "zz", "crib": "A"},
    {"other_ciphertext": "0000", "crib": ""}, {"other_ciphertext": "00", "crib": "AB"},
    {"other_ciphertext": "0000", "crib": "A", "offset": -1},
    {"other_ciphertext": "0000", "crib": "A", "offset": True},
    {"other_ciphertext": "0000", "crib": "A", "timeout_sec": float("nan")},
    {"other_ciphertext": "0000", "crib": "A", "max_candidates": 0},
    {"mode": "known_plaintext", "other_ciphertext": "00", "known_plaintext": "AB"},
    {"mode": "known_plaintext", "other_ciphertext": "0000", "known_plaintext": "A", "offset": 2},
    {"mode": "many_time_pad", "ciphertexts": ["0000"]},
    {"mode": "many_time_pad", "ciphertexts": ["0000", "0000"]},
])
def test_xor_attack_invalid_inputs(options):
    result = XORAttacker().crack("0102", **options)
    assert result.recovered_plaintext is None
    assert "error" in result.metadata


def test_xor_attack_empty_ciphertext_and_timeout():
    assert "error" in XORAttacker().crack("").metadata
    result = XORAttacker().crack("0000", other_ciphertext="0102", crib="A", timeout_sec=1e-9)
    assert result.metadata["timed_out"]
    assert "error" in result.metadata


def test_xor_crib_timeout_returns_best_evaluated_position(monkeypatch):
    from types import SimpleNamespace
    from attacks import xor_attack

    ticks = iter(range(10))
    monkeypatch.setattr(xor_attack, "time", SimpleNamespace(perf_counter=lambda: next(ticks)))
    result = XORAttacker().crack("414243", other_ciphertext="444546", crib="D", timeout_sec=2)
    assert result.metadata["timed_out"]
    assert result.metadata["positions_evaluated"] == 1
    assert result.recovered_plaintext == "A··"


def test_xor_wrong_known_text_or_different_keys_cannot_be_verified_as_correct():
    cipher = XORCipher()
    target, other = "AAAA", "BBBB"
    # Fresh keys do not cancel: this assumption is necessary, not detectable from a known pair alone.
    result = XORAttacker().crack(cipher.encrypt(target, "00000000"), mode="known_plaintext",
                                other_ciphertext=cipher.encrypt(other, "01010101"), known_plaintext=other)
    assert result.recovered_plaintext != target
    assert "Assumes the same keystream" in result.metadata["warning"]


def test_xor_cryptanalysis_never_calls_encryption_or_key_generation(monkeypatch):
    cipher = XORCipher()
    target, other = "Secret message", "Known plaintext long enough"
    key = cipher.generate_key(len(other))
    encrypted_target, encrypted_other = cipher.encrypt(target, key), cipher.encrypt(other, key)

    def forbidden(*args, **kwargs):
        raise AssertionError("Attack must not read encryption state or generate keys")

    monkeypatch.setattr(XORCipher, "encrypt", forbidden)
    monkeypatch.setattr(XORCipher, "generate_key", forbidden)
    result = XORAttacker().crack(encrypted_target, mode="known_plaintext",
                                other_ciphertext=encrypted_other, known_plaintext=other)
    assert result.recovered_plaintext == target
