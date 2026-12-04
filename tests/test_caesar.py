from attacks.caesar_attack import CaesarAttacker
from ciphers.caesar import CaesarCipher


def test_caesar_english_roundtrip_and_crack():
    cipher = CaesarCipher(language="en")
    attacker = CaesarAttacker(language="en")

    plaintext = "Frequency analysis easily breaks the Caesar cipher when the text is long enough."
    ciphertext = cipher.encrypt(plaintext, 17)

    assert cipher.decrypt(ciphertext, 17) == plaintext

    result = attacker.crack(ciphertext)
    assert result.recovered_key == 17
    assert result.recovered_plaintext == plaintext


def test_caesar_turkish_roundtrip_and_crack():
    cipher = CaesarCipher(language="tr")
    attacker = CaesarAttacker(language="tr")

    plaintext = "Frekans analizi, Türkçe metinlerde Sezar şifresini kolayca kırabilir; çünkü harf dağılımı belirgindir."
    ciphertext = cipher.encrypt(plaintext, 11)

    assert cipher.decrypt(ciphertext, 11) == plaintext

    result = attacker.crack(ciphertext)
    assert result.recovered_key == 11
    assert result.recovered_plaintext == plaintext
