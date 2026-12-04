from attacks.vigenere_attack import VigenereAttacker
from ciphers.vigenere import VigenereCipher


def test_vigenere_english_roundtrip_and_crack():
    cipher = VigenereCipher(language="en")
    attacker = VigenereAttacker(language="en")

    plaintext = (
        "The Vigenere cipher uses a repeating keyword to apply multiple Caesar shifts "
        "across the plaintext. Although it resists simple single-letter frequency analysis, "
        "the Index of Coincidence reveals the key length and lets an attacker break each "
        "column independently using Chi-Squared statistics."
    )
    key = "CRYPTO"
    ciphertext = cipher.encrypt(plaintext, key)

    assert cipher.decrypt(ciphertext, key) == plaintext

    result = attacker.crack(ciphertext)
    assert result.recovered_key == key
    assert result.recovered_plaintext == plaintext


def test_vigenere_turkish_roundtrip_and_crack():
    cipher = VigenereCipher(language="tr")
    attacker = VigenereAttacker(language="tr")

    plaintext = (
        "Vigenere şifreleme yöntemi, tekrar eden bir anahtar kelime kullanarak düz metindeki "
        "her harfe farklı bir Sezar kaydırması uygular. Tekli frekans analizine karşı daha "
        "dayanıklı görünse de Çakışma İndeksi ile anahtar uzunluğu tespit edilebilir ve "
        "ardından her sütun bağımsız olarak kolayca kırılabilir."
    )
    key = "GÜVEN"
    ciphertext = cipher.encrypt(plaintext, key)

    assert cipher.decrypt(ciphertext, key) == plaintext

    result = attacker.crack(ciphertext)
    assert result.recovered_key == key
    assert result.recovered_plaintext == plaintext
