from ciphers.caesar import CaesarCipher
from attacks.caesar_attack import CaesarAttacker


def test_caesar_encrypt_decrypt():
    cipher = CaesarCipher()
    plaintext = "Hello, Cryptography World!"
    ciphertext = cipher.encrypt(plaintext, 3)

    assert ciphertext == "Khoor, Fubswrjudskb Zruog!"
    assert cipher.decrypt(ciphertext, 3) == plaintext


def test_caesar_crack():
    cipher = CaesarCipher()
    attacker = CaesarAttacker()

    plaintext = "Frequency analysis easily breaks the Caesar cipher when the text is long enough."
    ciphertext = cipher.encrypt(plaintext, 17)

    result = attacker.crack(ciphertext)
    assert result.recovered_key == 17
    assert result.recovered_plaintext == plaintext
