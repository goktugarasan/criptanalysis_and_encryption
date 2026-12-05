from attacks.rsa_attack import RSAAttacker
from ciphers.rsa import RSACipher


def test_rsa_roundtrip_and_pollard_rho_crack():
    cipher = RSACipher()
    attacker = RSAAttacker()

    pub, priv = cipher.generate_keypair(bits=40, close_primes=False)
    plaintext = "RSA şifreleme testi! 2026"
    ciphertext = cipher.encrypt(plaintext, pub)

    assert cipher.decrypt(ciphertext, priv) == plaintext

    result = attacker.crack(ciphertext, mode="pollard_rho", public_key=pub, timeout_sec=5.0)
    assert result.recovered_key == priv["d"]
    assert result.recovered_plaintext == plaintext


def test_rsa_fermat_close_primes_crack():
    cipher = RSACipher()
    attacker = RSAAttacker()

    # 128-bit modulus: infeasible for Pollard's Rho, but broken instantly by Fermat when p ≈ q
    pub, priv = cipher.generate_keypair(bits=128, close_primes=True)
    plaintext = "Yakın asal sayılar Fermat saldırısına açıktır!"
    ciphertext = cipher.encrypt(plaintext, pub)

    result = attacker.crack(ciphertext, mode="fermat", public_key=pub, timeout_sec=5.0)
    assert result.recovered_key == priv["d"]
    assert result.recovered_plaintext == plaintext


def test_rsa_pollard_rho_timeout_on_large_key():
    cipher = RSACipher()
    attacker = RSAAttacker()

    pub, _ = cipher.generate_keypair(bits=128, close_primes=False)
    ciphertext = cipher.encrypt("Secure key", pub)

    result = attacker.crack(ciphertext, mode="pollard_rho", public_key=pub, timeout_sec=0.05)
    assert result.metadata["timed_out"] is True
    assert result.recovered_key is None


def test_rsa_attack_invalid_ciphertext_reports_error():
    cipher = RSACipher()
    attacker = RSAAttacker()

    pub, priv = cipher.generate_keypair(bits=24, close_primes=False)
    result = attacker.crack("not valid json", mode="pollard_rho", public_key=pub, timeout_sec=5.0)
    assert result.recovered_key == priv["d"]
    assert result.recovered_plaintext is None
    assert "error" in result.metadata
