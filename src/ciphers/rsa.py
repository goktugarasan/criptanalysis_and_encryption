import json
import math
import random

from core.base_cipher import BaseCipher
from core.primes import generate_prime as _generate_prime, next_prime as _next_prime


class RSACipher(BaseCipher):
    name = "RSA"
    category = "Modern Asymmetric"

    @staticmethod
    def generate_keypair(
        bits: int = 32,
        close_primes: bool = False,
    ) -> tuple[dict[str, int], dict[str, int]]:
        """
        Return (public_key, private_key) dicts for a modulus of approximately `bits` bits.
        Set close_primes=True to generate p ≈ q (vulnerable to Fermat's Factorization).
        """
        if bits < 16:
            raise ValueError("Modulus bit length must be at least 16.")

        half_bits = bits // 2
        p = _generate_prime(half_bits)

        if close_primes:
            # Place q a small random distance above p so Fermat breaks even large moduli
            offset = random.randrange(2, 2000, 2)
            q = _next_prime(p + offset)
        else:
            q = _generate_prime(bits - half_bits)
            while q == p:
                q = _generate_prime(bits - half_bits)

        n = p * q
        phi = (p - 1) * (q - 1)

        # Prefer standard e = 65537 when smaller than phi and coprime
        e = 65537
        if e >= phi or math.gcd(e, phi) != 1:
            e = 3
            while e < phi and math.gcd(e, phi) != 1:
                e += 2

        d = pow(e, -1, phi)
        return {"e": e, "n": n}, {"d": d, "n": n, "p": p, "q": q}

    def encrypt(self, plaintext: str, key: dict[str, int]) -> str:
        """Encrypt UTF-8 text byte-by-byte using public key {'e', 'n'}. Returns JSON list."""
        e, n = int(key["e"]), int(key["n"])
        if n <= 256:
            raise ValueError("Modulus n must be greater than 256 to encode UTF-8 bytes.")

        encrypted = [pow(byte_val, e, n) for byte_val in plaintext.encode("utf-8")]
        return json.dumps(encrypted)

    def decrypt(self, ciphertext: str, key: dict[str, int]) -> str:
        """Decrypt a JSON list of integers using private key {'d', 'n'}."""
        d, n = int(key["d"]), int(key["n"])
        blocks: list[int] = json.loads(ciphertext)
        if not isinstance(blocks, list):
            raise ValueError("Ciphertext must be a JSON list of integers.")

        raw_bytes = bytearray(pow(int(c), d, n) % 256 for c in blocks)
        return raw_bytes.decode("utf-8", errors="replace")
