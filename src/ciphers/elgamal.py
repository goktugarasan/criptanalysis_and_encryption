import json
import random
from typing import Any

from core.base_cipher import BaseCipher


def _is_probable_prime(n: int, rounds: int = 12) -> bool:
    """Miller-Rabin primality test from scratch."""
    if n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29)
    if n in small_primes:
        return True
    if any(n % sp == 0 for sp in small_primes):
        return False

    # Write n - 1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_safe_prime(bits: int) -> tuple[int, int]:
    """Generate a safe prime p = 2q + 1 where both p and q are prime."""
    if bits < 10:
        raise ValueError("Bit length must be at least 10 so p > 256 for UTF-8 bytes.")
    while True:
        q = random.getrandbits(bits - 1) | (1 << (bits - 2)) | 1
        if _is_probable_prime(q):
            p = 2 * q + 1
            if _is_probable_prime(p):
                return p, q


def _find_generator(p: int, q: int) -> int:
    """Find a primitive root modulo safe prime p = 2q + 1."""
    while True:
        g = random.randrange(2, p - 1)
        if pow(g, 2, p) != 1 and pow(g, q, p) != 1:
            return g


class ElGamalCipher(BaseCipher):
    name = "ElGamal"
    category = "Modern Asymmetric"

    @staticmethod
    def generate_keypair(bits: int = 24) -> tuple[dict[str, int], dict[str, int]]:
        """Return (public_key, private_key) dicts."""
        p, q = _generate_safe_prime(bits)
        g = _find_generator(p, q)
        x = random.randrange(2, p - 2)
        h = pow(g, x, p)
        return {"p": p, "g": g, "h": h}, {"p": p, "g": g, "x": x}

    def encrypt(
        self,
        plaintext: str,
        key: dict[str, int],
        fixed_nonce: int | None = None,
    ) -> str:
        """
        Encrypt UTF-8 text using public key {'p', 'g', 'h'}.
        Pass fixed_nonce to simulate the nonce-reuse vulnerability.
        Returns a JSON string of [c1, c2] pairs.
        """
        p, g, h = int(key["p"]), int(key["g"]), int(key["h"])
        if p <= 256:
            raise ValueError("Prime p must be greater than 256 to encode UTF-8 bytes.")

        pairs: list[list[int]] = []
        for byte_val in plaintext.encode("utf-8"):
            k = int(fixed_nonce) if fixed_nonce is not None else random.randrange(2, p - 2)
            c1 = pow(g, k, p)
            s = pow(h, k, p)
            c2 = (byte_val * s) % p
            pairs.append([c1, c2])

        return json.dumps(pairs)

    def decrypt(self, ciphertext: str, key: dict[str, int]) -> str:
        """Decrypt a JSON list of [c1, c2] pairs using private key {'p', 'g', 'x'}."""
        p, x = int(key["p"]), int(key["x"])
        pairs: list[list[int]] = json.loads(ciphertext)
        if not isinstance(pairs, list):
            raise ValueError("Ciphertext must be a JSON list of [c1, c2] pairs.")

        raw_bytes = bytearray()
        for c1, c2 in pairs:
            s = pow(int(c1), x, p)
            s_inv = pow(s, -1, p)
            byte_val = (int(c2) * s_inv) % p
            raw_bytes.append(byte_val)

        return raw_bytes.decode("utf-8", errors="replace")
