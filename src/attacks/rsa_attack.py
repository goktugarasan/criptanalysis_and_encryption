import math
import random
import time
from typing import Any

from ciphers.rsa import RSACipher
from core.base_attacker import AttackResult, BaseAttacker


class RSAAttacker(BaseAttacker):
    name = "Pollard's Rho & Fermat Factorization"
    target_cipher = "RSA"

    def __init__(self) -> None:
        self.cipher = RSACipher()

    @staticmethod
    def _pollard_rho(n: int, timeout_sec: float = 30.0) -> tuple[int | None, int, bool]:
        """Find a non-trivial factor of n using Pollard's Rho. Returns (factor, steps, timed_out)."""
        if n % 2 == 0:
            return 2, 1, False

        deadline = time.perf_counter() + timeout_sec
        steps = 0

        for attempt in range(20):
            x = random.randrange(2, n - 1)
            y = x
            c = random.randrange(1, n - 1)
            d = 1

            while d == 1:
                if steps % 4096 == 0 and time.perf_counter() >= deadline:
                    return None, steps, True
                x = (x * x + c) % n
                y = (y * y + c) % n
                y = (y * y + c) % n
                d = math.gcd(abs(x - y), n)
                steps += 1

            if 1 < d < n:
                return d, steps, False

        return None, steps, False

    @staticmethod
    def _fermat_factor(n: int, timeout_sec: float = 30.0) -> tuple[int | None, int, bool]:
        """Factor n = p * q quickly when p and q are close. Returns (factor, steps, timed_out)."""
        if n % 2 == 0:
            return 2, 1, False

        deadline = time.perf_counter() + timeout_sec
        a = math.isqrt(n)
        if a * a < n:
            a += 1

        steps = 0
        while True:
            if steps % 4096 == 0 and time.perf_counter() >= deadline:
                return None, steps, True

            b2 = a * a - n
            b = math.isqrt(b2)
            steps += 1
            if b * b == b2:
                p = a - b
                if 1 < p < n:
                    return p, steps, False
            a += 1

    def crack(self, ciphertext: str, **kwargs: Any) -> AttackResult:
        mode = kwargs.get("mode", "pollard_rho")
        public_key = kwargs["public_key"]
        timeout_sec = float(kwargs.get("timeout_sec", 30.0))

        e, n = int(public_key["e"]), int(public_key["n"])
        start = time.perf_counter()

        if mode == "pollard_rho":
            factor, steps, timed_out = self._pollard_rho(n, timeout_sec=timeout_sec)
        elif mode == "fermat":
            factor, steps, timed_out = self._fermat_factor(n, timeout_sec=timeout_sec)
        else:
            raise ValueError(f"Unsupported attack mode '{mode}'. Use 'pollard_rho' or 'fermat'.")

        if timed_out:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return AttackResult(
                recovered_plaintext=None,
                recovered_key=None,
                elapsed_ms=round(elapsed_ms, 3),
                metadata={
                    "mode": mode,
                    "timed_out": True,
                    "timeout_sec": timeout_sec,
                    "modulus_bits": n.bit_length(),
                    "steps": steps,
                    "error": (
                        f"{mode} timed out after {timeout_sec}s "
                        f"({steps:,} steps completed for a {n.bit_length()}-bit modulus)."
                    ),
                },
            )

        if factor is None or n % factor != 0:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return AttackResult(
                recovered_plaintext=None,
                recovered_key=None,
                elapsed_ms=round(elapsed_ms, 3),
                metadata={
                    "mode": mode,
                    "timed_out": False,
                    "steps": steps,
                    "error": "Failed to factor modulus n.",
                },
            )

        p, q = factor, n // factor
        phi = (p - 1) * (q - 1)
        d = pow(e, -1, phi)

        try:
            plaintext = self.cipher.decrypt(ciphertext, {"d": d, "n": n})
        except (ValueError, TypeError) as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return AttackResult(
                recovered_plaintext=None,
                recovered_key=d,
                elapsed_ms=round(elapsed_ms, 3),
                metadata={
                    "mode": mode,
                    "timed_out": False,
                    "modulus_bits": n.bit_length(),
                    "p": p,
                    "q": q,
                    "steps": steps,
                    "error": f"Recovered private key d, but ciphertext decryption failed: {exc}",
                },
            )
        elapsed_ms = (time.perf_counter() - start) * 1000

        return AttackResult(
            recovered_plaintext=plaintext,
            recovered_key=d,
            elapsed_ms=round(elapsed_ms, 3),
            metadata={
                "mode": mode,
                "timed_out": False,
                "modulus_bits": n.bit_length(),
                "p": p,
                "q": q,
                "steps": steps,
            },
        )
