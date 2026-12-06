import json
import math
import time
from typing import Any

from ciphers.elgamal import ElGamalCipher
from core.base_attacker import AttackResult, BaseAttacker


class ElGamalAttacker(BaseAttacker):
    name = "Baby-Step Giant-Step (DLP) & Nonce Reuse Attack"
    target_cipher = "ElGamal"

    def __init__(self) -> None:
        self.cipher = ElGamalCipher()

    @staticmethod
    def _baby_step_giant_step(
        p: int,
        g: int,
        h: int,
        timeout_sec: float = 30.0,
    ) -> tuple[int | None, int, bool, str]:
        """
        Solve g^x ≡ h (mod p) in O(sqrt(p)) time and space.
        Returns (x, steps_taken, timed_out, phase).
        """
        m = math.isqrt(p - 1) + 1
        deadline = time.perf_counter() + timeout_sec

        # Baby steps: store g^j mod p -> j
        baby_steps: dict[int, int] = {}
        cur = 1
        for j in range(m):
            if j % 4096 == 0 and time.perf_counter() >= deadline:
                return None, j, True, "baby_steps"
            if cur not in baby_steps:
                baby_steps[cur] = j
            cur = (cur * g) % p

        # Giant steps: factor = g^(-m) mod p
        factor = pow(g, -m, p)
        gamma = h % p
        for i in range(m):
            if i % 4096 == 0 and time.perf_counter() >= deadline:
                return None, m + i, True, "giant_steps"
            if gamma in baby_steps:
                return i * m + baby_steps[gamma], m + i + 1, False, "done"
            gamma = (gamma * factor) % p

        return None, 2 * m, False, "done"

    def _crack_bsgs(
        self,
        ciphertext: str,
        public_key: dict[str, int],
        timeout_sec: float = 30.0,
    ) -> AttackResult:
        start = time.perf_counter()
        p, g, h = int(public_key["p"]), int(public_key["g"]), int(public_key["h"])

        recovered_x, steps, timed_out, phase = self._baby_step_giant_step(
            p, g, h, timeout_sec=timeout_sec
        )
        if timed_out:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return AttackResult(
                recovered_plaintext=None,
                recovered_key=None,
                elapsed_ms=round(elapsed_ms, 3),
                metadata={
                    "mode": "bsgs",
                    "timed_out": True,
                    "timeout_sec": timeout_sec,
                    "stopped_in_phase": phase,
                    "prime_bits": p.bit_length(),
                    "table_size_m": math.isqrt(p - 1) + 1,
                    "steps": steps,
                    "error": (
                        f"BSGS timed out after {timeout_sec}s during {phase} "
                        f"({steps:,} steps completed for a {p.bit_length()}-bit prime)."
                    ),
                },
            )

        if recovered_x is None:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return AttackResult(
                recovered_plaintext=None,
                recovered_key=None,
                elapsed_ms=round(elapsed_ms, 3),
                metadata={
                    "mode": "bsgs",
                    "timed_out": False,
                    "error": "Discrete logarithm not found.",
                    "steps": steps,
                },
            )

        recovered_priv = {"p": p, "g": g, "x": recovered_x}
        try:
            plaintext = self.cipher.decrypt(ciphertext, recovered_priv)
        except (ValueError, TypeError) as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return AttackResult(
                recovered_plaintext=None,
                recovered_key=recovered_x,
                elapsed_ms=round(elapsed_ms, 3),
                metadata={
                    "mode": "bsgs",
                    "timed_out": False,
                    "prime_bits": p.bit_length(),
                    "table_size_m": math.isqrt(p - 1) + 1,
                    "steps": steps,
                    "error": f"Recovered private key x, but ciphertext decryption failed: {exc}",
                },
            )
        elapsed_ms = (time.perf_counter() - start) * 1000

        return AttackResult(
            recovered_plaintext=plaintext,
            recovered_key=recovered_x,
            elapsed_ms=round(elapsed_ms, 3),
            metadata={
                "mode": "bsgs",
                "timed_out": False,
                "prime_bits": p.bit_length(),
                "table_size_m": math.isqrt(p - 1) + 1,
                "steps": steps,
            },
        )

    def _crack_nonce_reuse(
        self,
        target_ciphertext: str,
        public_key: dict[str, int],
        known_plaintext: str,
        known_ciphertext: str,
    ) -> AttackResult:
        """Recover target plaintext when the same nonce k was reused."""
        start = time.perf_counter()
        p = int(public_key["p"])

        try:
            known_pairs: list[list[int]] = json.loads(known_ciphertext)
            target_pairs: list[list[int]] = json.loads(target_ciphertext)
            if not isinstance(known_pairs, list) or not isinstance(target_pairs, list):
                raise ValueError("Ciphertexts must be JSON lists of [c1, c2] pairs.")
            known_bytes = known_plaintext.encode("utf-8")

            # Map each reused c1 -> recovered shared secret s = c2 * m^(-1) mod p
            c1_to_secret: dict[int, int] = {}
            for m_byte, pair in zip(known_bytes, known_pairs):
                c1, c2 = pair
                if m_byte != 0:
                    s = (int(c2) * pow(m_byte, -1, p)) % p
                    c1_to_secret[int(c1)] = s

            raw_bytes = bytearray()
            reused_hits = 0
            for pair in target_pairs:
                c1, c2 = pair
                c1_int = int(c1)
                if c1_int not in c1_to_secret:
                    raise ValueError(f"No matching reused c1={c1_int} found in known ciphertext.")
                s = c1_to_secret[c1_int]
                m_byte = (int(c2) * pow(s, -1, p)) % p
                raw_bytes.append(m_byte)
                reused_hits += 1
        except (ValueError, TypeError) as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return AttackResult(
                recovered_plaintext=None,
                recovered_key=None,
                elapsed_ms=round(elapsed_ms, 3),
                metadata={
                    "mode": "nonce_reuse",
                    "error": f"Invalid nonce-reuse inputs or ciphertext: {exc}",
                },
            )

        plaintext = raw_bytes.decode("utf-8", errors="replace")
        elapsed_ms = (time.perf_counter() - start) * 1000

        return AttackResult(
            recovered_plaintext=plaintext,
            recovered_key=f"Shared secret s={next(iter(c1_to_secret.values()))}" if c1_to_secret else None,
            elapsed_ms=round(elapsed_ms, 3),
            metadata={
                "mode": "nonce_reuse",
                "prime_bits": p.bit_length(),
                "reused_c1_matches": reused_hits,
            },
        )

    def crack(self, ciphertext: str, **kwargs: Any) -> AttackResult:
        mode = kwargs.get("mode", "bsgs")
        public_key = kwargs["public_key"]

        if mode == "bsgs":
            timeout_sec = float(kwargs.get("timeout_sec", 30.0))
            return self._crack_bsgs(ciphertext, public_key, timeout_sec=timeout_sec)
        if mode == "nonce_reuse":
            return self._crack_nonce_reuse(
                target_ciphertext=ciphertext,
                public_key=public_key,
                known_plaintext=kwargs["known_plaintext"],
                known_ciphertext=kwargs["known_ciphertext"],
            )
        raise ValueError(f"Unsupported attack mode '{mode}'. Use 'bsgs' or 'nonce_reuse'.")
