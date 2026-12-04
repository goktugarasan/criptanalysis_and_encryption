import time
from collections import Counter
from typing import Any

from ciphers.caesar import CaesarCipher
from core.base_attacker import AttackResult, BaseAttacker

# Standard English letter frequencies (%)
ENGLISH_FREQ = {
    "A": 8.167, "B": 1.492, "C": 2.782, "D": 4.253, "E": 12.702,
    "F": 2.228, "G": 2.015, "H": 6.094, "I": 6.966, "J": 0.153,
    "K": 0.772, "L": 4.025, "M": 2.406, "N": 6.749, "O": 7.507,
    "P": 1.929, "Q": 0.095, "R": 5.987, "S": 6.327, "T": 9.056,
    "U": 2.758, "V": 0.978, "W": 2.360, "X": 0.150, "Y": 1.974,
    "Z": 0.074,
}


class CaesarAttacker(BaseAttacker):
    name = "Brute Force + Chi-Squared Frequency Analysis"
    target_cipher = "Caesar"

    def __init__(self) -> None:
        self.cipher = CaesarCipher()

    def _chi_squared_score(self, text: str) -> float:
        letters = [c.upper() for c in text if c.isalpha()]
        total = len(letters)
        if total == 0:
            return float("inf")

        counts = Counter(letters)
        score = 0.0
        for letter, expected_pct in ENGLISH_FREQ.items():
            observed = counts.get(letter, 0)
            expected = total * (expected_pct / 100.0)
            score += ((observed - expected) ** 2) / expected
        return score

    def crack(self, ciphertext: str, **kwargs: Any) -> AttackResult:
        start = time.perf_counter()

        best_key = 0
        best_plaintext = ciphertext
        best_score = float("inf")
        candidates = []

        for key in range(26):
            candidate = self.cipher.decrypt(ciphertext, key)
            score = self._chi_squared_score(candidate)
            candidates.append({"key": key, "score": round(score, 2), "preview": candidate[:60]})

            if score < best_score:
                best_score = score
                best_key = key
                best_plaintext = candidate

        elapsed_ms = (time.perf_counter() - start) * 1000

        # Sort candidates from best (lowest score) to worst for UI display
        candidates.sort(key=lambda x: x["score"])

        return AttackResult(
            recovered_plaintext=best_plaintext,
            recovered_key=best_key,
            elapsed_ms=round(elapsed_ms, 3),
            metadata={
                "chi_squared": round(best_score, 2),
                "top_candidates": candidates[:5],
            },
        )
