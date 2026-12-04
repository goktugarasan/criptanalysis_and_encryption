import time
from collections import Counter
from typing import Any

from ciphers.caesar import CaesarCipher
from core.base_attacker import AttackResult, BaseAttacker
from core.languages import get_language


class CaesarAttacker(BaseAttacker):
    name = "Brute Force + Chi-Squared Frequency Analysis"
    target_cipher = "Caesar"

    def __init__(self, language: str = "en") -> None:
        self.lang = get_language(language)
        self.cipher = CaesarCipher(language=language)

    def _chi_squared_score(self, text: str) -> float:
        letters = self.lang.normalize_letters(text)
        total = len(letters)
        if total == 0:
            return float("inf")

        counts = Counter(letters)
        score = 0.0
        for letter, expected_pct in self.lang.frequencies.items():
            observed = counts.get(letter, 0)
            expected = total * (expected_pct / 100.0)
            score += ((observed - expected) ** 2) / expected
        return score

    def crack(self, ciphertext: str, **kwargs: Any) -> AttackResult:
        # Allow overriding language per call if needed
        if "language" in kwargs and kwargs["language"] != self.lang.code:
            self.lang = get_language(kwargs["language"])
            self.cipher = CaesarCipher(language=self.lang.code)

        start = time.perf_counter()

        best_key = 0
        best_plaintext = ciphertext
        best_score = float("inf")
        candidates = []

        for key in range(self.lang.alphabet_size):
            candidate = self.cipher.decrypt(ciphertext, key)
            score = self._chi_squared_score(candidate)
            candidates.append({"key": key, "score": round(score, 2), "preview": candidate[:60]})

            if score < best_score:
                best_score = score
                best_key = key
                best_plaintext = candidate

        elapsed_ms = (time.perf_counter() - start) * 1000
        candidates.sort(key=lambda x: x["score"])

        return AttackResult(
            recovered_plaintext=best_plaintext,
            recovered_key=best_key,
            elapsed_ms=round(elapsed_ms, 3),
            metadata={
                "language": self.lang.name,
                "alphabet_size": self.lang.alphabet_size,
                "chi_squared": round(best_score, 2),
                "top_candidates": candidates[:5],
            },
        )
