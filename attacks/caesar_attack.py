import math
import time
from typing import Any

from ciphers.caesar import CaesarCipher
from core.base_attacker import AttackResult, BaseAttacker
from core.languages import get_language


class CaesarAttacker(BaseAttacker):
    name = "Brute Force + Log-Likelihood Frequency Analysis"
    target_cipher = "Caesar"

    def __init__(self, language: str = "en") -> None:
        self.lang = get_language(language)
        self.cipher = CaesarCipher(language=language)

    def _log_likelihood(self, text: str) -> float:
        letters = self.lang.normalize_letters(text)
        if not letters:
            return float("-inf")

        log_probs = {
            ch: math.log(pct / 100.0)
            for ch, pct in self.lang.frequencies.items()
        }
        return sum(log_probs[ch] for ch in letters if ch in log_probs)

    def crack(self, ciphertext: str, **kwargs: Any) -> AttackResult:
        if "language" in kwargs and kwargs["language"] != self.lang.code:
            self.lang = get_language(kwargs["language"])
            self.cipher = CaesarCipher(language=self.lang.code)

        start = time.perf_counter()

        best_key = 0
        best_plaintext = ciphertext
        best_score = float("-inf")
        candidates = []

        for key in range(self.lang.alphabet_size):
            candidate = self.cipher.decrypt(ciphertext, key)
            score = self._log_likelihood(candidate)
            candidates.append({"key": key, "score": round(score, 2), "preview": candidate[:60]})

            if score > best_score:
                best_score = score
                best_key = key
                best_plaintext = candidate

        elapsed_ms = (time.perf_counter() - start) * 1000
        candidates.sort(key=lambda x: x["score"], reverse=True)

        return AttackResult(
            recovered_plaintext=best_plaintext,
            recovered_key=best_key,
            elapsed_ms=round(elapsed_ms, 3),
            metadata={
                "language": self.lang.name,
                "alphabet_size": self.lang.alphabet_size,
                "log_likelihood": round(best_score, 2),
                "top_candidates": candidates[:5],
            },
        )
