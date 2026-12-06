import math
import random
import time
from typing import Any

from ciphers.columnar_transposition import ColumnarTranspositionCipher
from core.base_attacker import AttackResult, BaseAttacker
from core.languages import get_language
from core.ngram import load_model as _load_model, normalize_for_model as _normalize_for_model


class ColumnarTranspositionAttacker(BaseAttacker):
    name = "Ciphertext-Only N-gram Search"
    target_cipher = "Columnar Transposition"

    def __init__(self, language: str = "en") -> None:
        self.lang = get_language(language)
        self.cipher = ColumnarTranspositionCipher(language)
        self.table, self.model_size = _load_model(language)
        self.model_indices = {
            letter: index
            for index, letter in enumerate(self.lang.upper + " ")
        }

    def _score(self, plaintext: str) -> float:
        normalized = _normalize_for_model(plaintext, self.lang)
        encoded = [self.model_indices[letter] for letter in normalized]
        gram_count = max(1, len(encoded) - 3)
        score = 0.0
        for start in range(gram_count):
            code = 0
            for value in encoded[start:start + 4]:
                code = code * self.model_size + value
            score += self.table[code]
        return score / gram_count

    def _key_for_order(self, order: list[int]) -> str:
        key = [""] * len(order)
        for rank, column in enumerate(order):
            key[column] = self.lang.upper[rank]
        return "".join(key)

    def crack(self, ciphertext: str | bytes, **kwargs: Any) -> AttackResult:
        start = time.perf_counter()
        if not isinstance(ciphertext, str):
            return AttackResult(None, metadata={"error": "Ciphertext must be text."})

        mode = kwargs.get("mode", "ciphertext_only")
        if mode != "ciphertext_only":
            return AttackResult(None, metadata={"error": "Unsupported attack mode."})

        try:
            max_width = int(kwargs.get("max_key_length", 12))
            timeout_sec = float(kwargs.get("timeout_sec", 30.0))
            restarts = int(kwargs.get("restarts", 3))
            iterations = int(kwargs.get("iterations", 1200))
        except (TypeError, ValueError):
            return AttackResult(None, metadata={"error": "Search options must be numeric."})

        if not 2 <= max_width <= self.lang.alphabet_size:
            return AttackResult(None, metadata={"error": "Maximum key length is out of range."})
        if not math.isfinite(timeout_sec) or not 0 < timeout_sec <= 60:
            return AttackResult(None, metadata={"error": "Timeout must be between 0 and 60 seconds."})
        if not 1 <= restarts <= 20 or not 1 <= iterations <= 20000:
            return AttackResult(None, metadata={"error": "Search effort is out of range."})

        letters = self.lang.normalize_letters(ciphertext)
        if len(letters) < 4:
            return AttackResult(None, metadata={"error": "At least four valid letters are required."})

        effective_max = min(max_width, len(letters) - 1)
        deadline = time.perf_counter() + timeout_sec
        rng = random.Random(kwargs.get("seed"))
        candidates: dict[str, dict[str, Any]] = {}
        evaluations = 0
        timed_out = False
        searched_widths: list[int] = []

        for width in range(2, effective_max + 1):
            searched_widths.append(width)
            for restart in range(restarts):
                order = list(range(width))
                if restart:
                    rng.shuffle(order)
                key = self._key_for_order(order)
                plaintext = self.cipher.decrypt(ciphertext, key)
                score = self._score(plaintext)
                evaluations += 1
                local_order, local_plaintext, local_score = order[:], plaintext, score

                for step in range(iterations):
                    if step % 32 == 0 and time.perf_counter() >= deadline:
                        timed_out = True
                        break

                    first, second = rng.sample(range(width), 2)
                    order[first], order[second] = order[second], order[first]
                    key = self._key_for_order(order)
                    candidate_plaintext = self.cipher.decrypt(ciphertext, key)
                    candidate_score = self._score(candidate_plaintext)
                    evaluations += 1
                    delta = candidate_score - score
                    temperature = 0.15 * (0.02 ** (step / max(1, iterations - 1)))

                    if delta >= 0 or rng.random() < math.exp(delta / temperature):
                        score = candidate_score
                        plaintext = candidate_plaintext
                    else:
                        order[first], order[second] = order[second], order[first]

                    if score > local_score:
                        local_order = order[:]
                        local_plaintext = plaintext
                        local_score = score

                key = self._key_for_order(local_order)
                candidate = {
                    "key": key,
                    "width": width,
                    "score": round(local_score, 4),
                    "preview": local_plaintext[:60],
                }
                if key not in candidates or local_score > candidates[key]["raw_score"]:
                    candidates[key] = {**candidate, "raw_score": local_score}

                if timed_out:
                    break
            if timed_out:
                break

        ranked = sorted(
            candidates.values(),
            key=lambda candidate: candidate["raw_score"],
            reverse=True,
        )
        best = ranked[0]
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        metadata = {
            "mode": mode,
            "language": self.lang.name,
            "score": best["score"],
            "candidates_evaluated": evaluations,
            "widths_searched": searched_widths,
            "timed_out": timed_out,
            "warning": (
                "Ciphertext-only n-gram search is an estimate; short or unusual text may rank the wrong key. "
                "Any keyword with the same relative alphabetical letter order produces the same column "
                "permutation, so the estimated key is a canonical equivalent (A, B, C, ...) rather than "
                "necessarily the original keyword."
            ),
            "top_candidates": [
                {key: value for key, value in candidate.items() if key != "raw_score"}
                for candidate in ranked[:5]
            ],
        }
        return AttackResult(
            recovered_plaintext=self.cipher.decrypt(ciphertext, best["key"]),
            recovered_key=best["key"],
            elapsed_ms=elapsed_ms,
            metadata=metadata,
        )
