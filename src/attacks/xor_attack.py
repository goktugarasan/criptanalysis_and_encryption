import math
import time
from collections import Counter
from typing import Any

from ciphers.xor import XORCipher
from core.base_attacker import AttackResult, BaseAttacker
from core.languages import get_language
from core.ngram import load_model as _load_model, normalize_for_model as _normalize_for_model


class XORAttacker(BaseAttacker):
    name = "Keystream Reuse / Crib Dragging / Space Voting"
    target_cipher = "XOR / Stream Cipher"

    def __init__(self, language: str = "en") -> None:
        self.lang = get_language(language)
        self.cipher = XORCipher()

    @staticmethod
    def _preview(raw: bytes, mask: list[bool]) -> str:
        # Render contiguous known byte runs independently; do not invent missing UTF-8 bytes.
        pieces = []
        start = 0
        while start < len(raw):
            end = start + 1
            while end < len(raw) and mask[end] == mask[start]:
                end += 1
            pieces.append(raw[start:end].decode("utf-8", errors="backslashreplace")
                          if mask[start] else "·" * (end - start))
            start = end
        return "".join(pieces)

    def _recover(self, target: bytes, stream: dict[int, int], start: float,
                 metadata: dict[str, Any]) -> AttackResult:
        mask = [i in stream for i in range(len(target))]
        raw = bytes(value ^ stream[i] if mask[i] else 0 for i, value in enumerate(target))
        complete = all(mask)
        evidence = ("Derived from supplied known plaintext, conditional on that pair and the reuse assumption being correct."
                    if metadata["mode"] == "known_plaintext" else
                    "Crib/space-voting results are hypotheses; positions marked in the byte mask are not verified facts.")
        metadata.update({
            "recovered_byte_count": sum(mask), "target_byte_count": len(target),
            "coverage_percent": round(100 * sum(mask) / len(target), 2),
            "recovery_complete": complete, "known_byte_mask": mask,
            "evidence": evidence,
            "recovered_hex": "".join(f"{value:02x}" if mask[i] else "??" for i, value in enumerate(raw)),
            "warning": "Assumes the same keystream was reused from the same starting position. "
                       + evidence + " "
                       "Coverage is recovered byte coverage, not an accuracy or confidence percentage. "
                       "Unknown bytes are shown as ·; incomplete UTF-8 is escaped. XOR provides no authentication.",
        })
        recovered_key = "".join(f"{stream[i]:02x}" if mask[i] else "??" for i in range(len(target)))
        return AttackResult(self._preview(raw, mask), recovered_key,
                            round((time.perf_counter() - start) * 1000, 3), metadata=metadata)

    @staticmethod
    def _offset(value: Any, maximum: int) -> int:
        if type(value) is not int or not 0 <= value <= maximum:
            raise ValueError(f"Byte offset must be an integer between 0 and {maximum}.")
        return value

    def _fragment_score(self, raw: bytes) -> tuple[float, bool]:
        # A correct byte-aligned crib can cut a target UTF-8 character at either end.
        # Score its valid interior without claiming those missing boundary bytes.
        left = 0
        while left < min(3, len(raw)) and 128 <= raw[left] <= 191:
            left += 1
        interior = raw[left:]
        trimmed = left
        try:
            text = interior.decode("utf-8")
        except UnicodeDecodeError as exc:
            if exc.reason != "unexpected end of data" or exc.end != len(interior):
                return float("-inf"), False
            trimmed += len(interior) - exc.start
            text = interior[:exc.start].decode("utf-8")
        complete = trimmed == 0
        if any(not ch.isprintable() and ch not in "\n\r\t" for ch in text):
            return float("-inf"), complete
        normalized = _normalize_for_model(text, self.lang)
        letters = self.lang.normalize_letters(text)
        if not letters:
            return -30.0, complete
        if len(normalized) >= 4:
            table, base = _load_model(self.lang.code)
            indices = {ch: i for i, ch in enumerate(self.lang.upper + " ")}
            values = [indices[ch] for ch in normalized]
            score = sum(table[((a * base + b) * base + c) * base + d]
                        for a, b, c, d in zip(values, values[1:], values[2:], values[3:])) / (len(values) - 3)
        else:
            score = -12 + sum(math.log(self.lang.frequencies[ch] / 100) for ch in letters) / len(letters)
        # Avoid rewarding fragments with few recognized letters just for being printable.
        recognized = set(self.lang.upper + self.lang.lower)
        score -= 15 * sum(ch.isalpha() and ch not in recognized for ch in text) / max(1, len(text))
        return score - 0.5 * trimmed, complete

    def crack(self, ciphertext: str | bytes, **kwargs: Any) -> AttackResult:
        start = time.perf_counter()
        mode = kwargs.get("mode", "crib_dragging")
        metadata = {"mode": mode, "timed_out": False}
        try:
            if "language" in kwargs:
                self.lang = get_language(kwargs["language"])
            target = self.cipher.parse_ciphertext(ciphertext)
            if not target:
                raise ValueError("Provide a nonempty target ciphertext.")
            if mode not in ("crib_dragging", "known_plaintext", "many_time_pad"):
                raise ValueError("Use 'crib_dragging', 'known_plaintext' or 'many_time_pad'.")
            if mode == "many_time_pad":
                references = kwargs.get("ciphertexts", [])
                if not isinstance(references, list):
                    raise ValueError("Provide a list of additional ciphertexts.")
                messages = [target] + [self.cipher.parse_ciphertext(value) for value in references]
                if len(messages) < 3 or any(not value for value in messages):
                    raise ValueError("Space voting requires the target and at least two nonempty additional ciphertexts.")
                if len(set(messages)) != len(messages):
                    raise ValueError("Duplicate ciphertexts must not be used as independent voting evidence.")
                votes = [Counter() for _ in messages]
                for i, first in enumerate(messages):
                    for j in range(i + 1, len(messages)):
                        for pos, (a, b) in enumerate(zip(first, messages[j])):
                            value = a ^ b
                            if 65 <= value <= 90 or 97 <= value <= 122:
                                votes[i][pos] += 1
                                votes[j][pos] += 1
                stream = {}
                for pos in range(len(target)):
                    proposals: Counter[int] = Counter()
                    for i, message in enumerate(messages):
                        if pos < len(message) and votes[i][pos] >= 2:
                            proposals[message[pos] ^ 32] += votes[i][pos]
                    ranked = proposals.most_common()
                    if not ranked or (len(ranked) > 1 and ranked[0][1] == ranked[1][1]):
                        continue
                    key_byte = ranked[0][0]
                    decoded = [message[pos] ^ key_byte for message in messages if pos < len(message)]
                    if all(value in (9, 10, 13) or 32 <= value < 127
                           or 128 <= value <= 244 and value not in (192, 193) for value in decoded):
                        stream[pos] = key_byte
                metadata.update({"message_count": len(messages), "assumption": "ASCII space/letter voting; UTF-8 recovery may be partial."})
                return self._recover(target, stream, start, metadata)

            reference = self.cipher.parse_ciphertext(kwargs.get("other_ciphertext", ""))
            if not reference:
                raise ValueError("Provide the other ciphertext encrypted with the same keystream.")
            metadata["pair_xor_hex"] = bytes(a ^ b for a, b in zip(target, reference)).hex()
            if mode == "known_plaintext":
                known = kwargs.get("known_plaintext", "")
                if not isinstance(known, str) or not known:
                    raise ValueError("Provide a nonempty known plaintext belonging to the other ciphertext.")
                fragment = known.encode("utf-8")
                offset = self._offset(kwargs.get("offset", 0), len(reference))
                if offset + len(fragment) > len(reference) or offset >= len(target):
                    raise ValueError("Known text must fit the other ciphertext and overlap the target at this byte offset.")
                stream = {offset + i: value ^ reference[offset + i] for i, value in enumerate(fragment)}
                metadata.update({"offset": offset, "derived_keystream_hex": bytes(stream.values()).hex(),
                                 "assumption": "Known plaintext is correct and belongs to the other ciphertext."})
                return self._recover(target, stream, start, metadata)

            crib = kwargs.get("crib", "")
            if not isinstance(crib, str) or not crib:
                raise ValueError("Provide a nonempty crib guessed to occur in the other message.")
            fragment = crib.encode("utf-8")
            overlap = min(len(target), len(reference))
            if len(fragment) > overlap:
                raise ValueError("Crib is longer than the overlapping ciphertext bytes.")
            timeout = float(kwargs.get("timeout_sec", 30.0))
            limit = kwargs.get("max_candidates", 10)
            if not math.isfinite(timeout) or not 0 < timeout <= 60:
                raise ValueError("Attack timeout must be greater than 0 and at most 60 seconds.")
            if type(limit) is not int or not 1 <= limit <= 100:
                raise ValueError("Candidate limit must be an integer between 1 and 100.")
            offset = kwargs.get("offset")
            offsets = range(overlap - len(fragment) + 1) if offset is None else [
                self._offset(offset, overlap - len(fragment))
            ]
            deadline = start + timeout
            candidates = []
            for pos in offsets:
                if time.perf_counter() >= deadline:
                    metadata["timed_out"] = True
                    break
                stream_bytes = bytes(a ^ b for a, b in zip(fragment, reference[pos:pos + len(fragment)]))
                recovered = bytes(a ^ b for a, b in zip(stream_bytes, target[pos:pos + len(fragment)]))
                score, utf8 = self._fragment_score(recovered)
                candidates.append({"offset": pos, "score": round(score, 5),
                                   "target_fragment": recovered.decode("utf-8", errors="backslashreplace"),
                                   "target_hex": recovered.hex(), "keystream_hex": stream_bytes.hex(),
                                   "utf8_complete": utf8})
            candidates.sort(key=lambda row: row["score"], reverse=True)
            if not candidates:
                raise ValueError("No crib position evaluated before timeout.")
            best = candidates[0]
            stream = {best["offset"] + i: value for i, value in enumerate(bytes.fromhex(best["keystream_hex"]))}
            metadata.update({"language": self.lang.name, "positions_evaluated": len(candidates),
                             "top_candidates": candidates[:limit], "offset": best["offset"],
                             "score": best["score"], "assumption": "Crib is a guess about the OTHER plaintext."})
            return self._recover(target, stream, start, metadata)
        except (ValueError, TypeError, OSError) as exc:
            metadata["error"] = str(exc)
            return AttackResult(None, elapsed_ms=round((time.perf_counter() - start) * 1000, 3), metadata=metadata)
