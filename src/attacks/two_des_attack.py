import math
import time
from typing import Any

from ciphers.two_des import (
    TwoDESCipher,
    _key_schedule,
    _transform_block,
)
from core.base_attacker import AttackResult, BaseAttacker


class TwoDESAttacker(BaseAttacker):
    name = "Meet-in-the-Middle"
    target_cipher = "2DES"

    def __init__(self) -> None:
        self.cipher = TwoDESCipher()

    @staticmethod
    def _failure(start: float, error: str, **metadata: Any) -> AttackResult:
        return AttackResult(
            None,
            elapsed_ms=round((time.perf_counter() - start) * 1000, 3),
            metadata={"error": error, **metadata},
        )

    @staticmethod
    def _matches_known_pair(
        plaintext: bytes,
        ciphertext: bytes,
        subkeys1: tuple[int, ...],
        subkeys2: tuple[int, ...],
    ) -> bool:
        for offset in range(0, len(plaintext), TwoDESCipher.block_size):
            block = int.from_bytes(plaintext[offset:offset + 8], "big")
            encrypted = _transform_block(block, subkeys1)
            encrypted = _transform_block(encrypted, subkeys2)
            if encrypted.to_bytes(8, "big") != ciphertext[offset:offset + 8]:
                return False
        return True

    def crack(self, ciphertext: str | bytes, **kwargs: Any) -> AttackResult:
        start = time.perf_counter()
        try:
            target = self.cipher.parse_ciphertext(ciphertext)
            known_ciphertext = self.cipher.parse_ciphertext(kwargs["known_ciphertext"])
            known_plaintext = kwargs["known_plaintext"]
            padded_plaintext = self.cipher.pad_plaintext(known_plaintext)
        except KeyError:
            return self._failure(start, "Known plaintext and matching ciphertext are required.")
        except (TypeError, ValueError) as exc:
            return self._failure(start, str(exc))

        if len(padded_plaintext) != len(known_ciphertext):
            return self._failure(start, "Known plaintext and ciphertext block lengths do not match.")

        key_bits = kwargs.get("key_bits", 8)
        timeout_sec = kwargs.get("timeout_sec", 30.0)
        if type(key_bits) is not int or not 1 <= key_bits <= 16:
            return self._failure(start, "MITM key-space size must be between 1 and 16 bits per key.")
        if not isinstance(timeout_sec, (int, float)) or not math.isfinite(timeout_sec):
            return self._failure(start, "Timeout must be a finite number of seconds.")
        if not 0 < timeout_sec <= 60:
            return self._failure(start, "Timeout must be greater than 0 and at most 60 seconds.")

        deadline = time.perf_counter() + timeout_sec
        key_count = 1 << key_bits
        known_block = int.from_bytes(padded_plaintext[:8], "big")
        known_cipher_block = int.from_bytes(known_ciphertext[:8], "big")
        forward: dict[int, list[int]] = {}
        steps = 0

        for key1_index in range(key_count):
            if key1_index % 64 == 0 and time.perf_counter() >= deadline:
                return self._failure(
                    start,
                    "Meet-in-the-middle search timed out during the forward pass.",
                    timed_out=True,
                    phase="forward",
                    steps=steps,
                    key_bits=key_bits,
                )
            key1 = bytes.fromhex(self.cipher.key_from_index(key1_index, key_bits))
            middle = _transform_block(known_block, _key_schedule(key1))
            forward.setdefault(middle, []).append(key1_index)
            steps += 1

        for key2_index in range(key_count):
            if key2_index % 64 == 0 and time.perf_counter() >= deadline:
                return self._failure(
                    start,
                    "Meet-in-the-middle search timed out during the reverse pass.",
                    timed_out=True,
                    phase="reverse",
                    steps=steps,
                    key_bits=key_bits,
                )
            key2 = bytes.fromhex(self.cipher.key_from_index(key2_index, key_bits))
            reverse_schedule = tuple(reversed(_key_schedule(key2)))
            middle = _transform_block(known_cipher_block, reverse_schedule)
            steps += 1

            for key1_index in forward.get(middle, []):
                key1 = bytes.fromhex(self.cipher.key_from_index(key1_index, key_bits))
                subkeys1 = _key_schedule(key1)
                subkeys2 = tuple(reversed(reverse_schedule))
                if not self._matches_known_pair(
                    padded_plaintext,
                    known_ciphertext,
                    subkeys1,
                    subkeys2,
                ):
                    continue

                recovered_key = (key1.hex(), key2.hex())
                try:
                    recovered_plaintext = self.cipher.decrypt(target, recovered_key)
                except ValueError as exc:
                    return self._failure(
                        start,
                        f"Key pair recovered, but target decryption failed: {exc}",
                        timed_out=False,
                        steps=steps,
                        key_bits=key_bits,
                        recovered_key=recovered_key,
                    )

                return AttackResult(
                    recovered_plaintext,
                    recovered_key=recovered_key,
                    elapsed_ms=round((time.perf_counter() - start) * 1000, 3),
                    metadata={
                        "mode": "meet_in_the_middle",
                        "key_bits_per_key": key_bits,
                        "steps": steps,
                        "forward_entries": len(forward),
                        "timed_out": False,
                        "warning": (
                            "Educational attack uses a reduced key space. "
                            "Full 56-bit DES keys are not practical to search this way."
                        ),
                    },
                )

        return self._failure(
            start,
            f"No matching key pair found in the {key_bits}-bit-per-key search space.",
            mode="meet_in_the_middle",
            key_bits_per_key=key_bits,
            steps=steps,
            forward_entries=len(forward),
            timed_out=False,
        )
