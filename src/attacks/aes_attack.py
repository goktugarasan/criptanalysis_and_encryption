import time
from typing import Any, Callable

from ciphers.aes import AESCipher
from core.base_attacker import AttackResult, BaseAttacker


class AESAttacker(BaseAttacker):
    """Plaintext-recovery attacks against AES-CBC (Padding Oracle and IV Reuse)."""

    name = "AES-CBC Plaintext Recovery"
    target_cipher = "AES (CBC)"
    SUPPORTED_MODES = ("padding_oracle", "iv_reuse")

    @staticmethod
    def _failure(start: float, error: str, **metadata: Any) -> AttackResult:
        return AttackResult(
            None,
            elapsed_ms=round((time.perf_counter() - start) * 1000, 3),
            metadata={"error": error, **metadata},
        )

    @staticmethod
    def _to_bytes(value: Any, label: str) -> bytes:
        if isinstance(value, bytes):
            return value
        if isinstance(value, str):
            return value.encode("utf-8")
        raise ValueError(f"{label} must be text or raw bytes.")

    @staticmethod
    def _split_blocks(raw: bytes) -> list[bytes]:
        size = AESCipher.block_size
        return [raw[i:i + size] for i in range(0, len(raw), size)]

    def _attack_padding_oracle(self, ciphertext: str | bytes, start: float, kwargs: dict[str, Any]) -> AttackResult:
        oracle: Callable[[bytes], bool] | None = kwargs.get("oracle")
        if not callable(oracle):
            return self._failure(start, "A callable padding oracle(ciphertext_bytes) -> bool is required.")

        timeout_sec = kwargs.get("timeout_sec", 10.0)
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)) or timeout_sec <= 0 or timeout_sec > 120:
            return self._failure(start, "Timeout must be between 0 and 120 seconds.")

        raw = AESCipher.parse_ciphertext(ciphertext)
        blocks = self._split_blocks(raw)
        num_cipher_blocks = len(blocks) - 1
        deadline = start + float(timeout_sec)

        oracle_queries = 0
        recovered_padded = bytearray()

        for block_idx in range(1, len(blocks)):
            prev_block = blocks[block_idx - 1]
            curr_block = blocks[block_idx]
            intermediate = bytearray(16)
            plain_block = bytearray(16)

            for pos in range(15, -1, -1):
                pad_val = 16 - pos
                craft = bytearray(16)
                for j in range(pos + 1, 16):
                    craft[j] = intermediate[j] ^ pad_val

                found_guess: int | None = None
                for guess in range(256):
                    if time.perf_counter() > deadline:
                        return self._failure(
                            start,
                            f"Padding oracle timed out after {block_idx - 1} of {num_cipher_blocks} blocks.",
                            mode="padding_oracle",
                            timed_out=True,
                            oracle_queries=oracle_queries,
                            blocks_recovered=block_idx - 1,
                        )

                    craft[pos] = guess
                    oracle_queries += 1
                    if oracle(bytes(craft) + curr_block):
                        if pos == 15:
                            # Disambiguate 0x01 from accidental valid multi-byte padding (e.g. 0x02 0x02).
                            verify = bytearray(craft)
                            verify[14] ^= 0x01
                            oracle_queries += 1
                            if not oracle(bytes(verify) + curr_block):
                                continue
                        found_guess = guess
                        break

                if found_guess is None:
                    return self._failure(
                        start,
                        f"Padding oracle failed to find a valid byte at block {block_idx - 1}, offset {pos}.",
                        mode="padding_oracle",
                        timed_out=False,
                        oracle_queries=oracle_queries,
                        blocks_recovered=block_idx - 1,
                    )

                intermediate[pos] = found_guess ^ pad_val
                plain_block[pos] = intermediate[pos] ^ prev_block[pos]

            recovered_padded.extend(plain_block)

        padding_valid = True
        try:
            recovered_bytes = AESCipher.unpad_plaintext(bytes(recovered_padded))
        except ValueError:
            padding_valid = False
            recovered_bytes = bytes(recovered_padded)

        try:
            recovered_text = recovered_bytes.decode("utf-8")
            valid_utf8 = True
        except UnicodeDecodeError:
            recovered_text = recovered_bytes.decode("utf-8", errors="replace")
            valid_utf8 = False

        return AttackResult(
            recovered_text,
            recovered_key=None,
            elapsed_ms=round((time.perf_counter() - start) * 1000, 3),
            metadata={
                "mode": "padding_oracle",
                "blocks_recovered": num_cipher_blocks,
                "oracle_queries": oracle_queries,
                "padding_valid": padding_valid,
                "valid_utf8": valid_utf8,
                "recovered_hex": recovered_bytes.hex(),
                "timed_out": False,
                "warning": (
                    "CBC padding oracle recovers plaintext bytes solely from padding-validity responses, "
                    "without knowing the encryption key."
                ),
            },
        )

    def _attack_iv_reuse(self, ciphertext: str | bytes, start: float, kwargs: dict[str, Any]) -> AttackResult:
        raw1 = AESCipher.parse_ciphertext(ciphertext)
        if "other_ciphertext" not in kwargs or (
            isinstance(kwargs["other_ciphertext"], str) and not kwargs["other_ciphertext"].strip()
        ):
            return self._failure(start, "A second CBC ciphertext is required to analyze IV reuse.")
        raw2 = AESCipher.parse_ciphertext(kwargs["other_ciphertext"])

        iv1, iv2 = raw1[:16], raw2[:16]
        iv_reused = iv1 == iv2
        blocks1 = self._split_blocks(raw1[16:])
        blocks2 = self._split_blocks(raw2[16:])

        min_blocks = min(len(blocks1), len(blocks2))
        shared_prefix_blocks = 0
        if iv_reused:
            for i in range(min_blocks):
                if blocks1[i] == blocks2[i]:
                    shared_prefix_blocks += 1
                else:
                    break

        recovered_text: str | None = None
        recovered_bytes_hex: str | None = None
        known_raw = kwargs.get("known_plaintext")
        if known_raw is not None and (not isinstance(known_raw, str) or known_raw != ""):
            known_bytes = self._to_bytes(known_raw, "Known plaintext")
            known_padded = AESCipher.pad_plaintext(known_bytes) if len(known_bytes) < len(raw2) - 16 else None
            prefix_bytes = bytearray()
            for i in range(shared_prefix_blocks):
                end = (i + 1) * 16
                if end <= len(known_bytes):
                    prefix_bytes.extend(known_bytes[i * 16:end])
                elif known_padded is not None and len(known_padded) == len(raw2) - 16 and end <= len(known_padded):
                    block = known_padded[i * 16:end]
                    if i == len(blocks2) - 1:
                        try:
                            block = AESCipher.unpad_plaintext(block)
                        except ValueError:
                            pass
                    prefix_bytes.extend(block)
                else:
                    break
            if prefix_bytes:
                recovered_bytes_hex = bytes(prefix_bytes).hex()
                recovered_text = bytes(prefix_bytes).decode("utf-8", errors="replace")

        return AttackResult(
            recovered_text,
            recovered_key=None,
            elapsed_ms=round((time.perf_counter() - start) * 1000, 3),
            metadata={
                "mode": "iv_reuse",
                "iv_reused": iv_reused,
                "iv1_hex": iv1.hex(),
                "iv2_hex": iv2.hex(),
                "shared_prefix_blocks": shared_prefix_blocks,
                "recovered_hex": recovered_bytes_hex,
                "warning": (
                    "CBC IV reuse leaks identical plaintext prefixes via identical leading ciphertext blocks, "
                    "though blocks after the first difference remain hidden."
                ),
            },
        )

    def crack(self, ciphertext: str | bytes, **kwargs: Any) -> AttackResult:
        start = time.perf_counter()
        mode = kwargs.get("mode", "padding_oracle")
        if not isinstance(mode, str) or mode not in self.SUPPORTED_MODES:
            return self._failure(start, f"Unsupported AES attack mode: {mode}.")

        try:
            if mode == "padding_oracle":
                return self._attack_padding_oracle(ciphertext, start, kwargs)
            return self._attack_iv_reuse(ciphertext, start, kwargs)
        except (TypeError, ValueError) as exc:
            return self._failure(start, str(exc), mode=mode)
