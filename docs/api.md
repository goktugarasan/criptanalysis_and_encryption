# Python API Reference

All modules live under `src/` (configured on `pythonpath` in `pyproject.toml`). If running standalone scripts, add `<repo>/src` to `sys.path`.

---

## Core Interfaces (`src/core/`)

### `BaseCipher` (`core.base_cipher`)
- `encrypt(self, plaintext: str | bytes, key: Any) -> str | bytes`
- `decrypt(self, ciphertext: str | bytes, key: Any) -> str | bytes`

### `AttackResult` & `BaseAttacker` (`core.base_attacker`)
- `AttackResult`:
  - `recovered_plaintext: str | bytes | None`
  - `recovered_key: Any = None`
  - `elapsed_ms: float = 0.0`
  - `accuracy: float | None = None`
  - `metadata: dict[str, Any]`
- `BaseAttacker.crack(self, ciphertext: str | bytes, **kwargs: Any) -> AttackResult`

### `LanguageConfig` (`core.languages`)
- `get_language(code: str = "en") -> LanguageConfig` (`"en"` for English 26-letter alphabet; `"tr"` for Turkish 29-letter alphabet).
- `lang.alphabet_size -> int`
- `lang.normalize_letters(text: str) -> list[str]`

### `N-gram Model Loader` (`core.ngram`)
- `normalize_for_model(text: str, language: LanguageConfig) -> str`: normalizes text for 3/4-gram scoring with word boundaries collapsed to spaces.
- `load_model(language: str) -> tuple[list[float], int]`: cached (`@lru_cache`) interpolated trigram/quadgram log-probability table.

### `Primality Helpers` (`core.primes`)
- `is_probable_prime(n: int, rounds: int = 12) -> bool`: Miller-Rabin primality test.
- `generate_prime(bits: int) -> int`, `next_prime(start: int) -> int`, `generate_safe_prime(bits: int) -> tuple[int, int]`.

---

## Ciphers (`src/ciphers/`)

| Class | Module | Key Format | Notes |
| --- | --- | --- | --- |
| `CaesarCipher(language="en")` | `ciphers.caesar` | `int` shift | Preserves case and non-alphabet chars |
| `VigenereCipher(language="en")` | `ciphers.vigenere` | `str` keyword | Only alphabet letters advance key position |
| `SubstitutionCipher(language="en")` | `ciphers.substitution` | `str` permutation of `lang.upper` | `generate_key()`, `validate_key(key)` |
| `HillCipher(language="en")` | `ciphers.hill` | JSON `str` or `list[list[int]]` (2x2 or 3x3) | `parse_key(key)`, `generate_key(size=2)`, `encrypt(..., padding=True)`, `decrypt(..., padding=True)` |
| `ColumnarTranspositionCipher(language="en")` | `ciphers.columnar_transposition` | Keyword `str` | Stable left-to-right ordering for repeated letters; case and non-letter positions are preserved |
| `XORCipher()` | `ciphers.xor` | Hex `str` or `bytes` | `generate_key(length)`, `parse_key(key)`, `parse_ciphertext(ct)`, `decrypt_bytes(ct, key)`; `encrypt` accepts `str \| bytes` and returns hex `str` |
| `TwoDESCipher()` | `ciphers.two_des` | Pair of 16-character hex keys | `generate_keypair(key_bits=56)`; PKCS#7-padded 8-byte blocks; `encrypt` returns hex and `decrypt_bytes` supports binary plaintext |
| `AESCipher()` | `ciphers.aes` | Hex `str` or `bytes` (128/192/256-bit) | From-scratch FIPS 197 AES-CBC; `generate_key(key_bits=128)`, `generate_iv()`; PKCS#7-padded 16-byte blocks; prepends 16-byte IV (`IV \|\| C`) |
| `RSACipher()` | `ciphers.rsa` | `{"e": int, "n": int}` (pub) / `{"d": int, "n": int, ...}` (priv) | `generate_keypair(bits=32, close_primes=False)`; byte-by-byte UTF-8 encryption as JSON integer list |
| `ElGamalCipher()` | `ciphers.elgamal` | `{"p": int, "g": int, "h": int}` (pub) / `{"p": int, "g": int, "x": int}` (priv) | `generate_keypair(bits=24)`, `encrypt(plaintext, key, fixed_nonce=None)`; returns JSON `[c1, c2]` pairs |

---

## Attackers (`src/attacks/`)

### `CaesarAttacker(language="en")` (`attacks.caesar_attack`)
- `crack(ciphertext)`
- `metadata`: `language`, `alphabet_size`, `log_likelihood`, `top_candidates` (top 5 shifts).

### `VigenereAttacker(language="en", max_key_length=16)` (`attacks.vigenere_attack`)
- `crack(ciphertext, max_key_length=..., language=...)`
- `metadata`: `language`, `expected_ioc`, `bic_score`, `chi_squared`, `kasiski_top_factors`, `ioc_table`, `top_candidates`.

### `SubstitutionAttacker(language="en")` (`attacks.substitution_attack`)
- `crack(ciphertext, mode="annealing", known_plaintext="", timeout_sec=30.0, restarts=12, iterations=12000, seed=None)`
  - `mode="annealing"`: multi-start simulated annealing + hill climbing with n-gram model.
  - `mode="frequency"`: single-letter frequency baseline.
  - `mode="known_plaintext"`: derives bijection from aligned `known_plaintext`.
- `metadata`: `mode`, `language`, `confirmed_mappings`, `key_fully_confirmed`, `warning`, `frequency_table`, plus (`score`, `top_candidates`, `restarts_completed`, `restarts_requested`, `timed_out`, `timeout_sec`) in `"annealing"` mode.

### `HillAttacker(language="en")` (`attacks.hill_attack`)
- `crack(ciphertext, mode="known_plaintext", block_size="auto", padding=True, ...)`
  - `mode="known_plaintext"`: requires `known_plaintext` (and optional `known_ciphertext`, defaulting to `ciphertext`). Uses modular elimination mod 29 (`tr`) or CRT over $\mathbb{F}_2$ and $\mathbb{F}_{13}$ (`en`).
  - `mode="ciphertext_only"`: options `timeout_sec=30.0`, `row_candidates=64`, `block_size="auto" | 2 | 3`, `padding=True`.
- `metadata`: `estimated_block_size`, `attempted_sizes`, `compatible_sizes`, `size_results`, `top_candidates`, `score`, `candidates_evaluated`, `timed_out`, `warning` (or `known_blocks_used`, `modulus`, `unused_partial_letters` for known plaintext).

### `ColumnarTranspositionAttacker(language="en")` (`attacks.columnar_transposition_attack`)
- `crack(ciphertext, max_key_length=12, timeout_sec=30.0, ...)`: ciphertext-only search over key widths and column orders.
- `metadata`: `widths_searched`, `candidates_evaluated`, `score`, `timed_out`, `warning`, and ranked `top_candidates`.

### `XORAttacker(language="en")` (`attacks.xor_attack`)
- `crack(ciphertext, mode="crib_dragging", ...)`
  - `mode="crib_dragging"`: `other_ciphertext`, `crib`, `offset=None`, `timeout_sec=30.0`, `max_candidates=10`, `language="en"|"tr"`.
  - `mode="known_plaintext"`: `other_ciphertext`, `known_plaintext`, `offset=0`.
  - `mode="many_time_pad"`: `ciphertexts=[...]` (at least 2 additional distinct ciphertexts).
- `recovered_key` uses `??` for unknown keystream bytes; `recovered_plaintext` uses `·` for unknown bytes.
- `metadata`: `mode`, `recovered_byte_count`, `target_byte_count`, `coverage_percent`, `recovery_complete`, `known_byte_mask`, `recovered_hex`, `warning`, `timed_out`, plus mode-specific fields (`top_candidates`, `pair_xor_hex`, etc.).

### `AESAttacker()` (`attacks.aes_attack`)
- `crack(ciphertext, mode="padding_oracle", ...)`
  - `mode="padding_oracle"`: requires `oracle(candidate_bytes) -> bool` and optional `timeout_sec=30.0`; recovers CBC plaintext byte-by-byte.
  - `mode="iv_reuse"`: `other_ciphertext`, optional `known_plaintext`; detects `iv_reused` and `shared_prefix_blocks` and recovers matching leading plaintext blocks.

### `RSAAttacker()` (`attacks.rsa_attack`)
- `crack(ciphertext, public_key={"e": ..., "n": ...}, mode="pollard_rho"|"fermat", timeout_sec=30.0)`
- `metadata`: `mode`, `timed_out`, `modulus_bits`, `p`, `q`, `steps` (or `error`).

### `TwoDESAttacker()` (`attacks.two_des_attack`)
- `crack(ciphertext, known_plaintext=..., known_ciphertext=..., key_bits=8, timeout_sec=30.0)` performs a known-plaintext Meet-in-the-Middle search.
- `key_bits` is limited to 16 per key for the interactive demo; full 56-bit DES keys are not practical to search.
- `recovered_key` is a pair of hex DES keys; metadata includes the selected key-space size, steps, and timeout/error information.

### `ElGamalAttacker()` (`attacks.elgamal_attack`)
- `crack(ciphertext, public_key={"p": ..., "g": ..., "h": ...}, mode="bsgs"|"nonce_reuse", timeout_sec=30.0, known_plaintext=..., known_ciphertext=...)`
- `metadata`: `mode`, `prime_bits`, `steps`, `table_size_m`, `timed_out` (for `"bsgs"`) or `reused_c1_matches` (for `"nonce_reuse"`).
