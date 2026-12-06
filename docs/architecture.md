# System Architecture

## 1. Overview

`Cryptanalysis & Encryption Lab` is organized as a layered, modular Python application adhering to the Appendix B repository standard. Cipher implementations, cryptanalysis attackers, shared language/interface primitives, offline statistical language models, tests, and benchmarks are cleanly decoupled so that every attack module can be evaluated and tested independently of the Streamlit UI and encryption session state.

```text
+-------------------------------------------------------------------------+
|        Presentation Layer (app.py + src/ui/: crypto_tab, attack_tab)    |
|  Streamlit UI: Sidebar Algorithm & Language Selector,                   |
|  Encrypt / Decrypt Tab, Cryptanalysis (Crack) Tab                       |
+-----------------------------------+-------------------------------------+
                                    |
          +-------------------------+-------------------------+
          v                                                   v
+-----------------------------+               +-----------------------------+
|     Cipher Modules          |               |     Attack Modules          |
|     (src/ciphers/)          |  decrypt() /  |     (src/attacks/)          |
| - CaesarCipher              |<-- parse -----| - CaesarAttacker            |
| - VigenereCipher            |  (stateless)  | - VigenereAttacker          |
| - SubstitutionCipher        |               | - SubstitutionAttacker      |
| - HillCipher                |               | - HillAttacker              |
| - ColumnarTranspositionCipher |              | - ColumnarTranspositionAttacker |
| - XORCipher                 |               | - XORAttacker               |
| - TwoDESCipher              |               | - TwoDESAttacker            |
| - AESCipher                 |               | - AESAttacker               |
| - RSACipher                 |               | - RSAAttacker               |
| - ElGamalCipher             |               | - ElGamalAttacker           |
+--------------+--------------+               +--------------+--------------+
               |                                             |
               +----------------------+----------------------+
                                      |
                                      v
+-------------------------------------------------------------------------+
|                        Core Layer (src/core/)                           |
| - BaseCipher (abstract encrypt/decrypt contract)                        |
| - BaseAttacker & AttackResult (standardized crack() result dataclass)   |
| - LanguageConfig: ENGLISH (26) & TURKISH (29) alphabets & frequencies   |
| - ngram (cached 3/4-gram loader/normalizer) & primes (Miller-Rabin)     |
+-------------------------------------+-----------------------------------+
                                      |
                                      v
+-------------------------------------------------------------------------+
|                Offline Data Layer (data/substitution/)                  |
| - en.json (UD English-EWT r2.15 train: 12,544 sentences, 3/4-grams)     |
| - tr.json (UD Turkish-IMST r2.15 train: 3,435 sentences, 3/4-grams)     |
+-------------------------------------------------------------------------+
```

![System Architecture](architecture.png)

## 2. Directory Layout

| Path | Purpose |
| --- | --- |
| `app.py` | Streamlit entrypoint wiring sidebar controls and delegating to `src/ui/` |
| `src/core/` | Abstract base classes (`BaseCipher`, `BaseAttacker`, `AttackResult`), `languages.py`, `ngram.py`, and `primes.py` |
| `src/ciphers/` | From-scratch cipher implementations inheriting `BaseCipher` |
| `src/attacks/` | Cryptanalysis modules inheriting `BaseAttacker` and returning `AttackResult` |
| `src/ui/` | Modular Streamlit UI components (`components.py`, `crypto_tab.py`, `attack_tab.py`) |
| `data/substitution/` | Offline character trigram/quadgram models (`en.json`, `tr.json`) and `build_models.py` |
| `tests/` | Unit, statistical recovery, process-isolation, and Streamlit `AppTest` UI tests |
| `benchmarks/` | Multi-run seeded benchmark scripts, configuration (`config.json`), and raw/summary CSV outputs |
| `docs/` | Architecture, Python API reference, and user guide |
| `docker/` | Container build (`Dockerfile`) and `docker-compose.yml` for reproducible execution |
| `.github/workflows/` | Automated CI pipeline (tests, linting, security scan, Docker build) |

## 3. Core Abstractions & Data Flow

1. **Language Normalization (`src/core/languages.py`)**:
   - `LanguageConfig` stores uppercase/lowercase alphabets and unigram frequency tables for English (`en`, 26 letters) and Turkish (`tr`, 29 letters, handling `I/ı` and `İ/i` accurately without locale-dependent `str.upper()` pitfalls).
   - `normalize_letters(text)` extracts only characters belonging to the configured alphabet and maps them to uppercase. Non-alphabet characters (punctuation, whitespace, digits, emojis) are preserved in classical cipher outputs without advancing key/block state.

2. **Cipher Contract (`src/core/base_cipher.py`)**:
   - All implemented ciphers inherit from `BaseCipher` and expose `encrypt(plaintext, key)` and `decrypt(ciphertext, key)`.
   - Random key/keystream generation uses `secrets` for `SubstitutionCipher`, `HillCipher`, `XORCipher`, `TwoDESCipher`, and `AESCipher`. Educational keypair generation in `RSACipher` and `ElGamalCipher` implements Miller-Rabin primality testing from scratch (`random`), with deliberate vulnerability toggles (`close_primes` in RSA, `fixed_nonce` in ElGamal).

3. **Attacker Contract (`src/core/base_attacker.py`)**:
   - Every attacker inherits from `BaseAttacker`, implements `crack(ciphertext, **kwargs) -> AttackResult`, and reports `recovered_plaintext`, `recovered_key`, `elapsed_ms`, optional `accuracy`, and structured `metadata` (scores, candidate lists, timeout flags, warnings, or error messages).
   - **Session Isolation**: Attack modules for classical ciphers and XOR never read encryption session state or call cipher encryption/key-generation routines during cryptanalysis. Attackers import from `src/ciphers/` strictly for stateless ciphertext parsing, candidate decryption verification, or block transform primitives (`_key_schedule`/`_transform_block` in `TwoDESAttacker`).
   - `TwoDESAttacker` uses only the target ciphertext, a matching known-plaintext pair, and an explicitly selected reduced key-space size; it does not read the UI's generated keys.

4. **Shared Statistical Scoring & Primality Helpers (`src/core/ngram.py`, `src/core/primes.py`)**:
   - `core.ngram.load_model(language)` caches (`@lru_cache`) a flat lookup table of interpolated log-probabilities over `(|alphabet| + 1)^4` 4-gram codes (with word boundaries collapsed to `' '` and trigram backoff for unseen quadgrams).
   - This shared core module powers `SubstitutionAttacker` (incremental swap-delta simulated annealing), `HillAttacker` (2x2/3x3 ciphertext-only ranking and marginalized bigram pruning), `ColumnarTranspositionAttacker`, and `XORAttacker` (crib-dragging fragment scoring), eliminating cross-attacker dependencies.
   - `core.primes` provides shared Miller-Rabin primality testing (`is_probable_prime`) and prime generation helpers used by both `RSACipher` and `ElGamalCipher`.

## 4. Implementation Status

All ten algorithms listed in `app.py` are implemented (`Caesar`, `Vigenère`, `Monoalphabetic Substitution`, `Hill Cipher`, `Columnar Transposition`, `XOR / Stream Cipher`, `2DES`, `AES (CBC)`, `RSA`, `ElGamal`).

## 5. Licensing Note

The source code in this repository is licensed under the **MIT License** (`LICENSE`). The derived language models in `data/substitution/` retain their upstream dataset licenses: **CC BY-SA 4.0** for `en.json` (`data/substitution/LICENSE-en.txt`) and **CC BY-NC-SA 4.0** for `tr.json` (`data/substitution/LICENSE-tr.txt`).
