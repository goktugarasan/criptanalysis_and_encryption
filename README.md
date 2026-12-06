# Cryptanalysis & Encryption Lab

From-scratch Python implementation and empirical cryptanalysis of classical and modern cryptographic algorithms, paired with an interactive Streamlit workbench and reproducible multi-seed benchmarks.

## Features

- **10 Implemented Ciphers & Cryptanalysis Modules** (all 10 algorithms in `app.py`):
  - **Classical (EN 26-letter & TR 29-letter):** Caesar, Vigenère, Monoalphabetic Substitution, Hill Cipher (`2x2` / `3x3`), and Columnar Transposition.
  - **Modern & Stream:** XOR / Stream Cipher (UTF-8 & raw bytes), 2DES, AES (CBC), textbook RSA, and ElGamal.
- **Session-Isolated Cryptanalysis:** Attackers operate strictly on ciphertexts (and declared public parameters, known-plaintext inputs, or padding-oracle responses) without reading encryption keys or UI session state.
- **Offline N-gram Scoring:** Prebuilt English (`UD_English-EWT`) and Turkish (`UD_Turkish-IMST`) 3/4-gram models in `data/substitution/` with zero runtime network dependencies.
- **Reproducible Engineering:** Automated tests (`pytest`), seeded `10`-run benchmark suite with raw/summary CSVs and paired statistical tests, Docker setup, and GitHub Actions CI.

## Implemented Algorithms (Summary)

| # | Algorithm | Encryption / Key Model | Cryptanalysis Modes |
| --- | --- | --- | --- |
| 1 | **Caesar** | Modular shift (`mod 26` EN / `mod 29` TR) | Brute-force + multinomial log-likelihood |
| 2 | **Vigenère** | Repeating alphabetic keyword | Kasiski examination + Index of Coincidence + BIC / log-likelihood |
| 3 | **Monoalphabetic Substitution** | Alphabet permutation (`secrets`) | N-gram simulated annealing + hill-climbing, Frequency Analysis baseline, Known Plaintext |
| 4 | **Hill Cipher** | `2x2` / `3x3` invertible integer JSON matrix; optional reversible count padding (`1..block_size` uppercase suffix) | Known Plaintext (modular elimination + CRT mod 2 & 13 for EN, mod 29 for TR); Ciphertext-Only (auto `2x2`/`3x3`, row shortlist + pair beam + n-gram ranking) |
| 5 | **Columnar Transposition** | Keyword-based column permutation; preserves case and non-letter positions | Ciphertext-only key-width and column-order search ranked with offline n-gram scoring |
| 6 | **XOR / Stream Cipher** | Finite hex/byte keystream XOR (`C = P XOR S`, non-repeating, UTF-8/binary) | Keystream reuse: Crib Dragging (n-gram scored), Known Plaintext (`·` / `??` for unknowns), Many-Time Pad (space voting) |
| 7 | **2DES** | Two sequential DES encryptions; PKCS#7-padded 8-byte blocks; two 64-bit hex keys | Known-Plaintext Meet-in-the-Middle (demonstrated with a reduced key space per key) |
| 8 | **AES (CBC)** | From-scratch FIPS 197 AES-128/192/256 in CBC mode; PKCS#7-padded 16-byte blocks; prepends 16-byte IV | CBC Padding Oracle, CBC IV Reuse |
| 9 | **RSA** | From-scratch Miller-Rabin primes, byte-by-byte JSON blocks, optional `close_primes` | Pollard's Rho (small modulus), Fermat's Factorization (`p ≈ q`) |
| 10 | **ElGamal** | Safe prime `p = 2q + 1`, byte-by-byte `[c1, c2]` pairs, optional `fixed_nonce` | Baby-Step Giant-Step (DLP), Nonce Reuse (known plaintext) |

> **Note:** Classical statistical attacks and XOR crib/space-voting return ranked estimates rather than certainty; short, repetitive, or non-standard inputs may remain ambiguous. The 2DES MITM demo deliberately restricts each key's search space; full 56-bit DES keys are not practical to crack this way. In **AES (CBC)**, the CBC Padding Oracle demo runs against a simulated oracle backed by the active key while exposing only valid/invalid PKCS#7 padding booleans to the attacker. Keep Hill's padding checkbox consistent across encryption, decryption, and attacks.

## Architecture

```mermaid
flowchart TD
    UI["Presentation Layer: Streamlit UI (app.py)"]
    Ciphers["Cipher Modules (src/ciphers/)"]
    Attacks["Attack Modules (src/attacks/)"]
    Core["Core Contracts & Languages (src/core/: BaseCipher, BaseAttacker, AttackResult, EN/TR)"]
    Data["Offline N-gram Models (data/substitution/en.json, tr.json)"]

    UI --> Ciphers
    UI --> Attacks
    Ciphers --> Core
    Attacks --> Core
    Attacks --> Data
```

Detailed documentation: [Architecture](docs/architecture.md) · [Python API](docs/api.md) · [User Guide](docs/user_guide.md)

## Installation

```bash
git clone https://github.com/goktugarasan/criptanalysis_and_encryption.git
cd criptanalysis_and_encryption
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

**Launch the interactive Streamlit workbench:**

```bash
streamlit run app.py
```

**Run the test suite:**

```bash
python -m pytest
```

**Run with Docker:**

```bash
docker compose -f docker/docker-compose.yml up --build
```

## Benchmarks & Results Summary

Reproduce all benchmark tables and raw CSV outputs (`10` seeded runs per configuration after warm-up) with a single command:

```bash
python benchmarks/run_benchmarks.py
```

Summary from [benchmarks/results/summary.csv](benchmarks/results/summary.csv) and [benchmarks/results/statistical_tests.csv](benchmarks/results/statistical_tests.csv) (see [benchmarks/README.md](benchmarks/README.md) and [benchmarks/results/environment.json](benchmarks/results/environment.json) for hardware/software specs):

| Algorithm / Attack | Lang | Runs | Success Rate | Mean Latency ± SD | Accuracy / Coverage |
| --- | --- | ---: | ---: | ---: | ---: |
| Caesar (`log_likelihood`) | EN / TR | 10 | 100.0% / 100.0% | 13.45 ± 0.94 ms / 12.98 ± 0.94 ms | 100.0% / 100.0% |
| Vigenère (`kasiski_ioc_bic`) | EN / TR | 10 | 100.0% / 100.0% | 42.68 ± 8.34 ms / 49.48 ± 8.82 ms | 100.0% / 100.0% |
| Substitution (`frequency` baseline) | EN / TR | 10 | 0.0% / 0.0% | 0.18 ± 0.04 ms / 0.27 ± 0.07 ms | 36.63% / 37.10% |
| Substitution (`annealing`, *p* = 0.001953) | EN / TR | 10 | 100.0% / 100.0% | 4193.39 ± 482.81 ms / 3725.95 ± 282.08 ms | 100.0% / 100.0% |
| Hill 2×2 (`known_plaintext` / `ciphertext_only`) | EN | 10 | 100.0% / 100.0% | 0.96 ± 0.21 ms / 962.55 ± 51.65 ms | 100.0% / 100.0% |
| Hill 2×2 (`known_plaintext` / `ciphertext_only`) | TR | 10 | 100.0% / 100.0% | 0.87 ± 0.16 ms / 114.87 ± 7.59 ms | 100.0% / 100.0% |
| Hill 3×3 (`known_plaintext` / `ciphertext_only`) | EN | 10 | 100.0% / 100.0% | 1.02 ± 0.18 ms / 953.05 ± 38.73 ms | 100.0% / 100.0% |
| Hill 3×3 (`known_plaintext` / `ciphertext_only`) | TR | 10 | 100.0% / 100.0% | 0.99 ± 0.17 ms / 1378.61 ± 74.22 ms | 100.0% / 100.0% |
| XOR (`known_plaintext`) | EN / TR | 10 | 100.0% / 100.0% | 0.08 ± 0.02 ms / 0.08 ± 0.02 ms | 100.0% / 100.0% |
| XOR (`crib_dragging` / `many_time_pad`) | EN | 10 | 100.0% / 100.0% | 0.71 ± 0.15 ms / 0.37 ± 0.08 ms | 43.24% / 45.00% (52.5% cov.) |
| RSA (`pollard_rho` 36-bit) | bytes | 10 | 100.0% | 0.57 ± 0.14 ms | 100.0% |
| RSA 96-bit `p ≈ q` (`fermat` vs `pollard_rho`) | bytes | 10 | 100.0% vs 0.0% | 0.94 ± 0.12 ms vs 503.97 ± 2.13 ms | 100.0% vs 0.0% (*p* = 0.001953) |
| ElGamal (`bsgs` 20-bit / `nonce_reuse` 64-bit) | bytes | 10 | 100.0% / 100.0% | 0.60 ± 0.23 ms / 0.18 ± 0.03 ms | 100.0% / 100.0% (*p* = 0.001953) |

## Citation

See [CITATION.cff](CITATION.cff) for full software and book-chapter citation metadata:

```bibtex
@incollection{arasan2026cryptanalysis,
  title     = {Cryptanalysis \& Encryption Lab: Implementation and Empirical Cryptanalysis of Classical and Modern Ciphers},
  author    = {Arasan, Utku G{\"o}ktu{\u{g}} and Zeybek, Efe and G{\"u}ler, Aytu{\u{g}} and Sa{\u{g}}{\i}ro{\u{g}}lu, {\c{S}}eref},
  booktitle = {Hands-On Computer Security},
  editor    = {Sa{\u{g}}{\i}ro{\u{g}}lu, {\c{S}}eref},
  year      = {2026},
  url       = {https://github.com/goktugarasan/criptanalysis_and_encryption}
}
```

## License

- **Source Code:** [MIT License](LICENSE).
- **Language Model Data (`data/substitution/`):** Derived offline from Universal Dependencies r2.15 training splits — English (`en.json`) is licensed **CC BY-SA 4.0** ([LICENSE-en.txt](data/substitution/LICENSE-en.txt)), and Turkish (`tr.json`) is licensed **CC BY-NC-SA 4.0** ([LICENSE-tr.txt](data/substitution/LICENSE-tr.txt)). See [data/substitution/README.md](data/substitution/README.md) for attribution and rebuild instructions.
