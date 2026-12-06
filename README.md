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

![System Architecture](docs/architecture.png)

```mermaid
flowchart TD
    UI["Presentation Layer: Streamlit UI (app.py + src/ui/)"]
    Ciphers["Cipher Modules (src/ciphers/)"]
    Attacks["Attack Modules (src/attacks/)"]
    Core["Core Contracts, Languages & Math (src/core/: BaseCipher, BaseAttacker, LanguageConfig, ngram, primes)"]
    Data["Offline N-gram Models (data/substitution/en.json, tr.json)"]

    UI --> Ciphers
    UI --> Attacks
    Attacks -. "stateless decrypt / parse" .-> Ciphers
    Ciphers --> Core
    Attacks --> Core
    Core --> Data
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

Reproduce all benchmark tables, raw CSV outputs, and monochrome figures (`10` seeded runs per configuration after warm-up) with a single command:

```bash
python benchmarks/run_benchmarks.py
```

![Benchmark Results](benchmarks/results/benchmark_results.png)

Summary from [benchmarks/results/summary.csv](benchmarks/results/summary.csv) and [benchmarks/results/statistical_tests.csv](benchmarks/results/statistical_tests.csv) (see [benchmarks/README.md](benchmarks/README.md) and [benchmarks/results/environment.json](benchmarks/results/environment.json) for hardware/software specs):

| Algorithm / Attack | Lang | Runs | Success Rate | Mean Latency ± SD | Accuracy / Coverage |
| --- | --- | ---: | ---: | ---: | ---: |
| Caesar (`log_likelihood`) | EN / TR | 10 | 100.0% / 100.0% | 10.40 ± 0.50 ms / 12.40 ± 1.20 ms | 100.0% / 100.0% |
| Vigenère (`kasiski_ioc_bic`) | EN / TR | 10 | 100.0% / 100.0% | 38.84 ± 6.35 ms / 50.89 ± 9.95 ms | 100.0% / 100.0% |
| Substitution (`frequency` baseline) | EN / TR | 10 | 0.0% / 0.0% | 0.17 ± 0.02 ms / 0.22 ± 0.04 ms | 36.63% / 37.10% |
| Substitution (`annealing`, *p* = 0.001953) | EN / TR | 10 | 100.0% / 100.0% | 3939.40 ± 294.52 ms / 3430.37 ± 145.93 ms | 100.0% / 100.0% |
| Hill 2×2 (`known_plaintext` / `ciphertext_only`) | EN | 10 | 100.0% / 100.0% | 0.96 ± 0.19 ms / 940.23 ± 45.15 ms | 100.0% / 100.0% |
| Hill 2×2 (`known_plaintext` / `ciphertext_only`) | TR | 10 | 100.0% / 100.0% | 0.92 ± 0.19 ms / 124.83 ± 16.58 ms | 100.0% / 100.0% |
| Hill 3×3 (`known_plaintext` / `ciphertext_only`) | EN | 10 | 100.0% / 100.0% | 1.05 ± 0.18 ms / 934.54 ± 44.06 ms | 100.0% / 100.0% |
| Hill 3×3 (`known_plaintext` / `ciphertext_only`) | TR | 10 | 100.0% / 100.0% | 1.19 ± 0.30 ms / 1310.79 ± 71.81 ms | 100.0% / 100.0% |
| Columnar Transposition (`single_restart` baseline) | EN / TR | 10 | 50.0% / 20.0% | 60.53 ± 5.39 ms / 60.47 ± 5.08 ms | 58.23% / 29.78% |
| Columnar Transposition (`ciphertext_only`) | EN / TR | 10 | 100.0% / 100.0% | 3808.93 ± 65.29 ms / 3846.23 ± 74.65 ms | 100.0% / 100.0% (*p* = 0.0625 / 0.007812) |
| XOR (`known_plaintext`) | EN / TR | 10 | 100.0% / 100.0% | 0.08 ± 0.06 ms / 0.08 ± 0.03 ms | 100.0% / 100.0% |
| XOR (`crib_dragging` / `many_time_pad`) | EN | 10 | 100.0% / 100.0% | 0.72 ± 0.19 ms / 0.32 ± 0.07 ms | 43.24% / 45.00% (52.5% cov.) |
| 2DES (`mitm_8bit` vs `mitm_10bit`) | bytes | 10 | 100.0% / 100.0% | 189.08 ± 38.49 ms vs 749.79 ± 134.70 ms | 100.0% / 100.0% (*p* = 0.001953) |
| AES-CBC (`iv_reuse` vs `padding_oracle`) | bytes | 10 | 100.0% / 100.0% | 0.03 ± 0.03 ms vs 541.36 ± 34.66 ms | 100.0% (44.44% cov.) / 100.0% (*p* = 0.001953) |
| RSA (`pollard_rho` 36-bit) | bytes | 10 | 100.0% | 0.55 ± 0.16 ms | 100.0% |
| RSA 96-bit `p ≈ q` (`fermat` vs `pollard_rho`) | bytes | 10 | 100.0% vs 0.0% | 1.02 ± 0.18 ms vs 503.47 ± 2.56 ms | 100.0% vs 0.0% (*p* = 0.001953) |
| ElGamal (`bsgs` 20-bit / `nonce_reuse` 64-bit) | bytes | 10 | 100.0% / 100.0% | 0.53 ± 0.13 ms / 0.28 ± 0.11 ms | 100.0% / 100.0% (*p* = 0.003906) |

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
