"""Reproducible multi-seed benchmark suite for Cryptanalysis & Encryption Lab.

Run from the repository root:
    python benchmarks/run_benchmarks.py
"""
from __future__ import annotations

import csv
import ctypes
import importlib.metadata
import json
import math
import os
import platform
import random
import shutil
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from attacks.aes_attack import AESAttacker
from attacks.caesar_attack import CaesarAttacker
from attacks.columnar_transposition_attack import ColumnarTranspositionAttacker
from attacks.elgamal_attack import ElGamalAttacker
from attacks.hill_attack import HillAttacker
from attacks.rsa_attack import RSAAttacker
from attacks.substitution_attack import SubstitutionAttacker
from attacks.two_des_attack import TwoDESAttacker
from attacks.vigenere_attack import VigenereAttacker
from attacks.xor_attack import XORAttacker
from ciphers.aes import AESCipher
from ciphers.caesar import CaesarCipher
from ciphers.columnar_transposition import ColumnarTranspositionCipher
from ciphers.elgamal import ElGamalCipher
from ciphers.hill import HillCipher
from ciphers.rsa import RSACipher
from ciphers.substitution import SubstitutionCipher
from ciphers.two_des import TwoDESCipher
from ciphers.vigenere import VigenereCipher
from ciphers.xor import XORCipher
from core.languages import get_language
from plot_benchmarks import generate_benchmark_figures

ROOT = Path(__file__).resolve().parents[1]


def _letter_accuracy(expected: str, actual: str | None, language: str) -> float:
    if not actual:
        return 0.0
    lang = get_language(language)
    exp = lang.normalize_letters(expected)
    act = lang.normalize_letters(actual)
    if not exp:
        return 100.0 if not act else 0.0
    matches = sum(a == b for a, b in zip(exp, act))
    return round(100.0 * matches / max(len(exp), len(act)), 4)


def _hex_byte_accuracy(expected_text: str, recovered_hex: str | None) -> float:
    if not recovered_hex:
        return 0.0
    exp = expected_text.encode("utf-8")
    tokens = [recovered_hex[i:i + 2] for i in range(0, len(recovered_hex), 2)]
    if not exp:
        return 0.0
    correct = sum(
        1 for i, tok in enumerate(tokens[:len(exp)])
        if tok != "??" and int(tok, 16) == exp[i]
    )
    return round(100.0 * correct / len(exp), 4)


def _git_commit() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=ROOT,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return out.strip()
    except Exception:
        return "unknown"


def _package_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def _ram_gb() -> float | None:
    if os.name == "nt":
        class _MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = _MemoryStatusEx()
        status.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return round(status.ullTotalPhys / (1024 ** 3), 2)
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                kb = int(line.split()[1])
                return round(kb / (1024 ** 2), 2)
    return None


def _collect_environment(config: dict[str, Any]) -> dict[str, Any]:
    disk = shutil.disk_usage(ROOT)
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "git_commit": _git_commit(),
        "os": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "ram_gb": _ram_gb(),
        "disk_total_gb": round(disk.total / (1024 ** 3), 2),
        "disk_free_gb": round(disk.free / (1024 ** 3), 2),
        "python_version": platform.python_version(),
        "packages": {
            pkg: _package_version(pkg)
            for pkg in ("numpy", "pandas", "streamlit", "pytest", "pillow")
        },
        "config_version": config.get("version"),
        "runs_per_config": config.get("runs_per_config"),
        "warmup_runs": config.get("warmup_runs"),
        "base_seed": config.get("base_seed"),
    }


def _random_hill_key(cipher: HillCipher, size: int, rng: random.Random) -> list[list[int]]:
    n = cipher.lang.alphabet_size
    while True:
        candidate = [[rng.randrange(n) for _ in range(size)] for _ in range(size)]
        try:
            return cipher.parse_key(candidate)
        except ValueError:
            continue


def _paired_tests(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compute paired t-statistic and Monte Carlo permutation p-value between method pairs."""
    comparisons = [
        ("substitution", "en", "annealing", "frequency", "accuracy_pct"),
        ("substitution", "tr", "annealing", "frequency", "accuracy_pct"),
        ("hill_2x2", "en", "ciphertext_only", "known_plaintext", "elapsed_ms"),
        ("hill_3x3", "en", "ciphertext_only", "known_plaintext", "elapsed_ms"),
        ("columnar_transposition", "en", "ciphertext_only", "single_restart", "accuracy_pct"),
        ("columnar_transposition", "tr", "ciphertext_only", "single_restart", "accuracy_pct"),
        ("two_des", "bytes", "mitm_10bit", "mitm_8bit", "elapsed_ms"),
        ("aes_cbc", "bytes", "padding_oracle", "iv_reuse", "elapsed_ms"),
        ("rsa_close_primes", "bytes", "fermat", "pollard_rho", "elapsed_ms"),
        ("elgamal", "bytes", "nonce_reuse", "bsgs", "elapsed_ms"),
    ]
    results: list[dict[str, Any]] = []
    rng = random.Random(42)

    for algo, lang, method_a, method_b, metric in comparisons:
        a_map = {
            r["run_id"]: float(r[metric])
            for r in rows
            if r["algorithm"] == algo and r["language"] == lang and r["method"] == method_a
        }
        b_map = {
            r["run_id"]: float(r[metric])
            for r in rows
            if r["algorithm"] == algo and r["language"] == lang and r["method"] == method_b
        }
        common_ids = sorted(set(a_map) & set(b_map))
        if len(common_ids) < 2:
            continue
        diffs = [a_map[i] - b_map[i] for i in common_ids]
        mean_diff = statistics.mean(diffs)
        std_diff = statistics.stdev(diffs)
        n = len(diffs)
        t_stat = (mean_diff / (std_diff / math.sqrt(n))) if std_diff > 0 else 0.0

        # Exact sign-flip permutation test (for n <= 12, 2^n <= 4096)
        observed = abs(mean_diff)
        if n <= 12:
            extreme = 0
            total = 1 << n
            for mask in range(total):
                signed = [diffs[j] if (mask >> j) & 1 else -diffs[j] for j in range(n)]
                if abs(sum(signed) / n) >= observed - 1e-12:
                    extreme += 1
            p_value = extreme / total
        else:
            trials = 5000
            extreme = 0
            for _ in range(trials):
                signed = [d if rng.random() < 0.5 else -d for d in diffs]
                if abs(sum(signed) / n) >= observed - 1e-12:
                    extreme += 1
            p_value = extreme / trials

        results.append({
            "algorithm": algo,
            "language": lang,
            "method_a": method_a,
            "method_b": method_b,
            "metric": metric,
            "n_pairs": n,
            "mean_a": round(statistics.mean(a_map[i] for i in common_ids), 4),
            "mean_b": round(statistics.mean(b_map[i] for i in common_ids), 4),
            "mean_diff_a_minus_b": round(mean_diff, 4),
            "std_diff": round(std_diff, 4),
            "paired_t_stat": round(t_stat, 4),
            "permutation_p_value": round(p_value, 6),
        })
    return results


def _summarize(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for row in rows:
        key = (row["algorithm"], row["method"], row["language"])
        groups.setdefault(key, []).append(row)

    summary: list[dict[str, Any]] = []
    for (algo, method, lang), items in sorted(groups.items()):
        n = len(items)
        latencies = [float(x["elapsed_ms"]) for x in items]
        accuracies = [float(x["accuracy_pct"]) for x in items]
        coverages = [float(x["coverage_pct"]) for x in items]
        success_rate = 100.0 * sum(1 for x in items if x["success"]) / n
        lat_std = statistics.stdev(latencies) if n > 1 else 0.0
        acc_std = statistics.stdev(accuracies) if n > 1 else 0.0
        # t_0.975, df=9 is 2.262; normal approx 1.96 otherwise
        t_crit = 2.262 if n == 10 else 1.96
        lat_ci95 = t_crit * lat_std / math.sqrt(n) if n > 1 else 0.0
        summary.append({
            "algorithm": algo,
            "method": method,
            "language": lang,
            "runs": n,
            "success_rate_pct": round(success_rate, 2),
            "elapsed_ms_mean": round(statistics.mean(latencies), 3),
            "elapsed_ms_std": round(lat_std, 3),
            "elapsed_ms_median": round(statistics.median(latencies), 3),
            "elapsed_ms_min": round(min(latencies), 3),
            "elapsed_ms_max": round(max(latencies), 3),
            "elapsed_ms_ci95_half": round(lat_ci95, 3),
            "accuracy_pct_mean": round(statistics.mean(accuracies), 2),
            "accuracy_pct_std": round(acc_std, 2),
            "coverage_pct_mean": round(statistics.mean(coverages), 2),
        })
    return summary


def run_benchmarks(config_path: Path, out_dir: Path) -> None:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    runs = int(config["runs_per_config"])
    base_seed = int(config["base_seed"])
    texts = config["texts"]
    algos = config["algorithms"]

    out_dir.mkdir(parents=True, exist_ok=True)
    raw_rows: list[dict[str, Any]] = []

    def record(
        algorithm: str,
        method: str,
        language: str,
        run_id: int,
        seed: int,
        elapsed_ms: float,
        success: bool,
        accuracy_pct: float,
        coverage_pct: float = 100.0,
        steps_or_evals: int = 0,
        notes: str = "",
    ) -> None:
        raw_rows.append({
            "algorithm": algorithm,
            "method": method,
            "language": language,
            "run_id": run_id,
            "seed": seed,
            "elapsed_ms": round(elapsed_ms, 3),
            "success": bool(success),
            "accuracy_pct": round(accuracy_pct, 4),
            "coverage_pct": round(coverage_pct, 4),
            "steps_or_evals": int(steps_or_evals),
            "notes": notes,
        })

    # Warm-up n-gram models so steady-state runs exclude one-time JSON load
    if int(config.get("warmup_runs", 1)) > 0:
        for lang in config["languages"]:
            SubstitutionAttacker(lang).crack(
                SubstitutionCipher(lang).encrypt(texts[lang][:120], SubstitutionCipher(lang).lang.upper[::-1]),
                mode="frequency",
            )

    # 1. Caesar
    for lang in algos["caesar"]["languages"]:
        cipher = CaesarCipher(lang)
        attacker = CaesarAttacker(lang)
        plaintext = texts[lang]
        for run_id in range(runs):
            seed = base_seed + run_id
            rng = random.Random(seed)
            key = rng.randrange(1, cipher.lang.alphabet_size)
            ct = cipher.encrypt(plaintext, key)
            res = attacker.crack(ct)
            acc = _letter_accuracy(plaintext, res.recovered_plaintext, lang)
            record("caesar", "log_likelihood", lang, run_id, seed, res.elapsed_ms,
                   res.recovered_key == key and res.recovered_plaintext == plaintext,
                   acc, 100.0, cipher.lang.alphabet_size)

    # 2. Vigenere
    vig_cfg = algos["vigenere"]
    for lang in vig_cfg["languages"]:
        cipher = VigenereCipher(lang)
        attacker = VigenereAttacker(lang, max_key_length=vig_cfg["max_key_length"])
        plaintext = texts[lang]
        for run_id in range(runs):
            seed = base_seed + 100 + run_id
            rng = random.Random(seed)
            klen = vig_cfg["key_lengths"][run_id % len(vig_cfg["key_lengths"])]
            key = "".join(rng.choice(cipher.lang.upper) for _ in range(klen))
            ct = cipher.encrypt(plaintext, key)
            res = attacker.crack(ct)
            acc = _letter_accuracy(plaintext, res.recovered_plaintext, lang)
            record("vigenere", "kasiski_ioc_bic", lang, run_id, seed, res.elapsed_ms,
                   res.recovered_plaintext == plaintext, acc, 100.0, len(res.metadata.get("ioc_table", [])))

    # 3. Monoalphabetic Substitution (Frequency baseline vs. N-gram Annealing)
    sub_cfg = algos["substitution"]
    for lang in sub_cfg["languages"]:
        cipher = SubstitutionCipher(lang)
        attacker = SubstitutionAttacker(lang)
        plaintext = texts[lang]
        for run_id in range(runs):
            seed = base_seed + 200 + run_id
            rng = random.Random(seed)
            letters = list(cipher.lang.upper)
            rng.shuffle(letters)
            key = "".join(letters)
            ct = cipher.encrypt(plaintext, key)

            res_freq = attacker.crack(ct, mode="frequency")
            acc_freq = _letter_accuracy(plaintext, res_freq.recovered_plaintext, lang)
            record("substitution", "frequency", lang, run_id, seed, res_freq.elapsed_ms,
                   acc_freq >= 95.0, acc_freq, 100.0, 1)

            res_ann = attacker.crack(
                ct,
                mode="annealing",
                restarts=sub_cfg["restarts"],
                iterations=sub_cfg["iterations"],
                timeout_sec=sub_cfg["timeout_sec"],
                seed=seed,
            )
            acc_ann = _letter_accuracy(plaintext, res_ann.recovered_plaintext, lang)
            record("substitution", "annealing", lang, run_id, seed, res_ann.elapsed_ms,
                   acc_ann >= 95.0, acc_ann, 100.0, res_ann.metadata.get("iterations_completed", 0))

    # 4. Hill Cipher (Known Plaintext vs. Ciphertext Only, 2x2 and 3x3)
    hill_cfg = algos["hill"]
    # 12 letters (divisible by 2 and 3): first 2x2 and 3x3 blocks form identity bases.
    known_pair_plain = "BAABAAABAAAB"
    for lang in hill_cfg["languages"]:
        cipher = HillCipher(lang)
        attacker = HillAttacker(lang)
        plaintext = texts[lang]
        for size in hill_cfg["sizes"]:
            for run_id in range(runs):
                seed = base_seed + 300 + size * 50 + run_id
                rng = random.Random(seed)
                key = _random_hill_key(cipher, size, rng)
                ct = cipher.encrypt(plaintext, key, padding=hill_cfg["padding"])

                res_kp = attacker.crack(
                    ct,
                    mode="known_plaintext",
                    block_size=size,
                    padding=hill_cfg["padding"],
                    known_plaintext=known_pair_plain,
                    known_ciphertext=cipher.encrypt(known_pair_plain, key, padding=False),
                )
                acc_kp = _letter_accuracy(plaintext, res_kp.recovered_plaintext, lang)
                record(f"hill_{size}x{size}", "known_plaintext", lang, run_id, seed, res_kp.elapsed_ms,
                       res_kp.recovered_key == key, acc_kp, 100.0, res_kp.metadata.get("known_blocks_used", 0))

                res_co = attacker.crack(
                    ct,
                    mode="ciphertext_only",
                    block_size="auto",
                    padding=hill_cfg["padding"],
                    row_candidates=hill_cfg["row_candidates"],
                    timeout_sec=hill_cfg["timeout_sec"],
                )
                acc_co = _letter_accuracy(plaintext, res_co.recovered_plaintext, lang)
                record(
                    f"hill_{size}x{size}",
                    "ciphertext_only",
                    lang,
                    run_id,
                    seed,
                    res_co.elapsed_ms,
                    res_co.recovered_key == key and res_co.metadata.get("estimated_block_size") == size,
                    acc_co,
                    100.0,
                    res_co.metadata.get("candidates_evaluated", 0),
                    notes=f"est_size={res_co.metadata.get('estimated_block_size')}",
                )

    # 5. Columnar Transposition (Multi-restart vs. Single-restart baseline)
    col_cfg = algos["columnar_transposition"]
    for lang in col_cfg["languages"]:
        cipher = ColumnarTranspositionCipher(lang)
        attacker = ColumnarTranspositionAttacker(lang)
        plaintext = texts[lang]
        for run_id in range(runs):
            seed = base_seed + 450 + run_id
            rng = random.Random(seed)
            klen = col_cfg["key_lengths"][run_id % len(col_cfg["key_lengths"])]
            key = "".join(rng.sample(cipher.lang.upper, klen))
            ct = cipher.encrypt(plaintext, key)

            res_base = attacker.crack(
                ct,
                max_key_length=max(col_cfg["key_lengths"]),
                timeout_sec=col_cfg["timeout_sec"],
                restarts=col_cfg["baseline_restarts"],
                iterations=col_cfg["baseline_iterations"],
                seed=seed,
            )
            acc_base = _letter_accuracy(plaintext, res_base.recovered_plaintext, lang)
            record("columnar_transposition", "single_restart", lang, run_id, seed, res_base.elapsed_ms,
                   res_base.recovered_plaintext == plaintext, acc_base, 100.0,
                   res_base.metadata.get("candidates_evaluated", 0))

            res_full = attacker.crack(
                ct,
                max_key_length=max(col_cfg["key_lengths"]),
                timeout_sec=col_cfg["timeout_sec"],
                restarts=col_cfg["restarts"],
                iterations=col_cfg["iterations"],
                seed=seed,
            )
            acc_full = _letter_accuracy(plaintext, res_full.recovered_plaintext, lang)
            record("columnar_transposition", "ciphertext_only", lang, run_id, seed, res_full.elapsed_ms,
                   res_full.recovered_plaintext == plaintext, acc_full, 100.0,
                   res_full.metadata.get("candidates_evaluated", 0))

    # 6. XOR / Stream Cipher (Known Plaintext, Crib Dragging, Many-Time Pad)
    xor_cfg = algos["xor"]
    xor_cipher = XORCipher()
    for lang in xor_cfg["languages"]:
        target = xor_cfg[f"crib_target_{lang}"]
        other = xor_cfg[f"crib_other_{lang}"]
        crib = xor_cfg[f"crib_{lang}"]
        true_offset = other.encode("utf-8").index(crib.encode("utf-8"))
        for run_id in range(runs):
            seed = base_seed + 500 + run_id
            rng = random.Random(seed)
            key_bytes = bytes(rng.randrange(256) for _ in range(max(len(target.encode()), len(other.encode())) + 8))
            ct_target = xor_cipher.encrypt(target, key_bytes)
            ct_other = xor_cipher.encrypt(other, key_bytes)

            res_kp = XORAttacker(lang).crack(ct_target, mode="known_plaintext",
                                             other_ciphertext=ct_other, known_plaintext=other)
            record("xor", "known_plaintext", lang, run_id, seed, res_kp.elapsed_ms,
                   res_kp.recovered_plaintext == target,
                   _hex_byte_accuracy(target, res_kp.metadata.get("recovered_hex")),
                   res_kp.metadata.get("coverage_percent", 0.0), 1)

            res_crib = XORAttacker(lang).crack(ct_target, mode="crib_dragging",
                                               other_ciphertext=ct_other, crib=crib,
                                               timeout_sec=xor_cfg["timeout_sec"])
            record("xor", "crib_dragging", lang, run_id, seed, res_crib.elapsed_ms,
                   res_crib.metadata.get("offset") == true_offset,
                   _hex_byte_accuracy(target, res_crib.metadata.get("recovered_hex")),
                   res_crib.metadata.get("coverage_percent", 0.0),
                   res_crib.metadata.get("positions_evaluated", 0))

    # Many-time pad space voting (English 5-message corpus)
    mtp_msgs = xor_cfg["mtp_messages_en"]
    max_len = max(len(m.encode("utf-8")) for m in mtp_msgs)
    for run_id in range(runs):
        seed = base_seed + 600 + run_id
        rng = random.Random(seed)
        key_bytes = bytes(rng.randrange(256) for _ in range(max_len))
        cts = [xor_cipher.encrypt(m, key_bytes) for m in mtp_msgs]
        res_mtp = XORAttacker("en").crack(cts[0], mode="many_time_pad", ciphertexts=cts[1:])
        acc_mtp = _hex_byte_accuracy(mtp_msgs[0], res_mtp.metadata.get("recovered_hex"))
        cov_mtp = res_mtp.metadata.get("coverage_percent", 0.0)
        record("xor", "many_time_pad", "en", run_id, seed, res_mtp.elapsed_ms,
               cov_mtp > 0, acc_mtp, cov_mtp, len(mtp_msgs))

    # 7. 2DES (Meet-in-the-Middle at 8-bit and 10-bit per key)
    des_cfg = algos["two_des"]
    des_cipher = TwoDESCipher()
    des_attacker = TwoDESAttacker()
    for key_bits in des_cfg["key_bits_list"]:
        mask_limit = 1 << key_bits
        for run_id in range(runs):
            seed = base_seed + 650 + key_bits * 20 + run_id
            rng = random.Random(seed)
            k1 = des_cipher.key_from_index(rng.randrange(mask_limit), key_bits)
            k2 = des_cipher.key_from_index(rng.randrange(mask_limit), key_bits)
            keys = (k1, k2)
            known_ct = des_cipher.encrypt(des_cfg["known_plaintext"], keys)
            target_ct = des_cipher.encrypt(des_cfg["target_plaintext"], keys)

            res_des = des_attacker.crack(
                target_ct,
                known_plaintext=des_cfg["known_plaintext"],
                known_ciphertext=known_ct,
                key_bits=key_bits,
                timeout_sec=des_cfg["timeout_sec"],
            )
            ok_des = res_des.recovered_plaintext == des_cfg["target_plaintext"] and res_des.recovered_key == keys
            record("two_des", f"mitm_{key_bits}bit", "bytes", run_id, seed, res_des.elapsed_ms,
                   ok_des, 100.0 if ok_des else 0.0, 100.0 if ok_des else 0.0,
                   res_des.metadata.get("steps", 0))

    # 8. AES (CBC Padding Oracle vs. CBC IV Reuse)
    aes_cfg = algos["aes_cbc"]
    aes_cipher = AESCipher()
    aes_attacker = AESAttacker()
    key_len_bytes = int(aes_cfg["key_bits"]) // 8
    for run_id in range(runs):
        seed = base_seed + 680 + run_id
        rng = random.Random(seed)
        aes_key = bytes(rng.randrange(256) for _ in range(key_len_bytes))
        iv1 = bytes(rng.randrange(256) for _ in range(16))

        def oracle(candidate: bytes) -> bool:
            try:
                aes_cipher.decrypt_bytes(candidate, aes_key)
                return True
            except ValueError:
                return False

        oracle_ct = aes_cipher.encrypt(aes_cfg["oracle_plaintext"], aes_key, iv=iv1)
        res_oracle = aes_attacker.crack(
            oracle_ct,
            mode="padding_oracle",
            oracle=oracle,
            timeout_sec=aes_cfg["timeout_sec"],
        )
        ok_oracle = res_oracle.recovered_plaintext == aes_cfg["oracle_plaintext"]
        record("aes_cbc", "padding_oracle", "bytes", run_id, seed, res_oracle.elapsed_ms,
               ok_oracle, 100.0 if ok_oracle else 0.0, 100.0 if ok_oracle else 0.0,
               res_oracle.metadata.get("oracle_queries", 0))

        ct_m1 = aes_cipher.encrypt(aes_cfg["iv_reuse_msg1"], aes_key, iv=iv1)
        ct_m2 = aes_cipher.encrypt(aes_cfg["iv_reuse_msg2"], aes_key, iv=iv1)
        res_iv = aes_attacker.crack(
            ct_m1,
            mode="iv_reuse",
            other_ciphertext=ct_m2,
            known_plaintext=aes_cfg["iv_reuse_msg2"],
        )
        shared_prefix = aes_cfg["iv_reuse_shared_prefix"]
        ok_iv = bool(res_iv.metadata.get("iv_reused")) and res_iv.recovered_plaintext == shared_prefix
        cov_iv = round(100.0 * len(shared_prefix.encode("utf-8")) / len(aes_cfg["iv_reuse_msg1"].encode("utf-8")), 4)
        record("aes_cbc", "iv_reuse", "bytes", run_id, seed, res_iv.elapsed_ms,
               ok_iv, 100.0 if ok_iv else 0.0, cov_iv if ok_iv else 0.0,
               res_iv.metadata.get("shared_prefix_blocks", 0))

    # 9. RSA (Pollard's Rho vs. Fermat)
    rsa_cfg = algos["rsa"]
    rsa_cipher = RSACipher()
    rsa_attacker = RSAAttacker()
    for run_id in range(runs):
        seed = base_seed + 700 + run_id
        random.seed(seed)
        pub_std, priv_std = rsa_cipher.generate_keypair(bits=rsa_cfg["standard_bits"], close_primes=False)
        ct_std = rsa_cipher.encrypt(rsa_cfg["plaintext"], pub_std)
        res_rho = rsa_attacker.crack(ct_std, mode="pollard_rho", public_key=pub_std,
                                     timeout_sec=rsa_cfg["fermat_timeout_sec"])
        ok_rho = res_rho.recovered_key == priv_std["d"] and res_rho.recovered_plaintext == rsa_cfg["plaintext"]
        record("rsa_standard", "pollard_rho", "bytes", run_id, seed, res_rho.elapsed_ms,
               ok_rho, 100.0 if ok_rho else 0.0, 100.0 if ok_rho else 0.0,
               res_rho.metadata.get("steps", 0))

        random.seed(seed + 1000)
        pub_close, priv_close = rsa_cipher.generate_keypair(bits=rsa_cfg["close_primes_bits"], close_primes=True)
        ct_close = rsa_cipher.encrypt(rsa_cfg["plaintext"], pub_close)
        res_fermat = rsa_attacker.crack(ct_close, mode="fermat", public_key=pub_close,
                                        timeout_sec=rsa_cfg["fermat_timeout_sec"])
        ok_fermat = res_fermat.recovered_key == priv_close["d"]
        record("rsa_close_primes", "fermat", "bytes", run_id, seed, res_fermat.elapsed_ms,
               ok_fermat, 100.0 if ok_fermat else 0.0, 100.0 if ok_fermat else 0.0,
               res_fermat.metadata.get("steps", 0))

        res_rho_close = rsa_attacker.crack(ct_close, mode="pollard_rho", public_key=pub_close,
                                           timeout_sec=rsa_cfg["pollard_timeout_sec"])
        ok_rho_close = res_rho_close.recovered_key == priv_close["d"]
        record("rsa_close_primes", "pollard_rho", "bytes", run_id, seed, res_rho_close.elapsed_ms,
               ok_rho_close, 100.0 if ok_rho_close else 0.0, 100.0 if ok_rho_close else 0.0,
               res_rho_close.metadata.get("steps", 0),
               notes=f"timed_out={res_rho_close.metadata.get('timed_out', False)}")

    # 10. ElGamal (BSGS vs. Nonce Reuse)
    el_cfg = algos["elgamal"]
    el_cipher = ElGamalCipher()
    el_attacker = ElGamalAttacker()
    for run_id in range(runs):
        seed = base_seed + 800 + run_id
        random.seed(seed)
        pub_bsgs, priv_bsgs = el_cipher.generate_keypair(bits=el_cfg["bsgs_bits"])
        ct_bsgs = el_cipher.encrypt(el_cfg["target_plaintext"], pub_bsgs)
        res_bsgs = el_attacker.crack(ct_bsgs, mode="bsgs", public_key=pub_bsgs,
                                     timeout_sec=el_cfg["timeout_sec"])
        ok_bsgs = res_bsgs.recovered_key == priv_bsgs["x"] and res_bsgs.recovered_plaintext == el_cfg["target_plaintext"]
        record("elgamal", "bsgs", "bytes", run_id, seed, res_bsgs.elapsed_ms,
               ok_bsgs, 100.0 if ok_bsgs else 0.0, 100.0 if ok_bsgs else 0.0,
               res_bsgs.metadata.get("steps", 0))

        random.seed(seed + 1000)
        pub_nr, _ = el_cipher.generate_keypair(bits=el_cfg["nonce_reuse_bits"])
        reused_k = random.randrange(2, pub_nr["p"] - 2)
        known_ct = el_cipher.encrypt(el_cfg["known_plaintext"], pub_nr, fixed_nonce=reused_k)
        target_ct = el_cipher.encrypt(el_cfg["target_plaintext"], pub_nr, fixed_nonce=reused_k)
        res_nr = el_attacker.crack(target_ct, mode="nonce_reuse", public_key=pub_nr,
                                   known_plaintext=el_cfg["known_plaintext"], known_ciphertext=known_ct)
        ok_nr = res_nr.recovered_plaintext == el_cfg["target_plaintext"]
        record("elgamal", "nonce_reuse", "bytes", run_id, seed, res_nr.elapsed_ms,
               ok_nr, 100.0 if ok_nr else 0.0, 100.0 if ok_nr else 0.0,
               res_nr.metadata.get("reused_c1_matches", 0))

    # Write environment, raw CSV, summary CSV, and statistical tests CSV
    (out_dir / "environment.json").write_text(
        json.dumps(_collect_environment(config), indent=2), encoding="utf-8"
    )

    def write_csv(path: Path, data: list[dict[str, Any]]) -> None:
        if not data:
            return
        with path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(data[0].keys()))
            writer.writeheader()
            writer.writerows(data)

    write_csv(out_dir / "raw_results.csv", raw_rows)
    summary_rows = _summarize(raw_rows)
    write_csv(out_dir / "summary.csv", summary_rows)
    stat_rows = _paired_tests(raw_rows)
    write_csv(out_dir / "statistical_tests.csv", stat_rows)
    generate_benchmark_figures(summary_rows, out_dir)
    print(f"Wrote {len(raw_rows)} raw rows, {len(summary_rows)} summary rows, {len(stat_rows)} statistical tests, and figures to {out_dir}")


if __name__ == "__main__":
    run_benchmarks(ROOT / "benchmarks" / "config.json", ROOT / "benchmarks" / "results")
