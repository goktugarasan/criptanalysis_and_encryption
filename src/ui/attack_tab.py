"""Cryptanalysis (Crack) tab rendering for all 10 supported algorithms."""
from __future__ import annotations

import json

import streamlit as st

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
from ciphers.substitution import SubstitutionCipher
from ui.components import (
    UNIMPLEMENTED_ALGORITHMS,
    make_aes_padding_oracle,
    render_attack_advisories,
    render_attack_error,
    render_recovered_plaintext,
)


def render_attack_tab(selected_algo: str, lang_code: str, two_des_key_bits: int) -> None:
    """Render Tab 2 (Cryptanalysis)."""
    st.subheader(f"{selected_algo} — Cryptanalysis")

    if selected_algo in UNIMPLEMENTED_ALGORITHMS:
        st.info(f"{selected_algo} is not implemented yet. Select another algorithm in the sidebar to continue.")
        return

    target_ciphertext = st.text_area("Ciphertext to Crack", placeholder="Paste ciphertext here...")

    if selected_algo == "1. Caesar":
        st.info(
            "Tests every modular shift and ranks candidates using the selected language's "
            "letter log-likelihood. Encryption-tab keys are not used."
        )
        if st.button("Start Attack", type="primary"):
            with st.spinner("Running Caesar cryptanalysis..."):
                result = CaesarAttacker(language=lang_code).crack(target_ciphertext)

            if not render_attack_error(result):
                c1, c2, c3 = st.columns(3)
                c1.metric("Recovered Key", result.recovered_key)
                c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                c3.metric("Log-Likelihood", result.metadata["log_likelihood"])
                render_attack_advisories(result)
                render_recovered_plaintext(result.recovered_plaintext)
                st.write("Top 5 Candidates:")
                st.dataframe(result.metadata["top_candidates"], use_container_width=True)

    elif selected_algo == "2. Vigenère":
        st.info(
            "Estimates key length via Index of Coincidence and Kasiski examination, then solves "
            "each column using log-likelihood and BIC ranking. Encryption-tab keys are not used."
        )
        max_k = st.slider("Max Key Length to Search", min_value=2, max_value=25, value=16)
        if st.button("Start Attack", type="primary"):
            with st.spinner("Running Vigenère cryptanalysis..."):
                result = VigenereAttacker(language=lang_code, max_key_length=max_k).crack(target_ciphertext)

            if not render_attack_error(result):
                c1, c2, c3 = st.columns(3)
                c1.metric("Recovered Key", result.recovered_key)
                c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                c3.metric("BIC Score", result.metadata["bic_score"])
                render_attack_advisories(result)
                render_recovered_plaintext(result.recovered_plaintext)
                st.write(
                    f"Index of Coincidence by Key Length (Expected ≈ {result.metadata.get('expected_ioc')}):"
                )
                ioc_chart_data = {
                    row["key_length"]: row["avg_ioc"]
                    for row in result.metadata.get("ioc_table", [])
                }
                st.bar_chart(ioc_chart_data)
                st.write("Top Candidate Keys:")
                st.dataframe(result.metadata.get("top_candidates", []), use_container_width=True)

    elif selected_algo == "3. Monoalphabetic Substitution":
        attack_mode = st.radio("Attack Method", ["N-gram Search", "Frequency Analysis", "Known Plaintext"])
        mode = {
            "N-gram Search": "annealing",
            "Frequency Analysis": "frequency",
            "Known Plaintext": "known_plaintext",
        }[attack_mode]
        timeout_sec, restarts = 30, 12
        known_plaintext = ""

        if mode == "annealing":
            st.info(
                "Refines a frequency-based starting key using offline 3/4-gram patterns and word "
                "boundaries. Encryption-tab keys are not used."
            )
            timeout_sec = st.slider("Time Limit (seconds)", 1, 60, 30)
            restarts = st.slider("Search Restarts", 1, 50, 12)
            st.caption(
                "Longer texts with preserved word boundaries improve recovery; "
                "the search may finish early if it converges."
            )
        elif mode == "frequency":
            st.info(
                "Maps letters directly by single-letter frequency. Encryption-tab keys are not used; "
                "use N-gram Search for stronger recovery."
            )
        else:
            st.info(
                "Derives letter mappings from a known plaintext aligned with the full ciphertext. "
                "Letters absent from the known text remain ambiguous."
            )
            known_plaintext = st.text_area("Known Plaintext (aligned with entire ciphertext)")

        if st.button("Start Attack", type="primary"):
            try:
                with st.spinner("Running substitution cryptanalysis..."):
                    result = SubstitutionAttacker(lang_code).crack(
                        target_ciphertext,
                        mode=mode,
                        known_plaintext=known_plaintext,
                        timeout_sec=timeout_sec,
                        restarts=restarts,
                    )
            except ValueError as exc:
                st.error(str(exc))
            else:
                if not render_attack_error(result):
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Confirmed Mappings", result.metadata["confirmed_mappings"])
                    c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    if mode == "annealing":
                        c3.metric("N-gram Score (higher is better)", result.metadata["score"])
                    else:
                        c3.metric("Method", attack_mode)

                    short_input = (
                        mode == "annealing"
                        and len(SubstitutionCipher(lang_code).lang.normalize_letters(target_ciphertext)) < 100
                    )
                    render_attack_advisories(result, short_text=short_input)
                    render_recovered_plaintext(result.recovered_plaintext)

                    st.write("Recovered Key:")
                    st.code(result.recovered_key, language="text")
                    st.caption(f"Plain alphabet: {SubstitutionCipher(lang_code).lang.upper}")
                    if mode == "annealing":
                        st.caption(
                            f"Completed restarts: {result.metadata['restarts_completed']} / "
                            f"{result.metadata['restarts_requested']}. "
                            "N-gram score is a relative language-model metric, not a confidence percentage."
                        )
                        st.write("Top Candidate Keys:")
                        st.dataframe(result.metadata["top_candidates"], use_container_width=True)
                    st.write("Letter Frequency Comparison:")
                    st.dataframe(result.metadata["frequency_table"], use_container_width=True)

    elif selected_algo == "4. Hill Cipher":
        attack_mode = st.radio("Attack Method", ["Known Plaintext", "Ciphertext Only"])
        attack_padding = st.checkbox(
            "Ciphertext uses reversible padding",
            value=True,
            key="hill_attack_padding",
        )
        st.caption(
            "Matrix size (2x2 or 3x3) is inferred automatically when compatible. "
            "Encryption-tab keys and matrix-size selections are not used."
        )
        options: dict = {"block_size": "auto", "padding": attack_padding}

        if attack_mode == "Known Plaintext":
            st.info(
                "Recovers the matrix from linearly independent plaintext/ciphertext blocks starting at "
                "the same block boundary (at least 4 letters for 2x2, 9 for 3x3)."
            )
            known_plaintext = st.text_area("Known Plaintext")
            known_ciphertext = st.text_area(
                "Matching Known Ciphertext (optional)",
                help="Leave blank if Known Plaintext is a prefix of Ciphertext to Crack. "
                     "Otherwise paste its matching ciphertext encrypted with the same key.",
            )
            st.caption(
                "Only alphabet letters form blocks; spaces and punctuation are skipped, and any "
                "incomplete trailing block is ignored."
            )
            options.update({
                "mode": "known_plaintext",
                "known_plaintext": known_plaintext,
                "known_ciphertext": known_ciphertext if known_ciphertext.strip() else target_ciphertext,
            })
        else:
            st.info(
                "Ranks candidate matrices using row shortlisting, 3x3 pair beam search, and offline "
                "n-gram scoring. Encryption-tab keys are not used."
            )
            options.update({
                "mode": "ciphertext_only",
                "timeout_sec": st.slider("Time Limit (seconds)", 1, 60, 30),
                "row_candidates": st.slider("Candidate Rows per Position", 16, 128, 64, step=16),
            })
            st.caption(
                "A wider row shortlist evaluates more matrices and takes longer; longer natural text "
                "improves statistical ranking."
            )

        if st.button("Start Attack", type="primary"):
            with st.spinner("Running Hill cryptanalysis..."):
                result = HillAttacker(lang_code).crack(target_ciphertext, **options)

            if not render_attack_error(result):
                c1, c2, c3 = st.columns(3)
                c1.metric(
                    "Estimated Matrix Size",
                    f"{result.metadata['estimated_block_size']}x{result.metadata['estimated_block_size']}",
                )
                c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                if attack_mode == "Known Plaintext":
                    c3.metric("Known Blocks Used", result.metadata["known_blocks_used"])
                else:
                    c3.metric("N-gram Score (higher is better)", result.metadata["score"])

                render_attack_advisories(result)
                render_recovered_plaintext(result.recovered_plaintext)

                st.write("Recovered Key Matrix:" if attack_mode == "Known Plaintext" else "Estimated Key Matrix:")
                st.code(json.dumps(result.recovered_key), language="json")
                if attack_mode == "Known Plaintext":
                    st.caption(
                        f"Modulus: {result.metadata['modulus']}. "
                        f"Unused partial-block letters: {result.metadata['unused_partial_letters']}."
                    )
                else:
                    st.caption(
                        f"Evaluated matrices: {result.metadata['candidates_evaluated']}. "
                        "N-gram score is a relative language-model metric, not a confidence percentage."
                    )
                st.write("Top Candidate Keys:")
                st.dataframe(
                    [{**row, "key": json.dumps(row["key"])} for row in result.metadata["top_candidates"]],
                    use_container_width=True,
                )
                st.write("Matrix Size Attempts:")
                st.dataframe(result.metadata["size_results"], use_container_width=True)

    elif selected_algo == "5. Columnar Transposition":
        st.info(
            "Tests candidate key widths and ranks column permutations using the offline n-gram model. "
            "Encryption-tab keys are not used."
        )
        max_key_length = st.slider("Max Key Length to Search", 2, 12, 8)
        timeout_sec = st.slider("Time Limit (seconds)", 1, 60, 30)
        if st.button("Start Attack", type="primary"):
            with st.spinner("Running columnar transposition cryptanalysis..."):
                result = ColumnarTranspositionAttacker(lang_code).crack(
                    target_ciphertext,
                    max_key_length=max_key_length,
                    timeout_sec=timeout_sec,
                )

            if not render_attack_error(result):
                c1, c2, c3 = st.columns(3)
                c1.metric("Estimated Key", result.recovered_key)
                c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                c3.metric("N-gram Score (higher is better)", result.metadata["score"])
                st.caption(
                    "Canonical key equivalent (A, B, C, ...): any keyword with the same alphabetical "
                    "letter order decrypts identically."
                )
                render_attack_advisories(result)
                render_recovered_plaintext(result.recovered_plaintext)
                st.write("Top Candidate Keys:")
                st.dataframe(result.metadata["top_candidates"], use_container_width=True)

    elif selected_algo == "6. XOR / Stream Cipher":
        attack_mode = st.radio(
            "Attack Method",
            ["Crib Dragging", "Known Plaintext", "Many-Time Pad (Space Voting)"],
        )
        st.info(
            "Exploits keystream reuse starting from byte 0 (C1 XOR C2 = P1 XOR P2). "
            "Encryption-tab keys are not used."
        )
        options = {}
        if attack_mode == "Many-Time Pad (Space Voting)":
            additional = st.text_area("Additional Ciphertexts (hex, one message per line)")
            st.caption(
                "Provide at least two additional ciphertexts. Space voting is an ASCII heuristic and "
                "may leave gaps or misclassify multi-byte UTF-8 characters."
            )
            options.update({
                "mode": "many_time_pad",
                "ciphertexts": [line.strip() for line in additional.splitlines() if line.strip()],
            })
        else:
            other = st.text_area("Other Ciphertext (hex)")
            options["other_ciphertext"] = other
            if attack_mode == "Known Plaintext":
                options.update({
                    "mode": "known_plaintext",
                    "known_plaintext": st.text_area("Known Text from Other Message"),
                    "offset": int(st.number_input("Known Text Byte Offset", min_value=0, value=0, step=1)),
                })
                st.caption(
                    "Only keystream positions covered by the known text are recovered; "
                    "bytes beyond it remain unknown."
                )
            else:
                options["mode"] = "crib_dragging"
                options["crib"] = st.text_input(
                    "Crib / Guessed Text (other message)",
                    placeholder="e.g. the meeting",
                )
                options["language"] = lang_code
                scan = st.checkbox("Scan All Byte Positions", value=True)
                offset = int(st.number_input("Crib Byte Offset", min_value=0, value=0, step=1, disabled=scan))
                options["offset"] = None if scan else offset
                options["timeout_sec"] = st.slider("Time Limit (seconds)", 1, 60, 30)
                lang_name = "English" if lang_code == "en" else "Turkish"
                st.caption(
                    "Positions are byte offsets (not character indices; non-ASCII UTF-8 characters occupy "
                    f"multiple bytes). Candidates are ranked with the offline {lang_name} n-gram model "
                    "(configured via Language in the sidebar)."
                )

        if st.button("Start Attack", type="primary"):
            with st.spinner("Running XOR keystream-reuse analysis..."):
                result = XORAttacker(lang_code).crack(target_ciphertext, **options)

            if not render_attack_error(result):
                c1, c2, c3 = st.columns(3)
                c1.metric(
                    "Recovered Bytes",
                    f"{result.metadata['recovered_byte_count']} / {result.metadata['target_byte_count']}",
                )
                c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                c3.metric("Byte Coverage (%)", result.metadata["coverage_percent"])

                render_attack_advisories(result)
                if result.metadata["recovered_byte_count"] == 0:
                    if result.metadata.get("mode") == "many_time_pad":
                        st.info("No consistent space-voting evidence was found; no target bytes were inferred.")
                    else:
                        st.info("No target bytes were recovered.")

                render_recovered_plaintext(result.recovered_plaintext)
                st.write("Partial Keystream (hex; ?? = unknown):")
                st.code(result.recovered_key, language="text")
                st.write("Recovered Target Bytes (hex; ?? = unknown):")
                st.code(result.metadata["recovered_hex"], language="text")
                if "pair_xor_hex" in result.metadata:
                    with st.expander("Ciphertext XOR (equals plaintext XOR under reuse)"):
                        st.code(result.metadata["pair_xor_hex"], language="text")
                if "top_candidates" in result.metadata:
                    st.write("Crib Position Candidates (byte offsets):")
                    st.dataframe(result.metadata["top_candidates"], use_container_width=True)

    elif selected_algo == "7. 2DES":
        st.info(
            f"Runs a known-plaintext Meet-in-the-Middle attack over the {two_des_key_bits}-bit-per-key "
            "demo space (configured in Encrypt / Decrypt), then decrypts the target ciphertext."
        )
        known_plaintext = st.text_area("Known Plaintext")
        known_ciphertext = st.text_area("Matching Known Ciphertext (hex)")
        timeout_sec = st.slider("Time Limit (seconds)", 1, 60, 30)
        if st.button("Start Attack", type="primary"):
            with st.spinner("Running 2DES Meet-in-the-Middle attack..."):
                result = TwoDESAttacker().crack(
                    target_ciphertext,
                    known_plaintext=known_plaintext,
                    known_ciphertext=known_ciphertext,
                    key_bits=two_des_key_bits,
                    timeout_sec=timeout_sec,
                )

            if not render_attack_error(result):
                c1, c2, c3 = st.columns(3)
                c1.metric("Key 1", result.recovered_key[0])
                c2.metric("Key 2", result.recovered_key[1])
                c3.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                st.caption(f"Search steps: {result.metadata['steps']:,}")
                render_attack_advisories(result)
                render_recovered_plaintext(result.recovered_plaintext)

    elif selected_algo == "8. AES (CBC)":
        attack_mode = st.radio(
            "Attack Method",
            ["CBC Padding Oracle", "CBC IV Reuse"],
        )
        attacker = AESAttacker()
        options: dict = {}

        if attack_mode == "CBC Padding Oracle":
            options["mode"] = "padding_oracle"
            active_key = st.session_state["aes_key"]
            st.info(
                "Decrypts CBC ciphertext byte-by-byte using only a simulated server PKCS#7 padding "
                "oracle backed by the active Encrypt / Decrypt key."
            )
            st.caption(
                f"Simulated oracle uses the active {len(AESCipher.parse_key(active_key)) * 8}-bit key; "
                "the attacker receives only valid/invalid padding booleans."
            )
            options["oracle"] = make_aes_padding_oracle(active_key)
            options["timeout_sec"] = st.slider("Time Limit (seconds)", 1, 60, 30)
        else:
            options["mode"] = "iv_reuse"
            st.info(
                "Compares two CBC ciphertexts to detect IV reuse and recover shared leading plaintext "
                "blocks using known plaintext from the other message."
            )
            options["other_ciphertext"] = st.text_area("Other CBC Ciphertext (hex)")
            options["known_plaintext"] = st.text_area("Known Plaintext from Other Message (optional)")

        if st.button("Start Attack", type="primary"):
            with st.spinner("Running AES cryptanalysis..."):
                result = attacker.crack(target_ciphertext, **options)

            if not render_attack_error(result):
                if result.metadata["mode"] == "padding_oracle":
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Blocks Recovered", result.metadata["blocks_recovered"])
                    c2.metric("Oracle Queries", f"{result.metadata['oracle_queries']:,}")
                    c3.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    render_attack_advisories(result)
                    if not result.metadata["padding_valid"]:
                        st.warning("Recovered bytes did not end in valid PKCS#7 padding; showing raw bytes.")
                    render_recovered_plaintext(result.recovered_plaintext)
                    st.write("Recovered Plaintext (hex):")
                    st.code(result.metadata["recovered_hex"], language="text")
                else:
                    c1, c2, c3 = st.columns(3)
                    c1.metric("IV Reused", "Yes" if result.metadata["iv_reused"] else "No")
                    c2.metric("Shared Prefix Blocks", result.metadata["shared_prefix_blocks"])
                    c3.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    st.caption(
                        f"Target IV: {result.metadata['iv1_hex']} | "
                        f"Other IV: {result.metadata['iv2_hex']}"
                    )
                    render_attack_advisories(result)
                    if result.recovered_plaintext is not None:
                        render_recovered_plaintext(result.recovered_plaintext)
                    else:
                        st.info(
                            "Provide matching known plaintext for the other message when shared prefix "
                            "blocks exist to display recovered prefix bytes."
                        )

    elif selected_algo == "9. RSA":
        attack_mode = st.radio(
            "Attack Method",
            ["Pollard's Rho (Small Modulus Factorization)", "Fermat's Factorization (Close Primes p ≈ q)"],
        )
        st.info(
            "Factors the public modulus n from the active Encrypt / Decrypt keypair to recover "
            "the private exponent d."
        )
        pub = st.session_state["rsa_pub"]
        st.caption(f"Target Public Key: e={pub['e']}, n={pub['n']} ({pub['n'].bit_length()}-bit)")
        timeout_sec = st.slider("Time Limit (seconds)", 1, 60, 30)
        mode_key = "pollard_rho" if attack_mode.startswith("Pollard") else "fermat"

        if st.button("Start Attack", type="primary"):
            with st.spinner("Running RSA factorization attack..."):
                result = RSAAttacker().crack(
                    target_ciphertext,
                    mode=mode_key,
                    public_key=pub,
                    timeout_sec=timeout_sec,
                )

            if not render_attack_error(result):
                c1, c2, c3 = st.columns(3)
                c1.metric("Recovered d", str(result.recovered_key))
                c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                c3.metric("Steps", f"{result.metadata.get('steps', 0):,}")
                st.caption(f"Factored Primes: p = {result.metadata['p']}, q = {result.metadata['q']}")
                render_attack_advisories(result)
                render_recovered_plaintext(result.recovered_plaintext)

    elif selected_algo == "10. ElGamal":
        attack_mode = st.radio(
            "Attack Method",
            ["Baby-Step Giant-Step (Recover Private Key x)", "Nonce Reuse (Known Plaintext)"],
        )
        pub = st.session_state["elgamal_pub"]
        if attack_mode.startswith("Baby-Step"):
            st.info(
                "Solves the discrete logarithm g^x ≡ h (mod p) for the active Encrypt / Decrypt "
                "keypair using Baby-Step Giant-Step."
            )
        else:
            st.info(
                "Recovers the target plaintext when both the known message and target ciphertext share "
                "the same ephemeral nonce k (matching c1)."
            )
        st.caption(f"Target Public Key: p={pub['p']}, g={pub['g']}, h={pub['h']}")

        if attack_mode.startswith("Baby-Step"):
            timeout_sec = st.slider("Time Limit (seconds)", 1, 60, 30)
            if st.button("Start Attack", type="primary"):
                with st.spinner("Running ElGamal BSGS attack..."):
                    result = ElGamalAttacker().crack(
                        target_ciphertext,
                        mode="bsgs",
                        public_key=pub,
                        timeout_sec=timeout_sec,
                    )

                if not render_attack_error(result):
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Recovered Private Key (x)", str(result.recovered_key))
                    c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    c3.metric("Steps", f"{result.metadata.get('steps', 0):,}")
                    render_attack_advisories(result)
                    render_recovered_plaintext(result.recovered_plaintext)
        else:
            known_pt = st.text_area("Known Plaintext (encrypted with same nonce k)")
            known_ct = st.text_area("Matching Known Ciphertext (JSON pairs)")
            if st.button("Start Attack", type="primary"):
                with st.spinner("Running ElGamal nonce-reuse attack..."):
                    result = ElGamalAttacker().crack(
                        target_ciphertext,
                        mode="nonce_reuse",
                        public_key=pub,
                        known_plaintext=known_pt,
                        known_ciphertext=known_ct,
                    )

                if not render_attack_error(result):
                    c1, c2 = st.columns(2)
                    c1.metric("Reused Nonce Matches", result.metadata.get("reused_c1_matches", 0))
                    c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    render_attack_advisories(result)
                    render_recovered_plaintext(result.recovered_plaintext)
