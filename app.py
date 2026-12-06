import streamlit as st
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from attacks.caesar_attack import CaesarAttacker
from ciphers.caesar import CaesarCipher
from attacks.vigenere_attack import VigenereAttacker
from ciphers.vigenere import VigenereCipher
from attacks.rsa_attack import RSAAttacker
from ciphers.rsa import RSACipher
from attacks.elgamal_attack import ElGamalAttacker
from ciphers.elgamal import ElGamalCipher
from ciphers.substitution import SubstitutionCipher
from attacks.substitution_attack import SubstitutionAttacker
from ciphers.hill import HillCipher
from attacks.hill_attack import HillAttacker
from ciphers.xor import XORCipher
from attacks.xor_attack import XORAttacker
from ciphers.columnar_transposition import ColumnarTranspositionCipher
from attacks.columnar_transposition_attack import ColumnarTranspositionAttacker
from ciphers.two_des import TwoDESCipher
from attacks.two_des_attack import TwoDESAttacker

st.set_page_config(
    page_title="Cryptanalysis & Encryption Lab",
    page_icon="🔐",
    layout="wide",
)

ALGORITHMS = [
    "1. Caesar",
    "2. Vigenère",
    "3. Monoalphabetic Substitution",
    "4. Hill Cipher",
    "5. Columnar Transposition",
    "6. XOR / Stream Cipher",
    "7. 2DES",
    "8. AES (ECB & CBC)",
    "9. RSA",
    "10. ElGamal",
]

LANGUAGE_OPTIONS = {
    "English (26 letters)": "en",
    "Turkish (29 letters)": "tr",
}

st.title("🔐 Cryptanalysis & Encryption Lab")
CLASSICAL_ALGORITHMS = set(ALGORITHMS[:5])

st.sidebar.header("Settings")
selected_algo = st.sidebar.selectbox("Algorithm:", ALGORITHMS)

if selected_algo in CLASSICAL_ALGORITHMS:
    selected_lang_label = st.sidebar.selectbox(
        "Language (Classical Ciphers):",
        list(LANGUAGE_OPTIONS.keys()),
    )
    lang_code = LANGUAGE_OPTIONS[selected_lang_label]
else:
    lang_code = "en"  # Unused by modern byte-level algorithms

if selected_algo == "7. 2DES":
    two_des_key_bits = st.sidebar.slider("2DES demo key bits per key", 4, 16, 8)
else:
    two_des_key_bits = 8

tab_crypto, tab_attack = st.tabs(["Encrypt / Decrypt", "Cryptanalysis (Crack)"])

with tab_crypto:
    st.subheader(f"{selected_algo} — Encrypt / Decrypt")
    plaintext = st.text_area("Input Text", placeholder="Enter plaintext or ciphertext...")

    if selected_algo == "10. ElGamal":
        nonce_input = st.text_input(
            "Nonce (k) — Optional",
            placeholder="Leave blank for secure random nonce, or enter an integer (e.g., 12345)...",
        )
        key = ""
    elif selected_algo == "9. RSA":
        key = ""
    elif selected_algo == "7. 2DES":
        cipher = TwoDESCipher()
        generate_keys = st.button("Generate New Keys")
        if (
            generate_keys
            or "two_des_key1" not in st.session_state
            or st.session_state.get("two_des_key_bits_used") != two_des_key_bits
        ):
            st.session_state["two_des_key1"], st.session_state["two_des_key2"] = (
                cipher.generate_keypair(two_des_key_bits)
            )
            st.session_state["two_des_key_bits_used"] = two_des_key_bits
        key1 = st.text_input("DES Key 1 (hex)", key="two_des_key1")
        key2 = st.text_input("DES Key 2 (hex)", key="two_des_key2")
        st.caption(
            f"DES keys are 64-bit hex values. Demo keys use a reduced {two_des_key_bits}-bit "
            "search space per key so the meet-in-the-middle attack can finish."
        )
    elif selected_algo == "3. Monoalphabetic Substitution":
        cipher = SubstitutionCipher(language=lang_code)
        key_widget = f"substitution_key_{lang_code}"
        if st.button("Generate Random Key"):
            st.session_state[key_widget] = cipher.generate_key()
        key = st.text_input("Key", key=key_widget)
        st.caption(f"Plain alphabet: {cipher.lang.upper}")
    elif selected_algo == "4. Hill Cipher":
        cipher = HillCipher(language=lang_code)
        hill_size = st.selectbox("Matrix / Block Size", [2, 3])
        key_widget = f"hill_key_{lang_code}_{hill_size}"
        example = [[3, 3], [2, 5]] if hill_size == 2 else [[6, 24, 1], [13, 16, 10], [20, 17, 15]]
        if key_widget not in st.session_state:
            st.session_state[key_widget] = json.dumps(example)
        if st.button("Generate Random Key"):
            st.session_state[key_widget] = json.dumps(cipher.generate_key(hill_size))
        key = st.text_input("Key Matrix (JSON)", key=key_widget)
        st.caption(f"Alphabet: {cipher.lang.upper} (A=0). Enter rows in a JSON matrix; "
                   f"its determinant must be coprime to {cipher.lang.alphabet_size}.")
        hill_padding = st.checkbox("Use reversible padding", value=True)
        st.caption("Padding appends 1 to block-size uppercase letters and removes them on decryption. "
                   "Keep the same setting for encryption, decryption and attack. "
                   "Without padding, the alphabet-letter count must be a multiple of the block size.")
    elif selected_algo == "5. Columnar Transposition":
        key = st.text_input("Keyword", placeholder="Enter a keyword (e.g., ZEBRAS)...")
        st.caption("Repeated keyword letters are ordered from left to right. Punctuation stays in place.")
    elif selected_algo == "6. XOR / Stream Cipher":
        stream_length = st.number_input("Keystream Length (bytes)", min_value=1,
                                        value=max(32, len(plaintext.encode("utf-8"))), step=1)
        if st.button("Generate Random Key"):
            st.session_state["xor_key"] = XORCipher.generate_key(int(stream_length))
        key = st.text_input("Keystream / Key (hex)", key="xor_key", placeholder="e.g. 001122aabbcc...")
        st.caption(f"UTF-8 input length: {len(plaintext.encode('utf-8'))} bytes. "
                   "Supply at least one key byte per plaintext byte. Key bytes are not cycled. "
                   "Encryption returns hex; decryption expects hex.")
    else:
        placeholder = "Enter integer shift (e.g., 3)..." if selected_algo == "1. Caesar" else "Enter key..."
        key = st.text_input("Key", placeholder=placeholder)

    col1, col2 = st.columns(2)
    if selected_algo == "1. Caesar":
        cipher = CaesarCipher(language=lang_code)
        with col1:
            if st.button("Encrypt", use_container_width=True):
                try:
                    st.success(cipher.encrypt(plaintext, int(key or 0)))
                except ValueError:
                    st.error("Key must be an integer (e.g., 3).")
        with col2:
            if st.button("Decrypt", use_container_width=True):
                try:
                    st.success(cipher.decrypt(plaintext, int(key or 0)))
                except ValueError:
                    st.error("Key must be an integer (e.g., 3).")
    elif selected_algo == "2. Vigenère":
        cipher = VigenereCipher(language=lang_code)
        with col1:
            if st.button("Encrypt", use_container_width=True):
                try:
                    st.success(cipher.encrypt(plaintext, key))
                except ValueError as e:
                    st.error(str(e))
        with col2:
            if st.button("Decrypt", use_container_width=True):
                try:
                    st.success(cipher.decrypt(plaintext, key))
                except ValueError as e:
                    st.error(str(e))
    elif selected_algo == "3. Monoalphabetic Substitution":
        cipher = SubstitutionCipher(language=lang_code)
        with col1:
            if st.button("Encrypt", use_container_width=True):
                try:
                    st.success(cipher.encrypt(plaintext, key))
                except ValueError as e:
                    st.error(str(e))
        with col2:
            if st.button("Decrypt", use_container_width=True):
                try:
                    st.success(cipher.decrypt(plaintext, key))
                except ValueError as e:
                    st.error(str(e))
    elif selected_algo == "4. Hill Cipher":
        cipher = HillCipher(language=lang_code)
        with col1:
            if st.button("Encrypt", use_container_width=True):
                try:
                    matrix = cipher.parse_key(key)
                    if len(matrix) != hill_size:
                        raise ValueError("Key matrix must match the selected block size.")
                    st.success(cipher.encrypt(plaintext, matrix, padding=hill_padding))
                except ValueError as e:
                    st.error(str(e))
        with col2:
            if st.button("Decrypt", use_container_width=True):
                try:
                    matrix = cipher.parse_key(key)
                    if len(matrix) != hill_size:
                        raise ValueError("Key matrix must match the selected block size.")
                    st.success(cipher.decrypt(plaintext, matrix, padding=hill_padding))
                except ValueError as e:
                    st.error(str(e))
    elif selected_algo == "5. Columnar Transposition":
        cipher = ColumnarTranspositionCipher(language=lang_code)
        with col1:
            if st.button("Encrypt", use_container_width=True):
                try:
                    st.success(cipher.encrypt(plaintext, key))
                except ValueError as e:
                    st.error(str(e))
        with col2:
            if st.button("Decrypt", use_container_width=True):
                try:
                    st.success(cipher.decrypt(plaintext, key))
                except ValueError as e:
                    st.error(str(e))
    elif selected_algo == "6. XOR / Stream Cipher":
        cipher = XORCipher()
        with col1:
            if st.button("Encrypt", use_container_width=True):
                try:
                    st.code(cipher.encrypt(plaintext, key), language="text")
                except ValueError as e:
                    st.error(str(e))
        with col2:
            if st.button("Decrypt", use_container_width=True):
                try:
                    st.success(cipher.decrypt(plaintext, key))
                except ValueError as e:
                    st.error(str(e))
    elif selected_algo == "7. 2DES":
        cipher = TwoDESCipher()
        keys = (key1, key2)
        with col1:
            if st.button("Encrypt", use_container_width=True):
                try:
                    st.code(cipher.encrypt(plaintext, keys), language="text")
                except ValueError as e:
                    st.error(str(e))
        with col2:
            if st.button("Decrypt", use_container_width=True):
                try:
                    st.success(cipher.decrypt(plaintext, keys))
                except ValueError as e:
                    st.error(str(e))
    elif selected_algo == "9. RSA":
        cipher = RSACipher()
        bits = st.slider("Modulus Bit Size", 16, 256, 36, step=2)
        close_primes = st.checkbox("Generate close primes (p ≈ q)")

        if st.button("Generate New Keypair"):
            pub, priv = cipher.generate_keypair(bits=bits, close_primes=close_primes)
            st.session_state["rsa_pub"] = pub
            st.session_state["rsa_priv"] = priv

        if "rsa_pub" not in st.session_state:
            pub, priv = cipher.generate_keypair(bits=36, close_primes=False)
            st.session_state["rsa_pub"] = pub
            st.session_state["rsa_priv"] = priv

        pub = st.session_state["rsa_pub"]
        priv = st.session_state["rsa_priv"]
        st.caption(f"Public Key: e={pub['e']}, n={pub['n']} ({pub['n'].bit_length()}-bit)")
        st.caption(f"Private Key: d={priv['d']} (p={priv['p']}, q={priv['q']})")

        with col1:
            if st.button("Encrypt", use_container_width=True):
                ct = cipher.encrypt(plaintext, pub)
                st.code(ct, language="json")
        with col2:
            if st.button("Decrypt", use_container_width=True):
                try:
                    st.success(cipher.decrypt(plaintext, priv))
                except Exception as e:
                    st.error(f"Decryption failed: {e}")
    elif selected_algo == "10. ElGamal":
        cipher = ElGamalCipher()
        bits = st.slider("Prime Bit Size", 12, 64, 24)
        if st.button("Generate New Keypair"):
            pub, priv = cipher.generate_keypair(bits=bits)
            st.session_state["elgamal_pub"] = pub
            st.session_state["elgamal_priv"] = priv

        if "elgamal_pub" not in st.session_state:
            pub, priv = cipher.generate_keypair(bits=24)
            st.session_state["elgamal_pub"] = pub
            st.session_state["elgamal_priv"] = priv

        pub = st.session_state["elgamal_pub"]
        priv = st.session_state["elgamal_priv"]
        st.caption(f"Public Key: p={pub['p']}, g={pub['g']}, h={pub['h']} | Private Key: x={priv['x']}")

        with col1:
            if st.button("Encrypt", use_container_width=True):
                fixed_k = None
                if nonce_input.strip():
                    try:
                        fixed_k = int(nonce_input.strip())
                        if not (2 <= fixed_k <= pub["p"] - 2):
                            st.error(f"Nonce k must be between 2 and p - 2 ({pub['p'] - 2}).")
                            fixed_k = -1
                    except ValueError:
                        st.error("Nonce k must be an integer (or leave blank for random).")
                        fixed_k = -1

                if fixed_k != -1:
                    ct = cipher.encrypt(plaintext, pub, fixed_nonce=fixed_k)
                    st.session_state["elgamal_last_ct"] = ct
                    st.code(ct, language="json")
        with col2:
            if st.button("Decrypt", use_container_width=True):
                try:
                    st.success(cipher.decrypt(plaintext, priv))
                except Exception as e:
                    st.error(f"Decryption failed: {e}")
    else:
        with col1:
            if st.button("Encrypt", use_container_width=True):
                st.info(f"Encryption module for {selected_algo} is not connected yet.")
        with col2:
            if st.button("Decrypt", use_container_width=True):
                st.info(f"Decryption module for {selected_algo} is not connected yet.")

with tab_attack:
    st.subheader(f"{selected_algo} — Cryptanalysis")
    target_ciphertext = st.text_area("Ciphertext to Crack", placeholder="Paste ciphertext here...")

    if selected_algo == "1. Caesar":
        if st.button("Start Attack", type="primary"):
            attacker = CaesarAttacker(language=lang_code)
            result = attacker.crack(target_ciphertext)

            c1, c2, c3 = st.columns(3)
            c1.metric("Recovered Key", result.recovered_key)
            c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
            c3.metric("Log-Likelihood", result.metadata["log_likelihood"])

            st.text_area("Recovered Plaintext", result.recovered_plaintext, height=120)
            st.write("Top 5 Candidates:")
            st.dataframe(result.metadata["top_candidates"], use_container_width=True)
    elif selected_algo == "2. Vigenère":
        max_k = st.slider("Max Key Length to Search", min_value=2, max_value=25, value=16)
        if st.button("Start Attack", type="primary"):
            attacker = VigenereAttacker(language=lang_code, max_key_length=max_k)
            result = attacker.crack(target_ciphertext)

            c1, c2, c3 = st.columns(3)
            c1.metric("Recovered Key", result.recovered_key)
            c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
            c3.metric("BIC Score", result.metadata["bic_score"])

            st.text_area("Recovered Plaintext", result.recovered_plaintext, height=140)

            st.write(f"Index of Coincidence by Key Length (Expected ≈ {result.metadata.get('expected_ioc')}):")
            ioc_chart_data = {
                row["key_length"]: row["avg_ioc"]
                for row in result.metadata.get("ioc_table", [])
            }
            st.bar_chart(ioc_chart_data)

            st.write("Top Candidate Keys:")
            st.dataframe(result.metadata.get("top_candidates", []), use_container_width=True)
    elif selected_algo == "3. Monoalphabetic Substitution":
        attack_mode = st.radio("Attack Method", ["N-gram Search", "Frequency Analysis", "Known Plaintext"])
        mode = {"N-gram Search": "annealing", "Frequency Analysis": "frequency",
                "Known Plaintext": "known_plaintext"}[attack_mode]
        timeout_sec, restarts = 10, 12
        if mode == "annealing":
            st.info("Search improves a frequency-based starting key using English/Turkish "
                    "3/4-letter patterns and word boundaries. Recovery is not guaranteed.")
            timeout_sec = st.slider("Search Time Limit (seconds)", 1, 60, 10)
            restarts = st.slider("Search Restarts", 1, 50, 12)
            st.caption("A higher limit allows more search; the search may finish before the time limit. "
                       "Several hundred letters with preserved word boundaries usually work better.")
        elif mode == "frequency":
            st.info("Frequency analysis alone is a rough estimate. Use N-gram Search for stronger recovery.")
        known_plaintext = ""
        if attack_mode == "Known Plaintext":
            known_plaintext = st.text_area("Known Plaintext (aligned with entire ciphertext)")
            st.caption("Provide the corresponding complete plaintext, including punctuation. "
                       "Letters absent from it remain ambiguous in the recovered key.")
        if st.button("Start Attack", type="primary"):
            try:
                with st.spinner("Analyzing substitution ciphertext..."):
                    result = SubstitutionAttacker(lang_code).crack(
                        target_ciphertext, mode=mode, known_plaintext=known_plaintext,
                        timeout_sec=timeout_sec, restarts=restarts,
                    )
                if "error" in result.metadata:
                    st.error(result.metadata["error"])
                else:
                    st.caption(f"Plain alphabet: {SubstitutionCipher(lang_code).lang.upper}")
                    st.write("Recovered / Estimated Key:")
                    st.code(result.recovered_key)
                    st.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    st.metric("Confirmed Letter Mappings", result.metadata["confirmed_mappings"])
                    st.warning(result.metadata["warning"])
                    if mode == "annealing":
                        st.metric("N-gram Score (higher is better)", result.metadata["score"])
                        st.caption(f"Completed restarts: {result.metadata['restarts_completed']} / "
                                   f"{result.metadata['restarts_requested']}. "
                                   "Score is a language-model score, not a confidence percentage.")
                        if result.metadata["timed_out"]:
                            st.info("Time limit reached; showing the best candidate found so far.")
                        if len(SubstitutionCipher(lang_code).lang.normalize_letters(target_ciphertext)) < 100:
                            st.warning("Short ciphertext: many plausible keys may fit this input.")
                        st.write("Top Candidate Keys:")
                        st.dataframe(result.metadata["top_candidates"], use_container_width=True)
                    st.text_area("Recovered / Estimated Plaintext", result.recovered_plaintext, height=140)
                    st.dataframe(result.metadata["frequency_table"], use_container_width=True)
            except ValueError as e:
                st.error(str(e))
    elif selected_algo == "4. Hill Cipher":
        attack_mode = st.radio("Attack Method", ["Known Plaintext", "Ciphertext Only"])
        attack_padding = st.checkbox("Ciphertext uses reversible padding", value=True,
                                     key="hill_attack_padding")
        st.caption("Matrix size is inferred automatically. Both 2x2 and 3x3 are tried when compatible; "
                   "the encryption tab's key and matrix-size selection are not used.")
        options = {"block_size": "auto", "padding": attack_padding}
        if attack_mode == "Known Plaintext":
            st.info("Known-plaintext attack: provide matching blocks from a message encrypted with the same key. "
                    "Known plaintext and its ciphertext must start at the same block boundary.")
            st.caption("At least 4 known letters are needed for 2x2 and 9 for 3x3. "
                       "Blocks must be linearly independent; extra complete blocks are also used.")
            known_plaintext = st.text_area("Known Plaintext")
            known_ciphertext = st.text_area(
                "Matching Known Ciphertext (optional)",
                help="Leave blank if Known Plaintext is a prefix of Ciphertext to Crack. "
                     "Otherwise paste its matching ciphertext, encrypted with the same key.",
            )
            st.caption("Only alphabet letters form blocks; spaces and punctuation do not advance them. "
                       "An incomplete final known block is ignored. "
                       "For a simple demo, encrypt HELP (2x2) or BAAABAAAB (3x3) with your key "
                       "to obtain a known pair.")
            options.update({"mode": "known_plaintext", "known_plaintext": known_plaintext,
                            "known_ciphertext": known_ciphertext if known_ciphertext.strip() else target_ciphertext})
        else:
            st.info("Uses only Ciphertext to Crack and the selected language/padding/search settings. "
                    "No plaintext or encryption key is used. Longer natural text with spaces works better.")
            options.update({"mode": "ciphertext_only",
                            "timeout_sec": st.slider("Hill Attack Timeout (seconds)", 1, 60, 10),
                            "row_candidates": st.slider("Hill Candidate Rows", 16, 128, 64, step=16)})
            st.caption("A wider row shortlist searches more matrices and takes longer; 3x3 also uses a pair beam. "
                       "This is statistical ranking, not guaranteed key recovery or an exhaustive search.")
        if st.button("Start Attack", type="primary"):
            with st.spinner("Analyzing Hill ciphertext..."):
                result = HillAttacker(lang_code).crack(target_ciphertext, **options)
            if "error" in result.metadata:
                st.error(result.metadata["error"])
            else:
                st.write("Recovered Key Matrix:" if attack_mode == "Known Plaintext" else "Estimated Key Matrix:")
                st.code(json.dumps(result.recovered_key), language="json")
                c1, c2, c3 = st.columns(3)
                c1.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                c3.metric("Estimated Matrix Size", f"{result.metadata['estimated_block_size']}x"
                          f"{result.metadata['estimated_block_size']}")
                if attack_mode == "Known Plaintext":
                    c2.metric("Known Blocks Used", result.metadata["known_blocks_used"])
                    st.caption(f"Modulus: {result.metadata['modulus']}. "
                               f"Unused partial-block letters: {result.metadata['unused_partial_letters']}.")
                else:
                    c2.metric("N-gram Score (higher is better)", result.metadata["score"])
                    st.caption(f"Scored matrices: {result.metadata['candidates_evaluated']}. "
                               "Score is not a confidence percentage.")
                st.warning(result.metadata["warning"])
                if result.metadata["timed_out"]:
                    st.info("A size search reached its time limit; showing the best available candidate.")
                st.write("Ranked Candidate Keys:")
                st.dataframe([{**row, "key": json.dumps(row["key"])}
                              for row in result.metadata["top_candidates"]], use_container_width=True)
                st.write("Matrix Size Attempts:")
                st.dataframe(result.metadata["size_results"], use_container_width=True)
                st.text_area("Recovered Plaintext", result.recovered_plaintext, height=140)
    elif selected_algo == "5. Columnar Transposition":
        st.info("Ciphertext-only search: tries key widths and ranks column orders with the offline n-gram model. "
                "The encryption tab's key is not used.")
        max_key_length = st.slider("Maximum Key Length", 2, 12, 8)
        timeout_sec = st.slider("Search Time Limit (seconds)", 1, 30, 5)
        if st.button("Start Attack", type="primary"):
            result = ColumnarTranspositionAttacker(lang_code).crack(
                target_ciphertext,
                max_key_length=max_key_length,
                timeout_sec=timeout_sec,
            )
            if "error" in result.metadata:
                st.error(result.metadata["error"])
            else:
                c1, c2, c3 = st.columns(3)
                c1.metric("Estimated Key", result.recovered_key)
                c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                c3.metric("N-gram Score", result.metadata["score"])
                st.warning(result.metadata["warning"])
                if result.metadata["timed_out"]:
                    st.info("Time limit reached; showing the best candidate found so far.")
                st.write("Top Candidate Keys:")
                st.dataframe(result.metadata["top_candidates"], use_container_width=True)
                st.text_area("Recovered / Estimated Plaintext", result.recovered_plaintext, height=140)
    elif selected_algo == "6. XOR / Stream Cipher":
        attack_mode = st.radio("Attack Method", ["Crib Dragging", "Known Plaintext", "Many-Time Pad (Space Voting)"])
        st.info("Attacks assume ciphertexts were encrypted with the same keystream starting at byte 0. "
                "C1 XOR C2 = P1 XOR P2. The encryption tab's key is not used.")
        options = {}
        if attack_mode == "Many-Time Pad (Space Voting)":
            additional = st.text_area("Additional Ciphertexts (hex, one message per line)")
            st.caption("Provide at least two additional messages. Space voting is an ASCII heuristic; "
                       "it can leave gaps or guess incorrectly, especially in UTF-8 text.")
            options.update({"mode": "many_time_pad", "ciphertexts": [line.strip() for line in additional.splitlines() if line.strip()]})
        else:
            other = st.text_area("Other Ciphertext (hex)")
            options["other_ciphertext"] = other
            if attack_mode == "Known Plaintext":
                options.update({"mode": "known_plaintext",
                                "known_plaintext": st.text_area("Known Text from Other Message"),
                                "offset": int(st.number_input("Known Text Byte Offset", min_value=0, value=0, step=1))})
                st.caption("Only keystream bytes covered by the known text are derived. "
                           "A shorter known message cannot reveal the rest of a longer target.")
            else:
                options["mode"] = "crib_dragging"
                options["crib"] = st.text_input("Crib / Guessed Text (other message)", placeholder="e.g. the meeting")
                language = st.selectbox("Scoring Language", ["English", "Turkish"])
                options["language"] = "en" if language == "English" else "tr"
                scan = st.checkbox("Scan All Byte Positions", value=True)
                offset = int(st.number_input("Crib Byte Offset", min_value=0, value=0, step=1, disabled=scan))
                options["offset"] = None if scan else offset
                options["timeout_sec"] = st.slider("XOR Attack Timeout (seconds)", 1, 30, 5)
                st.caption("The crib is a hypothesis about the OTHER plaintext. Positions are byte offsets, "
                           "not character indices; Turkish letters and emoji can occupy multiple bytes. "
                           "Candidates are ranked using existing English/Turkish n-gram models.")
        if st.button("Start Attack", type="primary"):
            with st.spinner("Analyzing keystream reuse..."):
                result = XORAttacker().crack(target_ciphertext, **options)
            if "error" in result.metadata:
                st.error(result.metadata["error"])
            else:
                c1, c2, c3 = st.columns(3)
                c1.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                c2.metric("Recovered / Hypothesized Bytes", f"{result.metadata['recovered_byte_count']} / "
                          f"{result.metadata['target_byte_count']}")
                c3.metric("Byte Coverage (%)", result.metadata["coverage_percent"])
                st.warning(result.metadata["warning"])
                if result.metadata["recovered_byte_count"] == 0:
                    if result.metadata.get("mode") == "many_time_pad":
                        st.info("No useful space-voting evidence found; no target bytes were inferred.")
                    else:
                        st.info("No target bytes were recovered.")
                st.text_area("Recovered / Estimated Plaintext", result.recovered_plaintext, height=140)
                st.write("Partial Keystream (hex; ?? = unknown):")
                st.code(result.recovered_key, language="text")
                st.write("Recovered Target Bytes (hex; ?? = unknown):")
                st.code(result.metadata["recovered_hex"], language="text")
                if "pair_xor_hex" in result.metadata:
                    with st.expander("Ciphertext XOR (equals plaintext XOR under reuse)"):
                        st.code(result.metadata["pair_xor_hex"], language="text")
                if "top_candidates" in result.metadata:
                    st.write("Crib Position Candidates (offsets in bytes):")
                    st.dataframe(result.metadata["top_candidates"], use_container_width=True)
                if result.metadata["timed_out"]:
                    st.info("Time limit reached; showing the best evaluated crib position so far.")
    elif selected_algo == "7. 2DES":
        st.info(
            "Meet-in-the-middle uses a known plaintext and its matching ciphertext, "
            "then tests the recovered keys against the target ciphertext."
        )
        known_plaintext = st.text_area("Known Plaintext (2DES)")
        known_ciphertext = st.text_area("Matching Known Ciphertext (hex)")
        timeout_sec = st.slider("MITM Time Limit (seconds)", 1, 60, 10)
        if st.button("Start MITM Attack", type="primary"):
            result = TwoDESAttacker().crack(
                target_ciphertext,
                known_plaintext=known_plaintext,
                known_ciphertext=known_ciphertext,
                key_bits=two_des_key_bits,
                timeout_sec=timeout_sec,
            )
            if "error" in result.metadata:
                if result.metadata.get("timed_out"):
                    st.warning(result.metadata["error"])
                else:
                    st.error(result.metadata["error"])
            else:
                c1, c2, c3 = st.columns(3)
                c1.metric("Key 1", result.recovered_key[0])
                c2.metric("Key 2", result.recovered_key[1])
                c3.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                st.caption(f"Search steps: {result.metadata['steps']:,}")
                st.warning(result.metadata["warning"])
                st.text_area("Recovered Plaintext", result.recovered_plaintext, height=140)
    elif selected_algo == "9. RSA":
        attack_mode = st.radio(
            "Attack Method",
            ["Pollard's Rho (Small Modulus Factorization)", "Fermat's Factorization (Close Primes p ≈ q)"],
        )
        pub = st.session_state.get("rsa_pub")
        if not pub:
            st.warning("Generate a keypair in the Encrypt / Decrypt tab first.")
        else:
            st.caption(f"Target Public Key: e={pub['e']}, n={pub['n']} ({pub['n'].bit_length()}-bit)")
            timeout_sec = st.slider("Attack Timeout (seconds)", min_value=1, max_value=30, value=5)
            mode_key = "pollard_rho" if attack_mode.startswith("Pollard") else "fermat"

            if st.button("Start RSA Attack", type="primary"):
                attacker = RSAAttacker()
                result = attacker.crack(
                    target_ciphertext,
                    mode=mode_key,
                    public_key=pub,
                    timeout_sec=timeout_sec,
                )

                c1, c2, c3 = st.columns(3)
                c1.metric("Recovered d", str(result.recovered_key or "Timed Out"))
                c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                c3.metric("Steps", f"{result.metadata.get('steps', 0):,}")

                if result.metadata.get("timed_out"):
                    st.warning(result.metadata["error"])
                elif result.recovered_plaintext is not None:
                    st.caption(f"Factored Primes: p = {result.metadata['p']}, q = {result.metadata['q']}")
                    st.text_area("Recovered Plaintext", result.recovered_plaintext, height=120)
                else:
                    st.error(result.metadata.get("error", "Attack failed."))
    elif selected_algo == "10. ElGamal":
        attack_mode = st.radio(
            "Attack Method",
            ["Baby-Step Giant-Step (Recover Private Key x)", "Nonce Reuse (Known Plaintext)"],
        )
        pub = st.session_state.get("elgamal_pub")
        if not pub:
            st.warning("Generate a keypair in the Encrypt / Decrypt tab first.")
        else:
            st.caption(f"Target Public Key: p={pub['p']}, g={pub['g']}, h={pub['h']}")
            attacker = ElGamalAttacker()

            if attack_mode.startswith("Baby-Step"):
                timeout_sec = st.slider("BSGS Timeout (seconds)", min_value=1, max_value=30, value=5)
                if st.button("Start BSGS Attack", type="primary"):
                    result = attacker.crack(
                        target_ciphertext,
                        mode="bsgs",
                        public_key=pub,
                        timeout_sec=timeout_sec,
                    )
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Recovered Private Key (x)", str(result.recovered_key or "Timed Out"))
                    c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    c3.metric("BSGS Steps", f"{result.metadata.get('steps', 0):,}")

                    if result.metadata.get("timed_out"):
                        st.warning(result.metadata["error"])
                    elif result.recovered_plaintext is not None:
                        st.text_area("Recovered Plaintext", result.recovered_plaintext, height=120)
                    else:
                        st.error(result.metadata.get("error", "Attack failed."))
            else:
                known_pt = st.text_input("Known Plaintext (encrypted with same nonce k)")
                known_ct = st.text_area("Known Ciphertext (JSON pairs)")
                if st.button("Start Nonce Reuse Attack", type="primary"):
                    result = attacker.crack(
                        target_ciphertext,
                        mode="nonce_reuse",
                        public_key=pub,
                        known_plaintext=known_pt,
                        known_ciphertext=known_ct,
                    )
                    c1, c2 = st.columns(2)
                    c1.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    c2.metric("Reused Nonce Matches", result.metadata.get("reused_c1_matches", 0))
                    if result.recovered_plaintext is not None:
                        st.text_area("Recovered Plaintext", result.recovered_plaintext, height=120)
                    else:
                        st.error(result.metadata.get("error", "Attack failed."))
    else:
        if st.button("Start Attack", type="primary"):
            st.info(f"Cryptanalysis module for {selected_algo} is not connected yet.")
