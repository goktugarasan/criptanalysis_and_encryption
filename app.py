import streamlit as st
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
    else:
        placeholder = "Enter integer shift (e.g., 3)..." if selected_algo == "1. Caesar" else "Enter key..."
        key = st.text_input("Key", placeholder=placeholder)

    col1, col2 = st.columns(2)
    if selected_algo == "1. Caesar":
        cipher = CaesarCipher(language=lang_code)
        with col1:
            if st.button("Encrypt", use_container_width=True):
                st.success(cipher.encrypt(plaintext, int(key or 0)))
        with col2:
            if st.button("Decrypt", use_container_width=True):
                st.success(cipher.decrypt(plaintext, int(key or 0)))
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
