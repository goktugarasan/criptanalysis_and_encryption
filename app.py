import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from ui.attack_tab import render_attack_tab
from ui.components import ALGORITHMS, CLASSICAL_ALGORITHMS, LANGUAGE_OPTIONS
from ui.crypto_tab import render_crypto_tab

st.set_page_config(
    page_title="Cryptanalysis & Encryption Lab",
    page_icon="🔐",
    layout="wide",
)

st.title("🔐 Cryptanalysis & Encryption Lab")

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

two_des_key_bits = st.session_state.get("two_des_key_bits", 8)

tab_crypto, tab_attack = st.tabs(["Encrypt / Decrypt", "Cryptanalysis (Crack)"])

with tab_crypto:
    two_des_key_bits = render_crypto_tab(selected_algo, lang_code, two_des_key_bits)

with tab_attack:
    render_attack_tab(selected_algo, lang_code, two_des_key_bits)
