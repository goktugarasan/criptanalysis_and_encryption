"""UI regression tests for standardized flows in app.py."""
from pathlib import Path
from streamlit.testing.v1 import AppTest

from ciphers.elgamal import ElGamalCipher
from ciphers.two_des import TwoDESCipher

APP_PATH = Path(__file__).resolve().parents[1] / "app.py"


def test_caesar_ui_invalid_key_shows_error():
    app = AppTest.from_file(APP_PATH, default_timeout=20).run()
    app.sidebar.selectbox[0].select("1. Caesar").run()
    next(t for t in app.text_area if t.label == "Input Text").set_value("Hello")
    next(t for t in app.text_input if t.label == "Key").set_value("abc")
    next(b for b in app.button if b.label == "Encrypt").click().run()
    assert not app.exception
    assert "integer" in app.error[0].value.lower()


def test_columnar_transposition_ui_encrypt_and_decrypt():
    app = AppTest.from_file(APP_PATH, default_timeout=20).run()
    app.sidebar.selectbox[0].select("5. Columnar Transposition").run()
    next(t for t in app.text_area if t.label == "Input Text").set_value("Meet me at the old bridge!")
    next(t for t in app.text_input if t.label == "Keyword").set_value("ZEBRAS")

    next(b for b in app.button if b.label == "Encrypt").click().run()
    ciphertext = app.code[0].value
    next(t for t in app.text_area if t.label == "Input Text").set_value(ciphertext)
    next(b for b in app.button if b.label == "Decrypt").click().run()

    assert not app.exception
    assert app.code[-1].value == "Meet me at the old bridge!"

    next(t for t in app.text_area if t.label == "Ciphertext to Crack").set_value("AB")
    next(b for b in app.button if b.label == "Start Attack").click().run()
    assert not app.exception
    assert "At least four valid letters" in app.error[-1].value


def test_two_des_ui_encrypt_decrypt_and_mitm_attack():
    app = AppTest.from_file(APP_PATH, default_timeout=20).run()
    app.sidebar.selectbox[0].select("7. 2DES").run()
    assert not app.exception

    keys = (
        app.session_state["two_des_key1"],
        app.session_state["two_des_key2"],
    )
    known_plaintext = "A known 2DES plaintext."
    target_plaintext = "Recovered by meet in the middle."

    next(t for t in app.text_area if t.label == "Input Text").set_value(known_plaintext)
    next(b for b in app.button if b.label == "Encrypt").click().run()
    known_ciphertext = app.code[0].value
    next(t for t in app.text_area if t.label == "Input Text").set_value(known_ciphertext)
    next(b for b in app.button if b.label == "Decrypt").click().run()
    assert app.code[-1].value == known_plaintext

    cipher = TwoDESCipher()
    target_ciphertext = cipher.encrypt(target_plaintext, keys)
    next(t for t in app.text_area if t.label == "Ciphertext to Crack").set_value(target_ciphertext)
    next(t for t in app.text_area if t.label == "Known Plaintext").set_value(known_plaintext)
    next(t for t in app.text_area if t.label == "Matching Known Ciphertext (hex)").set_value(known_ciphertext)
    next(b for b in app.button if b.label == "Start Attack").click().run()

    assert not app.exception
    assert next(t for t in app.text_area if t.label == "Recovered Plaintext").value == target_plaintext


def test_vigenere_ui_empty_ciphertext_shows_error_without_crash():
    app = AppTest.from_file(APP_PATH, default_timeout=20).run()
    app.sidebar.selectbox[0].select("2. Vigenère").run()
    next(t for t in app.text_area if t.label == "Ciphertext to Crack").set_value("")
    next(b for b in app.button if b.label == "Start Attack").click().run()
    assert not app.exception
    assert "no valid alphabet letters" in app.error[0].value.lower()


def test_aes_ui_encrypt_decrypt_and_padding_oracle():
    app = AppTest.from_file(APP_PATH, default_timeout=20).run()
    app.sidebar.selectbox[0].select("8. AES (CBC)").run()
    assert not app.exception

    secret = "AES UI roundtrip!"
    next(t for t in app.text_area if t.label == "Input Text").set_value(secret)
    next(b for b in app.button if b.label == "Encrypt").click().run()
    ciphertext = app.code[0].value

    next(t for t in app.text_area if t.label == "Input Text").set_value(ciphertext)
    next(b for b in app.button if b.label == "Decrypt").click().run()
    assert not app.exception
    assert app.code[-1].value == secret

    app.radio[0].set_value("CBC Padding Oracle").run()
    next(t for t in app.text_area if t.label == "Ciphertext to Crack").set_value(ciphertext)
    next(b for b in app.button if b.label == "Start Attack").click().run()
    assert not app.exception
    assert next(t for t in app.text_area if t.label == "Recovered Plaintext").value == secret


def test_rsa_ui_invalid_ciphertext_shows_error():
    app = AppTest.from_file(APP_PATH, default_timeout=20).run()
    app.sidebar.selectbox[0].select("9. RSA").run()
    next(t for t in app.text_area if t.label == "Ciphertext to Crack").set_value("not json")
    next(b for b in app.button if b.label == "Start Attack").click().run()
    assert not app.exception
    assert "decryption failed" in app.error[0].value.lower()


def test_elgamal_ui_attack_mode_switching_and_nonce_reuse():
    app = AppTest.from_file(APP_PATH, default_timeout=20).run()
    app.sidebar.selectbox[0].select("10. ElGamal").run()
    assert not app.exception

    # Baby-Step Giant-Step should not display Nonce Reuse inputs.
    assert any(b.label == "Start Attack" for b in app.button)
    assert not any(t.label.startswith("Known Plaintext") for t in app.text_area)

    # Switching to Nonce Reuse should display its inputs and perform recovery.
    app.radio[0].set_value("Nonce Reuse (Known Plaintext)").run()
    assert not app.exception
    assert any(t.label.startswith("Known Plaintext") for t in app.text_area)

    pub = app.session_state["elgamal_pub"]
    cipher = ElGamalCipher()
    reused_k = 123 if 2 <= 123 <= pub["p"] - 2 else 2
    known_msg = "Header"
    secret_msg = "Secret!"
    known_ct = cipher.encrypt(known_msg, pub, fixed_nonce=reused_k)
    target_ct = cipher.encrypt(secret_msg, pub, fixed_nonce=reused_k)

    next(t for t in app.text_area if t.label == "Ciphertext to Crack").set_value(target_ct)
    next(t for t in app.text_area if t.label.startswith("Known Plaintext")).set_value(known_msg)
    next(t for t in app.text_area if t.label.startswith("Matching Known Ciphertext")).set_value(known_ct)
    next(b for b in app.button if b.label == "Start Attack").click().run()

    assert not app.exception
    assert next(t for t in app.text_area if t.label == "Recovered Plaintext").value == secret_msg


def test_xor_sidebar_language_and_default_30s_timeouts():
    app = AppTest.from_file(APP_PATH, default_timeout=20).run()
    app.sidebar.selectbox[0].select("6. XOR / Stream Cipher").run()
    assert not app.exception
    assert len(app.sidebar.selectbox) == 2
    assert app.sidebar.selectbox[1].label == "Language:"
    assert not any(s.label == "Scoring Language" for s in app.selectbox)
    assert next(s for s in app.slider if s.label == "Time Limit (seconds)").value == 30

    app.sidebar.selectbox[0].select("5. Columnar Transposition").run()
    assert next(s for s in app.slider if s.label == "Time Limit (seconds)").value == 30
