import base64
import importlib

import streamlit as st

import aes_cipher
import caesar_cipher
import hill_hashing
import playfair_cipher
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

st.set_page_config(page_title="Cryptography Project", page_icon="🔐")
OAEP = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
)


def generate_keys(bits=2048):
    private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return public_pem, private_pem


def encrypt(text, public_pem):
    key = serialization.load_pem_public_key(public_pem.strip().encode())
    data = text.encode("utf-8")
    limit = key.key_size // 8 - 66
    if len(data) > limit:
        raise ValueError(f"Text is too long: {len(data)} bytes, maximum is {limit}")
    return base64.b64encode(key.encrypt(data, OAEP)).decode()


def decrypt(cipher_b64, private_pem):
    key = serialization.load_pem_private_key(private_pem.strip().encode(), password=None)
    return key.decrypt(base64.b64decode(cipher_b64.strip()), OAEP).decode("utf-8")


def render_rsa():
    st.header("RSA")
    st.write("The public key encrypts; only the private key decrypts.")
    keys_tab, enc_tab, dec_tab = st.tabs(["Keys", "Encrypt", "Decrypt"])

    with keys_tab:
        bits = st.selectbox("Key size", [2048, 3072, 4096])
        if st.button("Generate keys"):
            public, private = generate_keys(bits)
            st.session_state.rsa_public = public
            st.session_state.rsa_private = private
            st.session_state.enc_key = public
            st.session_state.dec_key = private
        if "rsa_public" in st.session_state:
            st.subheader("Public Key")
            st.code(st.session_state.rsa_public)
            st.subheader("Private Key")
            st.caption("In real use, never share this key.")
            st.code(st.session_state.rsa_private)

    with enc_tab:
        text = st.text_area("Plain text")
        public = st.text_area("Public Key", key="enc_key", height=150)
        if st.button("Encrypt"):
            if not text or not public:
                st.warning("Enter the text and the public key.")
            else:
                try:
                    st.code(encrypt(text, public), wrap_lines=True)
                except Exception as e:
                    st.error(f"Encryption failed: {e}")

    with dec_tab:
        cipher = st.text_area("Cipher text (Base64)")
        private = st.text_area("Private Key", key="dec_key", height=150)
        if st.button("Decrypt"):
            if not cipher or not private:
                st.warning("Enter the cipher text and the private key.")
            else:
                try:
                    st.success("Plain text:")
                    st.code(decrypt(cipher, private), language=None)
                except Exception:
                    st.error("Decryption failed. Check that the key matches the text.")


def render_classic():
    st.header("Caesar & Playfair")
    name = st.selectbox("Algorithm", ["Caesar", "Playfair"])
    key = st.text_input("Key (number for Caesar, word for Playfair)")
    text = st.text_area("Text (English)")
    mode = st.radio("Operation", ["Encrypt", "Decrypt"], horizontal=True)
    if st.button("Run"):
        module = caesar_cipher if name == "Caesar" else playfair_cipher
        action = module.encrypt if mode == "Encrypt" else module.decrypt
        try:
            st.code(action(text, key), language=None)
        except (ValueError, KeyError):
            st.error("Check the text and key (English letters; Caesar key is a number).")


def render_aes():
    st.header("AES")
    bits = st.selectbox("Key size", [128, 192, 256])
    key = st.text_input("Key")
    text = st.text_area("Text (plain or cipher)")
    mode = st.radio("Operation", ["Encrypt", "Decrypt"], horizontal=True)
    if st.button("Run"):
        action = aes_cipher.encrypt if mode == "Encrypt" else aes_cipher.decrypt
        try:
            st.code(action(text, key, bits), language=None, wrap_lines=True)
        except aes_cipher.AESError as e:
            st.error(str(e))


def render_hill():
    st.header("Hill")
    key_text = st.text_input("Key matrix", "3,3;2,5")
    text = st.text_input("Text (English)")
    mode = st.radio("Operation", ["Encrypt", "Decrypt"], horizontal=True)
    if st.button("Run"):
        action = hill_hashing.hill_encrypt if mode == "Encrypt" else hill_hashing.hill_decrypt
        try:
            key = [[int(x) for x in row.split(",")] for row in key_text.split(";")]
            st.code(action(text, key), language=None)
        except Exception as e:
            st.error(f"Check the text and key: {e}")

    st.header("Hashing")
    st.write("Hashing is one-way with no key; encryption can be reversed with a key.")
    first = st.text_input("Text")
    second = st.text_input("Second text to compare (optional)")
    if st.button("Generate hashes") and first:
        for name, value in hill_hashing.generate_all_hashes(first).items():
            st.write(name)
            st.code(value, language=None)
        if second:
            same = hill_hashing.compare_hashes(first, second)
            st.info("The texts are identical" if same else "The texts are different")


SECTIONS = {
    "Caesar & Playfair": ("classic", "Classical ciphers"),
    "Hill & Hashing": ("hill", "Hill cipher, and hashing vs encryption"),
    "DES": ("des_module", "DES encryption and decryption"),
    "AES": ("aes", "AES encryption and decryption"),
    "RSA": (None, "Public and private key encryption"),
}
HOME = "Home"

choice = st.sidebar.radio("Sections", [HOME, *SECTIONS])

if choice == HOME:
    st.title("🔐 Cryptography Project")
    st.write("Pick an algorithm from the sidebar and try it.")
    for name, (_, description) in SECTIONS.items():
        st.markdown(f"**{name}**: {description}")
else:
    module_name = SECTIONS[choice][0]
    if module_name == "classic":
        render_classic()
        st.stop()
    if module_name == "aes":
        render_aes()
        st.stop()
    if module_name == "hill":
        render_hill()
        st.stop()
    if module_name is None:
        render_rsa()
        st.stop()
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as e:
        if e.name != module_name:
            st.error(f"Missing library: {e.name}")
        else:
            st.info(f"{module_name}.py has not been added yet.")
    else:
        if hasattr(module, "render"):
            module.render()
        else:
            st.error(f"Add a render() function to {module_name}.py")
