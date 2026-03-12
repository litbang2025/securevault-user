import streamlit as st
import json
import base64

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2

ITER = 200000


# =========================
# KEY DERIVATION
# =========================

def derive_key(password, salt):

    return PBKDF2(password, salt, dkLen=32, count=ITER)


# =========================
# DECRYPT FUNCTION
# =========================

def decrypt(blob, password):

    blob = json.loads(blob.decode())

    salt = base64.b64decode(blob["salt"])

    key = derive_key(password.encode(), salt)

    nonce = base64.b64decode(blob["nonce"])

    tag = base64.b64decode(blob["tag"])

    ciphertext = base64.b64decode(blob["ciphertext"])

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    return cipher.decrypt_and_verify(ciphertext, tag)


# =========================
# MOBILE UI STYLE
# =========================

st.set_page_config(
    page_title="SecureVault Unlock",
    layout="centered"
)

st.markdown("""
<style>

body{
background:#f8fafc;
}

.card{
background:white;
padding:30px;
border-radius:20px;
box-shadow:0 10px 40px rgba(0,0,0,0.15);
}

button{
height:55px;
width:100%;
font-size:18px;
border-radius:12px;
}

</style>
""", unsafe_allow_html=True)


# =========================
# UI
# =========================

st.title("🔓 Secure File Unlock")

st.markdown('<div class="card">', unsafe_allow_html=True)

file = st.file_uploader("Upload Encrypted File (.enc)")

password = st.text_input("Password", type="password")

if st.button("Unlock File") and file and password:

    try:

        data = decrypt(file.read(), password)

        st.success("✅ File unlocked successfully")

        st.download_button(

            "Download File",

            data,

            file_name=file.name.replace(".enc","")

        )

    except:

        st.error("❌ Invalid password or corrupted file")

st.markdown("</div>", unsafe_allow_html=True)