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
# PAGE CONFIG
# =========================

st.set_page_config(
    page_title="SecureVault Unlock",
    page_icon="🔐",
    layout="centered"
)


# =========================
# STYLE
# =========================

st.markdown("""
<style>

body{
background:#f1f5f9;
}

.title{
font-size:34px;
font-weight:700;
text-align:center;
color:#0f172a;
}

.subtitle{
text-align:center;
color:#475569;
margin-bottom:30px;
}

.card{
background:white;
padding:35px;
border-radius:20px;
box-shadow:0 15px 40px rgba(0,0,0,0.12);
}

.footer{
text-align:center;
color:#94a3b8;
font-size:13px;
margin-top:40px;
}

.security{
background:#f8fafc;
padding:15px;
border-radius:10px;
margin-top:20px;
font-size:14px;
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
# HEADER
# =========================

st.markdown('<div class="title">🔐 SecureVault Unlock</div>', unsafe_allow_html=True)

st.markdown(
    '<div class="subtitle">Secure File Decryption Tool</div>',
    unsafe_allow_html=True
)

st.info(
"""
Use this tool to open encrypted files provided through the **SecureVault Document Protection Service**.
"""
)


# =========================
# MAIN CARD
# =========================

st.markdown('<div class="card">', unsafe_allow_html=True)

st.subheader("Upload Encrypted File")

file = st.file_uploader(
    "Select encrypted file (.enc)",
    type=["enc"]
)

password = st.text_input(
    "Enter Password",
    type="password"
)

if st.button("🔓 Unlock File"):

    if not file or not password:
        st.warning("Please upload file and enter password")

    else:
        try:

            data = decrypt(file.read(), password)

            st.success("File decrypted successfully")

            st.download_button(
                "Download Original File",
                data,
                file_name=file.name.replace(".enc","")
            )

        except:
            st.error("Invalid password or corrupted file")


# =========================
# SECURITY NOTE
# =========================

st.markdown(
"""
<div class="security">

🔒 <b>Security Notice</b>

This file is protected using strong encryption.  
Only users with the correct password can access the file.

If you lose the password, the file cannot be recovered.

</div>
""",
unsafe_allow_html=True
)

st.markdown('</div>', unsafe_allow_html=True)


# =========================
# FOOTER
# =========================

st.markdown(
"""
<div class="footer">

SecureVault Encryption System  
Developed by <b>dapur.lab development</b>  
Authorized Engineer : Abu Asy

</div>
""",
unsafe_allow_html=True
)
