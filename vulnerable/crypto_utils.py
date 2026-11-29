import os
import hashlib
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

for d in ("instance", "instance/keys", "instance/certs", "instance/uploads"):
    os.makedirs(d, exist_ok=True)


# ---------- AES-GCM et SHA-256 ----------
def get_master_key():
    path = "instance/master.key"
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(AESGCM.generate_key(bit_length=256))
    with open(path, "rb") as f:
        return f.read()


def encrypt(data):
    nonce = os.urandom(12)
    return nonce, AESGCM(get_master_key()).encrypt(nonce, data, None)


def decrypt(nonce, ciphertext):
    return AESGCM(get_master_key()).decrypt(nonce, ciphertext, None)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


# ---------- RSA et signature ----------
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def generate_user_key(username):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with open(f"instance/keys/{username}.pem", "wb") as f:
        f.write(pem)


def load_private_key(username):
    with open(f"instance/keys/{username}.pem", "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def sign(username, data):
    return load_private_key(username).sign(data, PSS, hashes.SHA256())


def verify_signature(public_key, data, signature):
    try:
        public_key.verify(signature, data, PSS, hashes.SHA256())
        return True
    except Exception:
        return False


# ---------- Autorité de certification ----------
def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def init_ca():
    if os.path.exists("instance/ca.key"):
        return
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("CA Locale"))
        .issuer_name(_name("CA Locale"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    with open("instance/ca.key", "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
    with open("instance/ca.crt", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def issue_cert(username, days=365, expired=False):
    with open("instance/ca.key", "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)
    with open("instance/ca.crt", "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    user_public_key = load_private_key(username).public_key()
    now = datetime.now(timezone.utc)
    if expired:
        not_before, not_after = now - timedelta(days=30), now - timedelta(days=1)
    else:
        not_before, not_after = now, now + timedelta(days=days)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(username))
        .issuer_name(ca_cert.subject)
        .public_key(user_public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .sign(ca_key, hashes.SHA256())
    )
    with open(f"instance/certs/{username}.crt", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def get_cert(username):
    path = f"instance/certs/{username}.crt"
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())


def check_cert(username):
    cert = get_cert(username)
    if cert is None:
        return False, "Certificat absent"
    with open("instance/ca.crt", "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except Exception:
        return False, "Certificat non signé par la CA"
    now = datetime.now(timezone.utc)
    if now > cert.not_valid_after_utc:
        return False, "Certificat expiré"
    if now < cert.not_valid_before_utc:
        return False, "Certificat pas encore valide"
    return True, "Certificat valide"