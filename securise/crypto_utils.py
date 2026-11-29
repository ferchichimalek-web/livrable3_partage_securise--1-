"""Fonctions cryptographiques de la version sécurisée."""
import hashlib
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

# Dossier des secrets : jamais dans Git. Modifiable pour les tests.
INSTANCE = Path(os.environ.get("APP_INSTANCE", Path(__file__).parent / "instance"))


def init_dirs():
    for d in (INSTANCE, INSTANCE / "keys", INSTANCE / "certs", INSTANCE / "uploads"):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)                       # sans effet réel sous Windows


def _write_private(path, data):
    """Écrit un secret lisible par le seul propriétaire (0600)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                 | getattr(os, "O_BINARY", 0), 0o600)      # O_BINARY : nécessaire sous Windows
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def get_secret(name):
    """Secret aléatoire de 256 bits, créé au premier lancement."""
    init_dirs()
    path = INSTANCE / name
    if not path.exists():
        _write_private(path, os.urandom(32))
    return path.read_bytes()


# ---------- AES-GCM et SHA-256 ----------
def encrypt(data, aad):
    nonce = os.urandom(12)                       # 96 bits, nouveau à chaque chiffrement
    return nonce, AESGCM(get_secret("master.key")).encrypt(nonce, data, aad)


def decrypt(nonce, ciphertext, aad):
    # aad lie le chiffré à son propriétaire et à son nom de stockage
    return AESGCM(get_secret("master.key")).decrypt(nonce, ciphertext, aad)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


# ---------- Clés RSA et signature ----------
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def _key_passphrase():
    """Mot de passe des fichiers PEM, dérivé de la clé maître (HKDF)."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"chiffrement-cles-privees").derive(get_secret("master.key"))


def _save_key(path, key):
    _write_private(path, key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(_key_passphrase()),
    ))


def _load_key(path):
    return serialization.load_pem_private_key(path.read_bytes(), password=_key_passphrase())


def _key_path(username):
    return INSTANCE / "keys" / f"u_{username}.pem"


def _cert_path(username):
    return INSTANCE / "certs" / f"u_{username}.crt"


def generate_user_key(username):
    init_dirs()
    _save_key(_key_path(username), rsa.generate_private_key(public_exponent=65537, key_size=2048))


def sign(username, data):
    return _load_key(_key_path(username)).sign(data, PSS, hashes.SHA256())


def verify_signature(public_key, data, signature):
    try:
        public_key.verify(signature, data, PSS, hashes.SHA256())
        return True
    except Exception:
        return False


# ---------- Autorité de certification locale ----------
def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _usage(**actifs):
    champs = ("digital_signature", "content_commitment", "key_encipherment",
              "data_encipherment", "key_agreement", "key_cert_sign",
              "crl_sign", "encipher_only", "decipher_only")
    return x509.KeyUsage(**{c: actifs.get(c, False) for c in champs})


def init_ca():
    init_dirs()
    if (INSTANCE / "ca.key").exists():
        return
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("CA Locale"))
        .issuer_name(_name("CA Locale"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=60))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    _save_key(INSTANCE / "ca.key", key)
    (INSTANCE / "ca.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _ca_cert():
    return x509.load_pem_x509_certificate((INSTANCE / "ca.crt").read_bytes())


def issue_cert(username, days=365, expired=False):
    ca_key = _load_key(INSTANCE / "ca.key")
    ca_cert = _ca_cert()
    public_key = _load_key(_key_path(username)).public_key()
    now = datetime.now(timezone.utc)
    if expired:                                  # uniquement pour la démonstration
        debut, fin = now - timedelta(days=30), now - timedelta(days=1)
    else:
        debut, fin = now - timedelta(minutes=1), now + timedelta(days=days)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(username))
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(debut)
        .not_valid_after(fin)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_usage(digital_signature=True, content_commitment=True), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                       critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _cert_path(username).write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def get_cert(username):
    path = _cert_path(username)
    if not path.exists():
        return None
    return x509.load_pem_x509_certificate(path.read_bytes())


def check_cert(username):
    cert = get_cert(username)
    if cert is None:
        return False, "Certificat absent"
    try:
        cert.verify_directly_issued_by(_ca_cert())       # émetteur + signature de la CA
    except Exception:
        return False, "Certificat non signé par la CA"
    noms = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not noms or noms[0].value != username:
        return False, "Certificat d'un autre utilisateur"
    now = datetime.now(timezone.utc)
    if now > cert.not_valid_after_utc:
        return False, "Certificat expiré"
    if now < cert.not_valid_before_utc:
        return False, "Certificat pas encore valide"
    return True, "Certificat valide"
