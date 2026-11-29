"""Exporte les éléments à vérifier avec OpenSSL.
Usage : python outils/exporter_signature.py <id_fichier> <dossier_sortie>
Attention : le dossier contient le document EN CLAIR, à supprimer après la démonstration.
"""
import sqlite3
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import crypto_utils as cu

fid, out = int(sys.argv[1]), Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
conn = sqlite3.connect(cu.INSTANCE / "app.db")
conn.row_factory = sqlite3.Row
row = conn.execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
chiffre = (cu.INSTANCE / "uploads" / row["stored_name"]).read_bytes()
clair = cu.decrypt(row["nonce"], chiffre, f"{row['owner']}|{row['stored_name']}".encode())
(out / "document.bin").write_bytes(clair)
(out / "signature.bin").write_bytes(row["signature"])
(out / "ca.crt").write_bytes((cu.INSTANCE / "ca.crt").read_bytes())
cert = cu.get_cert(row["owner"])
(out / "signataire.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
print("Export dans", out)
