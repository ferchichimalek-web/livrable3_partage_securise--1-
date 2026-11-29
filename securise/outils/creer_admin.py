"""Donne le rôle admin à un compte existant : python outils/creer_admin.py alice"""
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import crypto_utils as cu

conn = sqlite3.connect(cu.INSTANCE / "app.db")
n = conn.execute("UPDATE users SET role='admin' WHERE username=?", (sys.argv[1],)).rowcount
conn.commit()
print("OK" if n else "Utilisateur introuvable")
