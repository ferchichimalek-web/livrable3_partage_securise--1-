"""Tests fonctionnels et de non-régression de la version sécurisée : pytest tests"""
import sqlite3

import pytest

from outils_test import MDP, charger, deposer, post, utilisateur

PDF = b"%PDF-1.4 contrat"


@pytest.fixture(scope="module")
def env():
    mod, dossier = charger("securise")
    alice, bob, eve = (utilisateur(mod, n) for n in ("alice", "bob", "eve"))
    deposer(alice, "contrat.pdf", PDF)
    post(alice, "/share/1", {"username": "bob"})
    return mod, dossier, alice, bob, eve


def page(client, url):
    return client.get(url).get_data(as_text=True)


def test_alice_et_bob_lisent_eve_non(env):
    _, _, alice, bob, eve = env
    assert alice.get("/download/1").data == PDF
    assert bob.get("/download/1").data == PDF
    assert eve.get("/download/1").status_code == 404


def test_verification_complete(env):
    assert "Document authentique et intact" in page(env[3], "/verify/1")


def test_fichier_jamais_en_clair(env):
    for f in (env[1] / "instance" / "uploads").iterdir():
        assert PDF not in f.read_bytes()


def test_cles_privees_chiffrees(env):
    for f in (env[1] / "instance" / "keys").iterdir():
        assert b"ENCRYPTED PRIVATE KEY" in f.read_bytes()
    assert b"ENCRYPTED PRIVATE KEY" in (env[1] / "instance" / "ca.key").read_bytes()


def test_certificat_expire_detecte(env):
    _, _, alice, bob, _ = env
    post(alice, "/certs", {"expired": "1"})
    t = page(bob, "/verify/1")
    assert "Certificat expir" in t and "non fiable" in t
    post(alice, "/certs", {})
    assert "Document authentique" in page(bob, "/verify/1")


def test_certificat_d_un_autre_detecte(env):
    mod, dossier = env[0], env[1]
    certs = dossier / "instance" / "certs"
    original = (certs / "u_alice.crt").read_bytes()
    (certs / "u_alice.crt").write_bytes((certs / "u_eve.crt").read_bytes())
    try:
        assert mod.cu.check_cert("alice") == (False, "Certificat d'un autre utilisateur")
    finally:
        (certs / "u_alice.crt").write_bytes(original)


def test_signature_invalide_detectee(env):
    dossier, bob = env[1], env[3]
    c = sqlite3.connect(dossier / "instance" / "app.db")
    sig = c.execute("SELECT signature FROM files WHERE id=1").fetchone()[0]
    c.execute("UPDATE files SET signature=? WHERE id=1", (bytes(len(sig)),)); c.commit()
    try:
        assert "Signature RSA-PSS valide : NON" in page(bob, "/verify/1")
    finally:
        c.execute("UPDATE files SET signature=? WHERE id=1", (sig,)); c.commit(); c.close()


def test_fichier_modifie_detecte(env):
    dossier, bob = env[1], env[3]
    f = next((dossier / "instance" / "uploads").iterdir())
    original = f.read_bytes()
    f.write_bytes(bytes([original[0] ^ 1]) + original[1:])
    try:
        assert bob.get("/download/1").status_code == 400
        assert "non fiable" in page(bob, "/verify/1")
    finally:
        f.write_bytes(original)


@pytest.mark.parametrize("nom,contenu", [
    ("a.exe", b"MZ"), ("faux.pdf", b"<script>"), ("vide.txt", b""), ("bin.txt", b"\x00\x01")])
def test_depots_refuses(env, nom, contenu):
    assert deposer(env[2], nom, contenu).status_code == 400


def test_fichier_trop_gros(env):
    assert deposer(env[2], "gros.pdf", PDF + b"0" * (6 * 1024 * 1024)).status_code == 413


def test_fichier_inexistant(env):
    assert env[2].get("/download/999").status_code == 404
    assert env[2].get("/verify/999").status_code == 404


def test_entetes_de_securite(env):
    h = env[2].get("/").headers
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff"


def test_blocage_apres_5_echecs(env):
    c = env[0].app.test_client()
    codes = [post(c, "/login", {"username": "eve", "password": "faux"}).status_code for _ in range(6)]
    assert codes == [200] * 5 + [429]
    assert post(c, "/login", {"username": "eve", "password": MDP}).status_code == 429


def test_journal(env):
    t = page(env[2], "/logs")
    for action in ("UPLOAD", "SHARE", "DOWNLOAD"):
        assert action in t
