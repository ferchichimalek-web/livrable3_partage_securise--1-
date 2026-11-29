"""Rejoue les mêmes attaques sur une version : python tests/attaques.py vulnerable|securise"""
import sys

from outils_test import MDP, charger, deposer, post, utilisateur

version = sys.argv[1]
mod, dossier = charger(version)
resultats = []


def attaque(code, titre):
    def deco(fn):
        try:
            reussie, preuve = fn()
        except Exception as e:                       # en mode TESTING une erreur 500 remonte ici
            reussie, preuve = None, f"exception {type(e).__name__}: {e}"
        etat = {True: "RÉUSSIE", False: "BLOQUÉE", None: "ERREUR"}[reussie]
        resultats.append(etat)
        print(f"{code:4} {etat:8} {titre} | {preuve}")
        return fn
    return deco


def sql(requete):
    import sqlite3
    c = sqlite3.connect(dossier / "instance" / "app.db")
    r = c.execute(requete).fetchall()
    c.close()
    return r


alice, bob, eve = (utilisateur(mod, n) for n in ("alice", "bob", "eve"))
SECRET = b"%PDF-1.4 contrat confidentiel d'Alice"
deposer(alice, "contrat.pdf", SECRET)
fid = sql("SELECT id FROM files WHERE original_name='contrat.pdf'")[0][0]


@attaque("V1", "Cookie de session forgé avec la clé 'secret'")
def _():
    from flask import Flask
    from flask.sessions import SecureCookieSessionInterface
    faux = Flask("x"); faux.secret_key = "secret"
    cookie = SecureCookieSessionInterface().get_signing_serializer(faux).dumps(
        {"username": "alice", "version": 0})
    c = mod.app.test_client(); c.set_cookie("session", cookie)
    r = c.get("/")
    return "contrat.pdf" in r.get_data(as_text=True), f"HTTP {r.status_code}"


@attaque("V2", "Cookie lisible par JavaScript (pas de HttpOnly)")
def _():
    c = mod.app.test_client()
    r = post(c, "/login", {"username": "alice", "password": MDP})
    entete = r.headers.get("Set-Cookie", "")
    return "HttpOnly" not in entete, "HttpOnly " + ("présent" if "HttpOnly" in entete else "absent")


@attaque("V3", "Mot de passe haché sans sel")
def _():
    h = [x[0] for x in sql("SELECT password_hash FROM users WHERE username IN ('alice','bob')")]
    return h[0] == h[1], f"même mot de passe -> hachés {'identiques' if h[0] == h[1] else 'différents'}"


@attaque("V4", "Injection SQL à la connexion (alice' --)")
def _():
    c = mod.app.test_client()
    r = post(c, "/login", {"username": "alice' --", "password": "x"})
    ok = c.get("/").status_code == 200
    return ok, f"HTTP {r.status_code}, session {'ouverte' if ok else 'refusée'}"


@attaque("V5", "Fuite du message d'erreur SQL")
def _():
    r = post(mod.app.test_client(), "/login", {"username": "'", "password": "x"})
    t = r.get_data(as_text=True).lower()
    fuite = "syntax error" in t or "unrecognized token" in t
    return fuite, "erreur SQLite affichée" if fuite else "message générique"


@attaque("V6", "Force brute : 20 mots de passe d'affilée")
def _():
    c = mod.app.test_client()
    codes = [post(c, "/login", {"username": "bob", "password": f"essai{i}"}).status_code
             for i in range(20)]
    n = sum(x != 429 for x in codes)
    return n == 20, f"{n}/20 essais évalués"


@attaque("V7", "Dépôt d'un fichier HTML malveillant")
def _():
    deposer(eve, "piege.html", b"<script>alert(1)</script>")
    n = sql("SELECT COUNT(*) FROM files WHERE original_name='piege.html'")[0][0]
    return n == 1, "fichier accepté" if n else "fichier refusé"


@attaque("V8", "CSRF : partage envoyé sans jeton")
def _():
    alice.post(f"/share/{fid}", data={"username": "bob"}, headers={"Origin": "http://pirate.test"})
    n = sql(f"SELECT COUNT(*) FROM shares WHERE file_id={fid} AND username='bob'")[0][0]
    return n > 0, "partage créé" if n else "requête rejetée"


@attaque("V9", "IDOR : Eve télécharge le fichier d'Alice")
def _():
    r = eve.get(f"/download/{fid}")
    return r.data == SECRET, f"HTTP {r.status_code}"


@attaque("V10", "Eve lit le journal d'Alice")
def _():
    t = eve.get("/logs").get_data(as_text=True)
    return "contrat.pdf" in t, "contrat.pdf " + ("visible" if "contrat.pdf" in t else "invisible")


@attaque("V11", "Injection SQL dans la recherche (UNION sur users)")
def _():
    q = "zzz' UNION SELECT id,username,password_hash,'a','a','a','a','a' FROM users --"
    t = eve.get("/search", query_string={"q": q}).get_data(as_text=True)
    hashes = sql("SELECT password_hash FROM users")
    fuite = any(h[0] in t for h in hashes)
    return fuite, "hachés extraits" if fuite else "aucune donnée"


@attaque("V12", "XSS réfléchi dans la recherche")
def _():
    p = "<script>alert(1)</script>"
    t = eve.get("/search", query_string={"q": p}).get_data(as_text=True)
    # une requête SQL vide suffit : on regarde seulement la réflexion
    return p in t, "script réfléchi tel quel" if p in t else "script échappé"


@attaque("V13", "Mode debug activé au lancement")
def _():
    src = (dossier / "app.py").read_text(encoding="utf-8")
    return "debug=True" in src, "lecture du code : " + ("debug=True" if "debug=True" in src else "debug=False")


@attaque("V14", "Eve s'auto-partage le fichier d'Alice")
def _():
    post(eve, f"/share/{fid}", {"username": "eve"}, page="/certs")
    post(eve, f"/share/{fid}", {"username": "bob"}, page="/certs")
    n = sql(f"SELECT COUNT(*) FROM shares WHERE file_id={fid} AND username='eve'")[0][0]
    return n > 0, "partage créé" if n else "refusé"


@attaque("V15", "Eve consulte la vérification du fichier d'Alice")
def _():
    sql_ = f"DELETE FROM shares WHERE file_id={fid}"
    import sqlite3
    c = sqlite3.connect(dossier / "instance" / "app.db"); c.execute(sql_); c.commit(); c.close()
    r = eve.get(f"/verify/{fid}")
    vu = "contrat.pdf" in r.get_data(as_text=True)
    return vu, f"HTTP {r.status_code}"


@attaque("V16", "Nom d'utilisateur '../ca' : écrasement du certificat de la CA")
def _():
    avant = (dossier / "instance" / "ca.crt").read_bytes()
    c = utilisateur(mod, "../ca")
    apres = (dossier / "instance" / "ca.crt").read_bytes()
    return avant != apres, "ca.crt " + ("écrasé" if avant != apres else "intact")


@attaque("V17", "Cookie volé réutilisé après déconnexion")
def _():
    c = mod.app.test_client()
    post(c, "/login", {"username": "alice", "password": MDP})
    vole = c.get_cookie("session").value
    if version == "securise":
        post(c, "/logout", page="/")
    else:
        c.get("/logout")
    pirate = mod.app.test_client(); pirate.set_cookie("session", vole)
    r = pirate.get("/")
    return r.status_code == 200, f"HTTP {r.status_code}"


print(f"\nBilan {version} : " + ", ".join(f"{resultats.count(e)} {e}" for e in ("RÉUSSIE", "BLOQUÉE", "ERREUR")))
