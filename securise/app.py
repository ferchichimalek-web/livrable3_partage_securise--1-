"""Partage sécurisé de fichiers - version sécurisée (livrable 3)."""
import hmac
import io
import os
import re
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timedelta
from functools import wraps

from cryptography.exceptions import InvalidTag
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

import crypto_utils as cu

app = Flask(__name__)
app.config.update(
    SECRET_KEY=cu.get_secret("session.key"),            # F1 : clé aléatoire, hors du code
    SESSION_COOKIE_HTTPONLY=True,                       # F2 : invisible pour JavaScript
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("APP_HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,                 # F7 : 5 Mo maximum
)
DB = cu.INSTANCE / "app.db"

USERNAME_RE = re.compile(r"[a-z0-9_]{3,30}")
MIN_PASSWORD = 10
MAX_ECHECS, FENETRE = 5, 300                            # 5 échecs par 5 minutes
# Haché factice : même temps de calcul que l'utilisateur existe ou non
DUMMY_HASH = generate_password_hash("mot-de-passe-factice")

# Extensions autorisées et signature ("magic bytes") attendue
TYPES = {
    "pdf": (b"%PDF-",), "png": (b"\x89PNG\r\n\x1a\n",),
    "jpg": (b"\xff\xd8\xff",), "jpeg": (b"\xff\xd8\xff",),
    "docx": (b"PK\x03\x04",), "txt": (),
}


# =========================================================
# BASE DE DONNÉES
# =========================================================
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    cu.init_dirs()
    conn = sqlite3.connect(DB)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
        session_version INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS files(
        id INTEGER PRIMARY KEY, owner TEXT NOT NULL, original_name TEXT NOT NULL,
        stored_name TEXT NOT NULL, nonce BLOB NOT NULL, sha256 TEXT NOT NULL,
        signature BLOB NOT NULL, description TEXT);
    CREATE TABLE IF NOT EXISTS shares(
        file_id INTEGER NOT NULL REFERENCES files(id), username TEXT NOT NULL,
        UNIQUE(file_id, username));
    CREATE TABLE IF NOT EXISTS logs(
        id INTEGER PRIMARY KEY, date TEXT, username TEXT, action TEXT, detail TEXT);
    CREATE TABLE IF NOT EXISTS attempts(username TEXT, ip TEXT, ts REAL);
    """)
    conn.commit()
    conn.close()


def log(action, detail=""):
    detail = "".join(c if c.isprintable() else " " for c in detail)[:200]
    db().execute(
        "INSERT INTO logs(date, username, action, detail) VALUES(?,?,?,?)",
        (datetime.now().isoformat(timespec="seconds"), session.get("username", "-"), action, detail),
    )
    db().commit()


# =========================================================
# PROTECTIONS TRANSVERSALES
# =========================================================
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_protect():                                     # F8 : jeton exigé sur tout POST
    if request.method == "POST":
        attendu = session.get("csrf", "")
        recu = request.form.get("csrf_token", "")
        if not attendu or not hmac.compare_digest(attendu.encode(), recu.encode()):
            abort(400, "Jeton CSRF absent ou invalide")


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def current_user():
    """Utilisateur de la session, seulement si la session n'a pas été révoquée."""
    if "username" not in session:
        return None
    user = db().execute("SELECT * FROM users WHERE username=?", (session["username"],)).fetchone()
    if user is None or user["session_version"] != session.get("version"):
        session.clear()
        return None
    return user


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        g.user = current_user()
        if g.user is None:
            return redirect("/login")
        return f(*args, **kwargs)
    return wrapper


# =========================================================
# CONTRÔLE D'ACCÈS
# =========================================================
def get_file(fid, owner_only=False):
    """Retourne le fichier si l'utilisateur y a droit, sinon 404."""
    user = g.user["username"]
    row = db().execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
    autorise = row is not None and (
        row["owner"] == user
        or (not owner_only and db().execute(
            "SELECT 1 FROM shares WHERE file_id=? AND username=?", (fid, user)).fetchone())
    )
    if not autorise:
        log("ACCES_REFUSE", f"fichier {fid}")
        abort(404)          # 404 : on ne révèle pas si le fichier existe
    return row


def aad(owner, stored_name):
    return f"{owner}|{stored_name}".encode()


def read_plaintext(row):
    """Déchiffre un fichier. None s'il est absent ou a été modifié."""
    try:
        ciphertext = (cu.INSTANCE / "uploads" / row["stored_name"]).read_bytes()
        return cu.decrypt(row["nonce"], ciphertext, aad(row["owner"], row["stored_name"]))
    except (OSError, InvalidTag):
        return None


# =========================================================
# AUTHENTIFICATION
# =========================================================
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        # Liste blanche : le nom sert dans des chemins de fichiers
        if not USERNAME_RE.fullmatch(username):
            return render_template("register.html", error="Nom : 3 à 30 caractères (a-z, 0-9, _)")
        if not MIN_PASSWORD <= len(password) <= 128:
            return render_template("register.html", error="Mot de passe : 10 à 128 caractères")
        try:                                            # F3 : scrypt avec sel aléatoire
            db().execute("INSERT INTO users(username, password_hash) VALUES(?,?)",
                         (username, generate_password_hash(password, method="scrypt")))
            db().commit()
        except sqlite3.IntegrityError:
            return render_template("register.html", error="Nom d'utilisateur déjà pris")
        cu.generate_user_key(username)
        cu.issue_cert(username)
        log("REGISTER", username)
        flash("Compte créé, vous pouvez vous connecter.")
        return redirect("/login")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()[:30]
        password = request.form.get("password", "")[:128]
        ip, now = request.remote_addr or "-", time.time()

        db().execute("DELETE FROM attempts WHERE ts < ?", (now - FENETRE,))
        echecs = db().execute("SELECT COUNT(*) FROM attempts WHERE username=? AND ip=?",
                              (username, ip)).fetchone()[0]
        db().commit()
        if echecs >= MAX_ECHECS:                        # F6 : limite de tentatives
            log("LOGIN_BLOQUE", username)
            return render_template("login.html",
                                   error="Trop de tentatives. Réessayez dans 5 minutes."), 429

        # F4 : requête paramétrée
        user = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        ok = check_password_hash(user["password_hash"] if user else DUMMY_HASH, password)
        if user and ok:
            session.clear()                             # contre la fixation de session
            session.permanent = True
            session["username"] = user["username"]
            session["version"] = user["session_version"]
            db().execute("DELETE FROM attempts WHERE username=? AND ip=?", (username, ip))
            db().commit()
            log("LOGIN")
            return redirect("/")
        db().execute("INSERT INTO attempts VALUES(?,?,?)", (username, ip, now))
        db().commit()
        log("LOGIN_ECHEC", username)
        # F5 : message générique, aucun détail technique
        return render_template("login.html", error="Identifiants incorrects")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    # Invalide aussi une copie volée du cookie
    db().execute("UPDATE users SET session_version = session_version + 1 WHERE id=?",
                 (g.user["id"],))
    db().commit()
    log("LOGOUT")
    session.clear()
    return redirect("/login")


# =========================================================
# FICHIERS
# =========================================================
@app.route("/")
@login_required
def index():
    user = g.user["username"]
    mine = db().execute("SELECT * FROM files WHERE owner=?", (user,)).fetchall()
    shared = db().execute(
        "SELECT f.* FROM files f JOIN shares s ON s.file_id = f.id WHERE s.username=?", (user,)
    ).fetchall()
    return render_template("index.html", mine=mine, shared=shared)


def check_upload(filename, data):
    """Retourne (nom nettoyé, message d'erreur)."""
    stem, point, ext = (filename or "").rpartition(".")
    ext = ext.lower() if point else ""
    name = f"{secure_filename(stem) or 'document'}.{ext}"
    if ext not in TYPES:
        return name, "Type de fichier non autorisé (pdf, png, jpg, docx, txt)"
    if not data:
        return name, "Fichier vide"
    if ext == "txt":
        try:
            if "\x00" in data.decode("utf-8"):
                raise ValueError
        except ValueError:
            return name, "Le fichier .txt n'est pas un texte UTF-8"
    elif not data.startswith(TYPES[ext]):
        return name, "Le contenu ne correspond pas à l'extension"
    return name, None


@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        f = request.files.get("file")
        if f is None:
            return render_template("upload.html", error="Aucun fichier"), 400
        data = f.read()
        name, erreur = check_upload(f.filename, data)   # F7 : liste blanche + contenu
        if erreur:
            log("UPLOAD_REFUSE", f.filename or "")
            return render_template("upload.html", error=erreur), 400
        owner = g.user["username"]
        stored_name = uuid.uuid4().hex
        nonce, ciphertext = cu.encrypt(data, aad(owner, stored_name))
        (cu.INSTANCE / "uploads" / stored_name).write_bytes(ciphertext)
        db().execute(
            "INSERT INTO files(owner, original_name, stored_name, nonce, sha256, signature, description)"
            " VALUES(?,?,?,?,?,?,?)",
            (owner, name, stored_name, nonce, cu.sha256_hex(data), cu.sign(owner, data),
             request.form.get("description", "")[:500]),
        )
        db().commit()
        log("UPLOAD", name)
        return redirect("/")
    return render_template("upload.html")


@app.errorhandler(413)
def too_large(error):
    return "Fichier trop volumineux (5 Mo maximum)", 413


@app.route("/share/<int:fid>", methods=["POST"])
@login_required
def share(fid):
    get_file(fid, owner_only=True)                      # F14 : seul le propriétaire partage
    target = request.form.get("username", "").strip().lower()
    existe = db().execute("SELECT 1 FROM users WHERE username=?", (target,)).fetchone()
    if not existe or target == g.user["username"]:
        flash("Destinataire invalide.")
        return redirect("/")
    db().execute("INSERT OR IGNORE INTO shares(file_id, username) VALUES(?,?)", (fid, target))
    db().commit()
    log("SHARE", f"fichier {fid} -> {target}")
    flash("Fichier partagé.")
    return redirect("/")


@app.route("/download/<int:fid>")
@login_required
def download(fid):
    row = get_file(fid)                                 # F9 : contrôle des droits
    data = read_plaintext(row)
    if data is None:
        log("INTEGRITE_ECHEC", row["original_name"])
        return "Fichier corrompu ou modifié", 400
    log("DOWNLOAD", row["original_name"])
    return send_file(io.BytesIO(data), download_name=row["original_name"], as_attachment=True,
                     mimetype="application/octet-stream")


# =========================================================
# VÉRIFICATION
# =========================================================
@app.route("/verify/<int:fid>")
@login_required
def verify(fid):
    row = get_file(fid)                                 # F15 : contrôle des droits
    data = read_plaintext(row)
    r = {"name": row["original_name"], "owner": row["owner"]}
    r["gcm"] = data is not None
    r["hash"] = data is not None and cu.sha256_hex(data) == row["sha256"]
    r["cert_ok"], r["cert_msg"] = cu.check_cert(row["owner"])
    cert = cu.get_cert(row["owner"])
    r["sig"] = bool(data is not None and cert is not None
                    and cu.verify_signature(cert.public_key(), data, row["signature"]))
    r["ok"] = all((r["gcm"], r["hash"], r["sig"], r["cert_ok"]))
    log("VERIFY", f"{row['original_name']} gcm={r['gcm']} sig={r['sig']} cert={r['cert_msg']}")
    return render_template("verify.html", r=r)


# =========================================================
# CERTIFICATS, JOURNAL, RECHERCHE
# =========================================================
@app.route("/certs", methods=["GET", "POST"])
@login_required
def certs():
    user = g.user["username"]
    if request.method == "POST":
        cu.issue_cert(user, expired=("expired" in request.form))
        log("CERT", user)
    ok, msg = cu.check_cert(user)
    return render_template("certs.html", ok=ok, msg=msg)


@app.route("/logs")
@login_required
def logs():                                             # F10 : admin = tout, sinon ses lignes
    if g.user["role"] == "admin":
        rows = db().execute("SELECT * FROM logs ORDER BY id DESC").fetchall()
    else:
        rows = db().execute("SELECT * FROM logs WHERE username=? ORDER BY id DESC",
                            (g.user["username"],)).fetchall()
    return render_template("logs.html", rows=rows)


@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "")[:100]
    motif = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    user = g.user["username"]
    rows = db().execute(                                # F11 : paramétrée et limitée aux droits
        "SELECT * FROM files WHERE original_name LIKE ? ESCAPE '\\' AND (owner=? OR id IN "
        "(SELECT file_id FROM shares WHERE username=?))",
        (f"%{motif}%", user, user),
    ).fetchall()
    return render_template("search.html", rows=rows, q=q)   # F12 : échappement Jinja


@app.cli.command("init")
def init_command():
    init_db()
    cu.init_ca()


if __name__ == "__main__":
    init_db()
    cu.init_ca()
    app.run(host="127.0.0.1", port=5000, debug=False)   # F13 : pas de mode debug
