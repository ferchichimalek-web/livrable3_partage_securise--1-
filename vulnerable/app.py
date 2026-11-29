import io
import sqlite3
import uuid
from datetime import datetime
from functools import wraps

from flask import Flask, request, session, redirect, render_template, send_file, g
from cryptography.exceptions import InvalidTag

import crypto_utils as cu

app = Flask(__name__)
app.config["SECRET_KEY"] = "secret"               # VULN 1 : clé de session faible, écrite en dur
app.config["SESSION_COOKIE_HTTPONLY"] = False     # VULN 2 : cookie lisible par JavaScript
DB = "instance/app.db"


# =========================================================
# BASE DE DONNÉES
# =========================================================
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE,
        password_hash TEXT, role TEXT DEFAULT 'user');
    CREATE TABLE IF NOT EXISTS files(
        id INTEGER PRIMARY KEY, owner TEXT, original_name TEXT,
        stored_name TEXT, nonce BLOB, sha256 TEXT, signature BLOB, description TEXT);
    CREATE TABLE IF NOT EXISTS shares(file_id INTEGER, username TEXT);
    CREATE TABLE IF NOT EXISTS logs(
        id INTEGER PRIMARY KEY, date TEXT, username TEXT, action TEXT, detail TEXT);
    """)
    conn.commit()
    conn.close()


def log(action, detail=""):
    db().execute(
        "INSERT INTO logs(date, username, action, detail) VALUES(?,?,?,?)",
        (datetime.now().isoformat(timespec="seconds"), session.get("username", "-"), action, detail),
    )
    db().commit()


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            return redirect("/login")
        return f(*args, **kwargs)
    return wrapper


# =========================================================
# AUTHENTIFICATION
# =========================================================
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        pwd_hash = cu.sha256_hex(password.encode())      # VULN 3 : SHA-256 sans sel
        try:
            db().execute("INSERT INTO users(username, password_hash) VALUES(?,?)", (username, pwd_hash))
            db().commit()
        except sqlite3.IntegrityError:
            return render_template("register.html", error="Nom d'utilisateur déjà pris")
        cu.generate_user_key(username)
        log("REGISTER", username)
        return redirect("/login")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        pwd_hash = cu.sha256_hex(password.encode())
        query = f"SELECT * FROM users WHERE username='{username}' AND password_hash='{pwd_hash}'"  # VULN 4 : injection SQL
        try:
            user = db().execute(query).fetchone()
        except Exception as e:
            return render_template("login.html", error=str(e))  # VULN 5 : fuite du message d'erreur SQL
        if user:                                                # VULN 6 : aucune limite de tentatives
            session["username"] = user["username"]
            log("LOGIN")
            return redirect("/")
        return render_template("login.html", error="Identifiants incorrects")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


# =========================================================
# FICHIERS : liste, dépôt, partage, téléchargement
# =========================================================
@app.route("/")
@login_required
def index():
    user = session["username"]
    mine = db().execute("SELECT * FROM files WHERE owner=?", (user,)).fetchall()
    shared = db().execute(
        "SELECT f.* FROM files f JOIN shares s ON s.file_id = f.id WHERE s.username=?", (user,)
    ).fetchall()
    return render_template("index.html", mine=mine, shared=shared)


@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        f = request.files["file"]                        # VULN 7 : aucun contrôle du type ni de la taille
        data = f.read()
        nonce, ciphertext = cu.encrypt(data)             # chiffrement AES-GCM
        stored_name = uuid.uuid4().hex
        with open(f"instance/uploads/{stored_name}", "wb") as out:
            out.write(ciphertext)                        # jamais de fichier en clair sur le disque
        signature = cu.sign(session["username"], data)   # signature RSA du contenu
        db().execute(
            "INSERT INTO files(owner, original_name, stored_name, nonce, sha256, signature, description)"
            " VALUES(?,?,?,?,?,?,?)",
            (session["username"], f.filename, stored_name, nonce,
             cu.sha256_hex(data), signature, request.form.get("description", "")),
        )
        db().commit()
        log("UPLOAD", f.filename)
        return redirect("/")
    return render_template("upload.html")


@app.route("/share/<int:fid>", methods=["POST"])         # VULN 8 : pas de jeton CSRF
@login_required
def share(fid):
    target = request.form["username"]
    db().execute("INSERT INTO shares(file_id, username) VALUES(?,?)", (fid, target))
    db().commit()
    log("SHARE", f"fichier {fid} -> {target}")
    return redirect("/")


@app.route("/download/<int:fid>")
@login_required
def download(fid):                                       # VULN 9 : IDOR, aucun contrôle des droits
    row = db().execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
    with open(f"instance/uploads/{row['stored_name']}", "rb") as f:
        ciphertext = f.read()
    try:
        data = cu.decrypt(row["nonce"], ciphertext)
    except InvalidTag:
        return "Fichier corrompu ou modifié", 400
    log("DOWNLOAD", row["original_name"])
    return send_file(io.BytesIO(data), download_name=row["original_name"], as_attachment=True)


# =========================================================
# VÉRIFICATION : intégrité, signature, certificat
# =========================================================
@app.route("/verify/<int:fid>")
@login_required
def verify(fid):
    row = db().execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
    with open(f"instance/uploads/{row['stored_name']}", "rb") as f:
        ciphertext = f.read()

    r = {"name": row["original_name"], "owner": row["owner"]}
    try:
        data = cu.decrypt(row["nonce"], ciphertext)
        r["gcm"] = True                                           # le chiffré n'a pas été modifié
        r["hash"] = cu.sha256_hex(data) == row["sha256"]          # l'empreinte correspond
    except InvalidTag:
        data = None
        r["gcm"] = False
        r["hash"] = False

    r["cert_ok"], r["cert_msg"] = cu.check_cert(row["owner"])
    cert = cu.get_cert(row["owner"])
    r["sig"] = bool(
        data is not None and cert is not None
        and cu.verify_signature(cert.public_key(), data, row["signature"])
    )
    log("VERIFY", f"{row['original_name']} gcm={r['gcm']} sig={r['sig']} cert={r['cert_msg']}")
    return render_template("verify.html", r=r)


# =========================================================
# CERTIFICATS, JOURNAL, RECHERCHE
# =========================================================
@app.route("/certs", methods=["GET", "POST"])
@login_required
def certs():
    user = session["username"]
    if request.method == "POST":
        cu.issue_cert(user, expired=("expired" in request.form))
        log("CERT", user)
    ok, msg = cu.check_cert(user)
    return render_template("certs.html", ok=ok, msg=msg)


@app.route("/logs")
@login_required                                          # VULN 10 : tout utilisateur voit tout le journal
def logs():
    rows = db().execute("SELECT * FROM logs ORDER BY id DESC").fetchall()
    return render_template("logs.html", rows=rows)


@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "")
    rows = db().execute(
        f"SELECT * FROM files WHERE original_name LIKE '%{q}%'"   # VULN 11 : injection SQL
    ).fetchall()
    return render_template("search.html", rows=rows, q=q)         # VULN 12 : XSS réfléchi (q|safe)


if __name__ == "__main__":
    init_db()
    cu.init_ca()
    app.run(debug=True)                                  # VULN 13 : mode debug activé