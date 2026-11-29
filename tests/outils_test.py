"""Charge une des deux versions dans un dossier temporaire (aucune donnée réelle touchée)."""
import importlib
import io
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
MDP = "MotDePasse-Test-2026"


def charger(version):
    tmp = Path(tempfile.mkdtemp()) / version
    shutil.copytree(RACINE / version, tmp,
                    ignore=shutil.ignore_patterns("instance", "__pycache__"))
    os.chdir(tmp)                                   # la version vulnérable utilise des chemins relatifs
    os.environ["APP_INSTANCE"] = str(tmp / "instance")
    sys.path.insert(0, str(tmp))
    for m in ("app", "crypto_utils"):
        sys.modules.pop(m, None)
    mod = importlib.import_module("app")
    sys.path.remove(str(tmp))
    mod.init_db()
    mod.cu.init_ca()
    mod.app.config["TESTING"] = True
    return mod, tmp


def jeton(client, page):
    m = re.search(r'name="csrf_token" value="([^"]+)"', client.get(page).get_data(as_text=True))
    return m.group(1) if m else ""


def post(client, url, data=None, page=None, **kw):
    """POST d'un utilisateur légitime (ajoute le jeton CSRF s'il existe)."""
    data = dict(data or {})
    data["csrf_token"] = jeton(client, page or ("/" if url.startswith("/share") else url))
    return client.post(url, data=data, **kw)


def utilisateur(mod, nom):
    c = mod.app.test_client()
    post(c, "/register", {"username": nom, "password": MDP})
    post(c, "/login", {"username": nom, "password": MDP})
    post(c, "/certs", {})
    return c


def deposer(client, nom, contenu):
    return post(client, "/upload", {"file": (io.BytesIO(contenu), nom), "description": "test"},
                content_type="multipart/form-data")
