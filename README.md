# Partage sécurisé de fichiers

Application Flask / SQLite / cryptography, entièrement locale.

| Dossier | Contenu |
|---|---|
| `vulnerable/` | version volontairement vulnérable (démonstration des attaques, en local uniquement) |
| `securise/` | version corrigée |
| `tests/` | attaques rejouées, tests fonctionnels, résultats, rapports OWASP ZAP (JSON) |

## Installation
    python -m venv .venv
    source .venv/bin/activate          # Windows : .venv\Scripts\activate
    pip install -r requirements.txt

## Lancement (depuis le dossier de la version)
    cd securise
    python app.py                      # http://127.0.0.1:5000

La version sécurisée utilise un nouveau format de données : elle démarre avec un dossier
`instance/` vide. Ne pas y copier celui de la version vulnérable.

Compte administrateur (voit tout le journal) : créer le compte dans l'application, puis
`python outils/creer_admin.py alice`.

## Tests (depuis la racine)
    python tests/attaques.py vulnerable
    python tests/attaques.py securise
    python -m pytest tests

Les tests travaillent sur une copie temporaire : vos données ne sont pas modifiées.

## Démonstration (soutenance)
1. Créer `alice`, `bob`, `eve` (mot de passe de 10 caractères minimum).
2. Alice dépose un PDF et le partage avec `bob`.
3. Bob télécharge puis vérifie : tout est valide.
4. Eve ouvre `/download/1` : erreur 404.
5. Modifier un octet du fichier dans `securise/instance/uploads/` : Bob voit "non fiable".
6. Alice émet un certificat expiré : Bob voit "Certificat expiré".

## Vérification avec OpenSSL
    cd securise
    python outils/exporter_signature.py 1 export
    cd export
    openssl verify -CAfile ca.crt signataire.crt
    openssl x509 -in signataire.crt -noout -subject -issuer -dates
    openssl x509 -in signataire.crt -pubkey -noout > pub.pem
    openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -verify pub.pem -signature signature.bin document.bin

Supprimer ensuite `export/` : il contient le document en clair.

## Où lire le code pour la soutenance
- Chiffrement : `crypto_utils.encrypt` / `decrypt`, `app.upload`
- Signature : `crypto_utils.sign` / `verify_signature`
- Certificats : `crypto_utils.init_ca`, `issue_cert`, `check_cert`
- Droits : `app.get_file` ; CSRF : `app.csrf_protect` ; sessions : `app.login`, `app.logout`

## Git
Ne jamais ajouter `instance/` ni de clé privée (voir `.gitignore`).
