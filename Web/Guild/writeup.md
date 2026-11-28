# Writeup — Guild

**Catégorie :** web — SSTI (Server-Side Template Injection)
**Cible :** instance Flask locale, `http://127.0.0.1:1337` (`main.py` → `host=0.0.0.0, port=1337`). Aucune URL d'instance HackTheBox en ligne n'apparaît dans le transcript : le challenge a été analysé et testé **en local**.
**Flag :** `HTB{f4k3_fl4g_f0r_t35t1ng}` — **placeholder local non capturé**. C'est le contenu brut de `flag.txt` fourni avec les sources, pas un vrai flag d'instance. Aucune RCE finale n'a été exécutée contre une cible réelle dans ce travail.

> Note d'honnêteté : le brief parlait de « Django », mais le code source est en réalité **Flask + Jinja2** (`from flask import ... render_template_string`). Le reste du writeup décrit l'application telle qu'elle est.

---

## Résumé

« Guild » est une application Flask (thème médiéval « Guild / Guild-Master ») qui gère inscription, vérification de profil par upload d'image, et partage de profil public. Le cœur du challenge est une **SSTI Jinja2** dans la fonction de partage de profil (`/user/<link>`), protégée par un **filtre blacklist** (`checkInput`). Le filtre casse la RCE directe par dunders, mais la classe ORM `User` est injectée dans le contexte du template, ce qui permet une **fuite d'information** (email de l'admin). Cette fuite alimente une **chaîne de prise de contrôle du compte admin** (reset de mot de passe sans authentification), puis une **seconde SSTI non filtrée** (via le champ EXIF `Artist` d'une image) réservée à l'admin, menant à la RCE et à la lecture du flag.

Travail effectué via navigateur (Claude in Chrome) + un banc d'essai Flask isolé (`/home/felix/ssti-lab/harness.py`) pour valider les payloads contre une copie exacte de la blacklist.

---

## Reconnaissance

Structure du projet (`/home/felix/Downloads/guild`) :

```
main.py                     # app.run(host=0.0.0.0, port=1337, debug=False)
flag.txt                    # HTB{f4k3_fl4g_f0r_t35t1ng}  (placeholder)
requirements.txt            # flask, flask-sqlalchemy, flask-login, Pillow
website/
  __init__.py               # create_app(), SECRET_KEY aléatoire, SQLite
  views.py                  # <-- toute la logique vulnérable
  auth.py                   # login / signup
  models.py                 # User, Verification, Validlinks
  templates/ ...            # dont newtemplate/shareprofile.html
  uploads/ , static/
```

Modèles (`models.py`) : `User(email, username, password)`, `Verification(verified, doc, bio, user_id)`, `Validlinks(email, validlink)`.

Routes clés dans `views.py` :

- `/verification` (auth) — upload d'une image (png/jpg/jpeg) qui crée une ligne `Verification` (prérequis pour accéder à `/profile`).
- `/profile` (auth) — enregistre le champ `bio` **après** passage par `checkInput(bio)`.
- `/getlink` (auth) — crée `Validlinks(email=current_user.email, validlink=current_user.username)` ; donne le lien `/user/<username>`.
- `/user/<link>` — **sink SSTI n°1** (voir ci-dessous), accessible sans authentification.
- `/forgetpassword` — crée un `Validlinks(email, validlink=sha256(email))` si l'email existe.
- `/changepasswd/<Hash>` — **sans `@login_required`** : réinitialise le mot de passe du compte lié au hash.
- `/verify` (auth, admin uniquement) — **sink SSTI n°2** via le tag EXIF `Artist`, sans aucun filtre.

---

## Vulnérabilité

### SSTI n°1 — `render_template_string(temp % bio)` (point central)

`views.py:235-243`, route `/user/<link>` :

```python
temp = open("/app/website/templates/newtemplate/shareprofile.html", "r").read()
return render_template_string(temp % bio, User=User, Email=email, username=query1.username)
```

Le template `shareprofile.html` contient un `%s` qui est remplacé par le `bio` contrôlé par l'utilisateur (`temp % bio`), puis **l'ensemble** est passé à `render_template_string` → évaluation Jinja2 côté serveur du contenu attaquant.

**Le vrai obstacle = le filtre `checkInput()` (`views.py:149-195`)**, appliqué à la sauvegarde du bio dans `/profile`. Blacklist (sous-chaînes interdites) :

```
*  script  alert  debug  %  include  html  if  for  config  img  src  .py
main  herf  pre  class  subclass  base  mro  __  [  ]  def  return  self
os  popen  init  globals  request  attr  args  eval  newInstance
getEngineByName  getClass  join
```

Conséquence majeure : `__`, `[`, `]` **et** le filtre `attr` sont tous bloqués. Ce sont les 3 seules façons en Jinja2 d'atteindre un attribut dynamique (`obj.__class__`, `obj['__class__']`, `obj|attr('__class__')`). Donc **pas de RCE « classique »** par `__globals__`/`__subclasses__`/`__builtins__` via ce point. C'est volontaire.

Mais le sink injecte `User=User` (la classe ORM) dans le contexte. On peut donc utiliser l'ORM directement, **sans aucun dunder** :

```jinja
{{ User.query.filter_by(username='admin').first().email }}
```

→ fuite de l'email admin (aléatoire, du type `<hex>@master.guild`, introuvable autrement).

### SSTI n°2 — EXIF `Artist` → `.format()` + `render_template_string` (RCE finale)

`views.py:120-141`, route `/verify` (admin uniquement) :

```python
sec_code = exif_table["Artist"]
...
return render_template_string("Verified! {}".format(sec_code))
```

Le tag EXIF `Artist` d'une image uploadée est injecté dans `render_template_string` **sans aucun filtre**. Un admin qui « vérifie » une image dont le champ `Artist` contient un payload Jinja2 obtient une **RCE complète** → lecture de `flag.txt`.

### Chaînon intermédiaire — reset de mot de passe sans auth

- `/forgetpassword` : pour un email existant, crée `Validlinks(email, validlink=sha256(email))`.
- `/changepasswd/<Hash>` : **aucun `@login_required`**. Si un `Validlinks` a `validlink == Hash`, un POST réinitialise le mot de passe du compte lié. Comme `Hash = sha256(email)` est entièrement calculable à partir de l'email, connaître l'email admin suffit à réinitialiser son mot de passe.

---

## Exploitation

Chaîne complète (de l'utilisateur anonyme jusqu'au flag) :

1. **Inscription + connexion** (`/signup`, `/login`) : email valide (regex), username ≥ 3 car.
2. **Upload d'une image** sur `/verification` : crée la ligne `Verification`, sinon `/profile` redirige.
3. **Poser le bio** sur `/profile` avec le payload de détection :
   ```
   {{7+7}}
   ```
   `*` étant blacklisté, le classique `{{7*7}}` est rejeté ; `{{7+7}}` passe le filtre (attendu : `14`). Détection SSTI confirmée (validé en local et côté navigateur : « deja fait ca marche »).
4. **Enregistrer le lien de partage** via `/getlink` (`validlink = username`).
5. **Visiter `/user/<username>`** avec le bio d'exfiltration :
   ```jinja
   {{ User.query.filter_by(username='admin').first().email }}
   ```
   → récupère l'email admin (`<hex>@master.guild`). Validé sur le banc d'essai local : rend bien l'email ; `.password` sortirait le hash pbkdf2 (sur 8 octets aléatoires → incassable, inutile).
6. **`/forgetpassword`** : soumettre l'email admin → crée `Validlinks(email_admin, sha256(email_admin))`.
7. **`/changepasswd/<sha256(email_admin)>`** (pas d'auth) : POST un nouveau mot de passe → prise de contrôle du compte **admin**.
8. **Se connecter en admin**, puis `/verify` sur une image dont le tag EXIF `Artist` contient un payload Jinja2 de RCE (sink **non filtré**) → exécution de commande → lecture de `/app/.../flag.txt`.

### Validation locale (banc d'essai)

Un harness Flask isolé (`/home/felix/ssti-lab/harness.py`) recopiant la blacklist exacte et le sink a confirmé :

| Payload | Résultat |
|---|---|
| `{{7*7}}` | bloqué (`*`) |
| `{{7+7}}` | `14` |
| `{{ ''.__class__ }}` | bloqué (`__`, `class`) |
| `{{ cycler.__init__.__globals__ }}` | bloqué |
| `{{ User.query.filter_by(username='admin').first().email }}` | fuite email admin |

---

## Flag

```
HTB{f4k3_fl4g_f0r_t35t1ng}
```

**Placeholder local, non capturé.** Il s'agit du contenu de `flag.txt` livré avec les sources (`cat flag.txt` → `HTB{f4k3_fl4g_f0r_t35t1ng}`), destiné aux tests. Le challenge a été résolu au niveau de l'analyse et des payloads (SSTI 1 confirmée, chaîne SSTI 2 identifiée), mais **aucune exploitation finale contre une instance HackTheBox en ligne** n'a été réalisée ici, donc pas de vrai flag.

---

## Fichiers clés

- `/home/felix/Downloads/guild/website/views.py` — toute la logique vulnérable (sinks SSTI 1 & 2, filtre `checkInput`, reset de mot de passe sans auth).
- `/home/felix/Downloads/guild/website/templates/newtemplate/shareprofile.html` — template avec le `%s` utilisé par `temp % bio` (SSTI 1).
- `/home/felix/Downloads/guild/website/models.py` — modèles `User` / `Verification` / `Validlinks`.
- `/home/felix/Downloads/guild/website/__init__.py` — `create_app`, config SQLite, `SECRET_KEY` aléatoire.
- `/home/felix/Downloads/guild/main.py` — point d'entrée (`port=1337`).
- `/home/felix/Downloads/guild/flag.txt` — flag placeholder.
- `/home/felix/ssti-lab/harness.py` — banc d'essai local de validation des payloads (hors dossier du challenge).
