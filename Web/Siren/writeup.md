# Writeup — Siren

**Catégorie :** web
**Cible :** `http://154.57.164.73:30908/preview` (endpoint `POST /preview`)
**Flag :** non capturé — voir la section [Flag](#flag)

## Résumé

Siren est une application web de diffusion d'alertes (type CEMA / sirène d'urgence)
exposant un endpoint `/preview` qui génère un aperçu audio d'un message d'alerte.
Le champ `identifier` du formulaire est injecté sans assainissement dans une commande
shell côté serveur : on a donc une **injection de commande OS en aveugle** (blind OS
command injection). Le flag `/flag.txt` est exfiltré caractère par caractère via une
technique **temporelle** (`sleep` conditionné par `grep`). Le script `1.py` automatise
cette extraction.

## Reconnaissance

Le seul artefact fourni est le script d'exploitation `1.py`. Il révèle :

- **Cible** : `http://154.57.164.73:30908/preview`.
- **Vecteur** : une requête `POST` avec un formulaire d'alerte comportant les champs
  `alertType`, `severity`, `area`, `expires`, `headline`, `instructions`,
  `identifier`, `voiceProfile` (« CEMA Standard Voice ») et `outputProfile`
  (« WAV preview queue »).
- Les valeurs par défaut (« County-wide test group », « CEMA Standard Voice »,
  « WAV preview queue ») indiquent un service de **synthèse/mise en file d'aperçu
  audio** d'alertes d'urgence — l'aperçu est vraisemblablement produit en appelant
  un outil externe côté serveur, d'où la présence d'un shell dans la chaîne.
- Le champ réellement vulnérable est **`identifier`** (commentaire dans le script :
  « c'est ici qu'on injecte »).

## Vulnérabilité (déduite de `1.py`)

**Injection de commande OS en aveugle, basée sur le temps** (blind time-based OS
command injection).

Le champ `identifier` est concaténé dans une commande shell exécutée côté serveur.
Aucune réponse exploitable n'est renvoyée (aveugle), mais on peut forcer le serveur à
« dormir » de façon conditionnelle et mesurer le temps de réponse pour en déduire
l'information bit à bit.

La charge injectée est construite ainsi (depuis `1.py`) :

```
$(sleep${IFS}$(grep${IFS}-cE${IFS}^.{<pos>}[<lettre>]${IFS}/flag.txt))
```

Points clés de la technique :

- `${IFS}` remplace les espaces (contournement d'un filtrage ou d'un découpage
  d'arguments qui interdirait l'espace).
- `grep -cE "^.{<pos>}[<lettre>]" /flag.txt` compte les lignes où le caractère en
  position `<pos>` vaut `<lettre>` : renvoie `1` si vrai, `0` sinon.
- `sleep $(…)` dort donc **1 seconde** si l'hypothèse est correcte, **0 seconde**
  sinon.
- La substitution `$( … )` imbriquée s'exécute lorsque la chaîne `identifier` est
  interprétée par le shell → exécution de commande arbitraire.

L'oracle booléen est purement temporel : réponse lente (> 0,6 s ou timeout) = « vrai ».

## Exploitation (ce que fait `1.py`)

1. **Oracle de base** — `est_lent(commande)` : place la commande dans
   `FORM["identifier"]`, envoie le `POST` vers `/preview` (timeout 10 s) et considère
   la réponse comme « vraie » si elle dépasse **0,6 s** ou expire (`requests.Timeout`).
2. **Test d'un caractère** — `bon_caractere(position, lettre)` construit le regex
   `^.{position}[lettre]` et l'enveloppe dans la charge `sleep $(grep -cE …)` pour
   tester si le caractère à `position` du fichier `/flag.txt` vaut `lettre`.
3. **Extraction** — on parcourt un alphabet restreint
   (`HTB{}_-` + lettres + chiffres + quelques symboles, doublons retirés) et, pour
   chaque position (0 → 99), on teste chaque lettre jusqu'à obtenir une réponse lente.
   Le premier caractère qui déclenche le `sleep` est retenu, puis on passe à la
   position suivante.
4. **Arrêt** — dès qu'aucune lettre de l'alphabet ne provoque de réponse lente à une
   position donnée, la fin du flag est atteinte et la boucle s'arrête. Le flag
   reconstruit est affiché progressivement puis en entier (`>>> FLAG : …`).

Il s'agit donc d'une exfiltration de `/flag.txt` **en aveugle, par canal temporel,
caractère par caractère**, via injection de commande dans le champ `identifier`.

## Flag

**Non capturé.** Le flag n'a pas pu être confirmé :

- Le dossier `web_Siren/` ne contient que le script d'exploitation `1.py` ; il n'y a
  pas de session (transcript) dédiée à ce challenge.
- Dans le transcript disponible, l'IP cible `154.57.164.73` et la sortie du script
  (`>>> FLAG : …`) n'apparaissent **nulle part** : rien n'indique que `1.py` ait été
  exécuté ni qu'un flag réel ait été renvoyé par le serveur.
- Aucun flag thématiquement lié à Siren (`HTB{…}`) n'a été retrouvé ; les seuls
  `HTB{…}` présents dans le transcript appartiennent à d'autres challenges.

La technique d'extraction est en revanche entièrement établie : exécuter `1.py` contre
une instance active du service afficherait le flag réel sous la forme `HTB{…}` extraite
de `/flag.txt`. Je ne l'invente pas ici.

## Fichiers clés

- `/home/felix/Downloads/ctf/web_Siren/1.py` — script d'exploitation : injection de
  commande en aveugle (oracle temporel `sleep`/`grep`) extrayant `/flag.txt` via le
  champ `identifier` de `POST /preview`.
