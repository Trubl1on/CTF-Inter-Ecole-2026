# Writeup — Lucky Cast Strike

- **Catégorie :** mobile (Android) — forensics / reverse
- **Cible / plateforme :** APK `htb.blacowhait.luckystrike` (dump de partition Android)
- **Flag :** `buzz3rACC0unt:fufaethanol!#1` — dernière réponse du questionnaire ; aucun flag unique `HTB{…}` dans cette session

## Résumé

« Lucky Cast Strike » est un faux jeu de gacha qui, sous couvert de « Cast Session », capture l'écran toutes les 3 secondes via MediaProjection, chiffre chaque PNG (XOR maison → AES-128-CBC → inversion d'octets) et l'envoie à un bot Telegram. En reversant `libluckystrike.so` et les ressources, on reconstitue la clé AES et le jeton du bot, on déchiffre les 20 captures du téléphone, et l'une d'elles livre les identifiants du serveur `servermanager.bleco.htb`.

## Reconnaissance

- Dump Android : `data/app/htb.blacowhait.luckystrike-yoYeqUW1pA…/base.apk` est la seule app tierce ; 20 fichiers `*.enc.png` dans `storage/emulated/0/Pictures/Screenshots/` ; `data/data/htb.blacowhait.luckystrike/shared_prefs/game.xml` contient l'état du jeu (utilisateur « king »).
- Manifest (jadx) : permissions `INTERNET`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_MEDIA_PROJECTION` ; service `CastHelper` non exporté avec `foregroundServiceType="mediaProjection"` ; application `debuggable="true"`.
- `base.apk` dézippé puis passé à jadx (`jadx.log` : 102 erreurs, classes utiles intactes). La logique utile est dans `CastHelper` (classes6.dex) : natives `enc(byte[])`, `key()`, `token(byte[])` et `System.loadLibrary("luckystrike")`.
- Seule lib native de l'app : `apk/lib/x86_64/libluckystrike.so` (43 Ko, stripped, x86-64). Pas de packer ni d'anti-Frida rencontré ; l'obfuscation est légère (XOR maison, jeton encodé en hex dans `strings.xml`).

## Vulnérabilité

Le jeu est lui-même l'outil de vol : il garde un service de premier plan actif après fermeture de l'app, capture l'écran en boucle et exfiltre via Telegram. Tous les secrets sont récupérables statiquement :

- la routine crypto est un LCG-XOR codé en dur (graine `0x9E3779B9`, puis `s = s*0x19660D + 0x3C6EF35F`), pas un algorithme standard ;
- la clé AES dérive du littéral `.rodata` `avaluefromnative` et de deux constantes voisines ;
- le token Telegram est une chaîne hexadécimale dans `res/values/strings.xml` (`Ygy`), décodée par la même routine puis inversée ;
- les captures ne sont protégées par rien d'autre que cette chaîne, l'inversion du fichier étant la seule étape « en plus ».

## Exploitation

1. **Analyse native.** `readelf`/`objdump` : exports `Java_…_enc` @0x4150, `…_token` @0x4740, `…_key` @0x4960 ; le cœur crypto est `sub_4520`. Dump de `.rodata` (0x1580–0x15E0) : clé de flux 32 o `603deb…dff4`, nonce `deadbeef0001020304050607`, `avaluefromnative`, nonce2 `1122…bbcc`, key2 `0a1b…e2f3`.
2. **Réimplémentation** (`scripts/solve.py`) : LCG-XOR auto-inverse. La clé AES vaut `stream_xor("avaluefromnative", key2, nonce2)` = `d190502d3592af60c6610b15c62ce8a3` ; le token vaut `stream_xor(hex("Ygy"), "avaluefromnative", nonce2)` puis inversion = `8179215057:AAFxHAYKcMpgXjTEm7Kn_W-EqRKLfaXbTEs`.
3. **Déchiffrement des captures** : inverser le fichier → 16 o d'IV + ciphertext → AES-128-CBC/PKCS5 → XOR de flux. Les 20 fichiers donnent des PNG valides 1440×2960 (`decrypted/`).
4. **Lecture des captures** : `montage.png` (planche des 20 écrans) montre le jeu puis l'ouverture de `Download/Credential.txt` (16:33:05 et 16:33:08). `cred_crop.png` montre l'en-tête « SENSITIVE CREDENTIAL » et `Login : https://servermanager.bleco.htb` ; `cred_both.png` donne `User : buzz3rACC0unt` / `Pass : fufaethanol!#1`. `cmp.png` + `scripts/glyph.py` lèvent l'ambiguïté `0`/`O` : le glyphe mesure 21 px, contre 23–24 px pour le `O` de `OUR` — c'est bien un zéro.
5. **Côté Java** : `GachaActivity` obtient MediaProjection puis appelle `ContextCompat.startForegroundService` (`GachaActivity.java:205`) ; `onStartCommand` fait `startForeground(1001, …)` et renvoie `1` (`START_STICKY`). `saveBitmap` enchaîne PNG → `enc()` → `encc()` AES/CBC (IV aléatoire placé en tête) → inversion → MediaStore (`Pictures/Screenshots/yyyyMMdd_HHmmss.enc.png`) + POST OkHttp `sendDocument` vers le chat `-4635267083` (légende = IP Wi-Fi).

Statut du questionnaire : la chaîne `XOR+AES+REVERSE` a été proposée mais rejetée par la plateforme (orthographe exacte inconnue) ; les deux questions « API » (capture et persistance) ont essayé plusieurs noms sans confirmation finale.

| # | Question | Réponse |
|---|---|---|
| 1 | Package | `htb.blacowhait.luckystrike` |
| 2 | API de persistance | service de premier plan (`startForegroundService`/`startForeground`, `foregroundServiceType="mediaProjection"`) — libellé exact non confirmé |
| 3 | API de capture | `MediaProjection` (`MediaProjectionManager.createScreenCaptureIntent` → `createVirtualDisplay` → `ImageReader`) — libellé exact non confirmé |
| 4 | Bibliothèque native | `libluckystrike.so` |
| 5 | Chaîne de chiffrement | XOR maison + AES-128-CBC + inversion d'octets (libellé exact non confirmé) |
| 6 | Clé AES (hex) | `d190502d3592af60c6610b15c62ce8a3` |
| 7 | Token Telegram | `8179215057:AAFxHAYKcMpgXjTEm7Kn_W-EqRKLfaXbTEs` |
| 8 | Credentials | `buzz3rACC0unt:fufaethanol!#1` |

## Flag

Pas de flag unique de type `HTB{…}` : le challenge est un questionnaire à huit réponses (`Unsolved flag` sur chaque question). La dernière réponse — les credentials lus dans `Credential.txt` via les captures déchiffrées — est :

`buzz3rACC0unt:fufaethanol!#1`

(login : `https://servermanager.bleco.htb`).

## Fichiers clés

- `apk/` — contenu de `base.apk` ; `apk/lib/x86_64/libluckystrike.so` = crypto native.
- `jadx_out/` — décompilation ; `sources/htb/blacowhait/luckycaststrike/CastHelper.java` (capture, chiffrement, exfiltration), `resources/AndroidManifest.xml`, `resources/res/values/strings.xml` (token `Ygy`).
- `lib.asm` — désassemblage de la lib (routine 0x4520, exports JNI).
- `scripts/solve.py` — réimplémentation du chiffrement + déchiffreur de captures ; `scripts/glyph.py` — mesure des glyphes `0`/`O`.
- `decrypted/` — 20 captures déchiffrées ; `storage/emulated/0/Pictures/Screenshots/` — originaux `*.enc.png`.
- `montage.png`, `cred_crop.png`, `cred_crop2.png`, `cred_crop3.png`, `cred_both.png`, `cmp.png` — planche et extraits lus.
- `data/` — dump de partition (dont `shared_prefs/game.xml`) ; `jadx.log` — log de décompilation.
