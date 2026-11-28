# Writeup — Lucky Cast Strike

- **Catégorie :** mobile (Android) — forensics / reverse
- **Cible / plateforme :** APK `htb.blacowhait.luckystrike` (dump de partition Android)
- **Format :** questionnaire à 8 questions ; pas de flag unique `HTB{…}`
- **Statut :** **5 / 8 réponses validées** ; 3 non validées (les deux questions « API » et la chaîne de chiffrement)
- **Dernière réponse (credentials) :** `buzz3rACC0unt:fufaethanol!#1`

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

## Questionnaire (énoncés exacts et statut)

Les huit énoncés ont été collés tels quels depuis la plateforme. **Cinq réponses n'ont fait l'objet d'aucun retour de rejet et sont considérées comme validées ; trois ont été explicitement refusées** (« is incorrect », « toujours pas pour les 2 la », « aucun d'eux ») et n'ont jamais reçu de libellé accepté.

| # | Question (énoncé exact) | Réponse validée | Méthode |
|---|---|---|---|
| 1 | What is the name of the application package that is suspected to be the reason for the data theft? (ex. com.xxx.yyy) | `htb.blacowhait.luckystrike` | `ls data/app/` → dossier `htb.blacowhait.luckystrike-yoYeqUW1pA…` ; `AndroidManifest.xml` → `package="htb.blacowhait.luckystrike"` |
| 2 | What is the Android API that attacker use to keep function running even the app is closed? | **non validée** — candidats refusés : `ForegroundService`, `startForegroundService`, `startForeground`, `START_STICKY`, `Service` ; piste finale non testée : `android.app.Service` / `androidx.core.content.ContextCompat` | `GachaActivity.java:205` → `ContextCompat.startForegroundService(this, svc)` ; `CastHelper.onStartCommand` → `startForeground(1001, …)`, retour `1` (`START_STICKY`) ; manifest `foregroundServiceType="mediaProjection"` |
| 3 | What is the Android API that attacker use to capture victim's screen? | **non validée** — candidats refusés : `MediaProjection`, `MediaProjectionManager`, `createScreenCaptureIntent`, `createVirtualDisplay`, `VirtualDisplay`, `ImageReader` ; piste finale non testée : `android.media.projection.MediaProjectionManager` | `CastHelper` : `MediaProjectionManager.createScreenCaptureIntent()` → `getMediaProjection()` → `createVirtualDisplay()` ; lecture des images par `ImageReader` |
| 4 | What is the native library filename used for capture/crypto? (ex. lib.so) | `libluckystrike.so` | `ls apk/lib/x86_64/` → `libluckystrike.so` (43 Ko, stripped) ; `readelf -Ws --dyn-syms` |
| 5 | Which algorithm is used for screenshot encryption? (first encryption + second encryption + third encryption + ... , ex. RC4+AES+RSA+AND+...) | **non validée** — `XOR+AES+REVERSE` explicitement rejetée ; variantes proposées non confirmées (`XOR+AES`, `XOR+AES+REV`, `CHACHA20+AES+REVERSE`, `XOR+AES-CBC+REVERSE`) | Chaîne réelle vérifiée par déchiffrement : LCG-XOR natif (`sub_4520`) → AES-128-CBC (IV en tête) → inversion du fichier ; `scripts/solve.py` |
| 6 | What Secret Key used by the AES encryption? (in hex format) | `d190502d3592af60c6610b15c62ce8a3` | `scripts/solve.py` → `stream_xor("avaluefromnative", key2, nonce2)` ; sortie `[key] AES key` |
| 7 | What is the Telegram bot token used for exfil? | `8179215057:AAFxHAYKcMpgXjTEm7Kn_W-EqRKLfaXbTEs` | `strings.xml` `Ygy` (hex) → `token()` `stream_xor` puis inversion ; sortie `[tok] bot token` |
| 8 | Provide the credentials leaked on app. (separate it using ':', ex. username:password) | `buzz3rACC0unt:fufaethanol!#1` | 20 `*.enc.png` déchiffrés → `montage.png` → `cred_crop.png`/`cred_both.png` ; `glyph.py` tranche `0`/`O` (21 px vs 23–24 px) |

### Détail des tentatives non validées

- **Q2 (persistance).** Le code ne laisse aucun doute : `ContextCompat.startForegroundService` puis `startForeground`, `START_STICKY`, `foregroundServiceType="mediaProjection"`. Le libellé « un mot » attendu n'a pas été trouvé : après `ForegroundService`, puis `startForegroundService` / `startForeground` / `START_STICKY` / `Service` (« aucun d'eux »), la dernière piste proposée était le nom de classe complet `android.app.Service` (ou `androidx.core.content.ContextCompat` pour l'appel).
- **Q3 (capture).** Même situation : `MediaProjection`, `MediaProjectionManager`, `createScreenCaptureIntent`, `createVirtualDisplay`, `VirtualDisplay` et `ImageReader` ont tous été refusés. Dernière piste : `android.media.projection.MediaProjectionManager`, le nom complet avec le package — réponse acceptée mot pour mot sur la même question dans le writeup ITSEC Summit CTF 2025 « HMICast » (`hackmd.io/@AdamRayyan/BycQg36vxl`), mais non retestée ici.
- **Q5 (chiffrement).** La chaîne est certaine (les 20 captures ne se déchiffrent qu'avec elle), mais `XOR+AES+REVERSE` a été refusée. L'ordre exact et l'orthographe attendus (compter ou non l'inversion, nommer le XOR/ChaCha20, inclure `CBC`) restent inconnus.

## Flag

Pas de flag unique de type `HTB{…}` : le challenge est un questionnaire à huit réponses. La dernière réponse — les credentials lus dans `Credential.txt` via les captures déchiffrées — est :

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
