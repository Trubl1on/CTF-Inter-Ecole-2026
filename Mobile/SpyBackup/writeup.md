# Writeup — SpyBackup

**Catégorie :** mobile / forensics Android
**Cible :** application espion `com.ctf.spybackup` dans un dump de système de fichiers Android (`android_artifacts/`)
**Format :** challenge à questions (9 questions)
**Bilan :** **8 réponses validées sur 9 questions**

---

## Résumé

Le challenge fournit l'image d'un système de fichiers Android (arborescences `data/` + `sdcard/`). Il faut repérer le spyware, comprendre son mécanisme d'exfiltration, puis répondre à une série de questions sur l'application et ses données.

Le spyware est `com.ctf.spybackup` : un service qui collecte SMS, appels, contacts, localisations et notifications, les empaquette dans une base SQLite, l'encode en Base64 et la POST vers un C2. L'analyse montre que le challenge dissémine **plusieurs copies de la base avec des jeux de données différents**, dont des leurres.

Le challenge comporte **9 questions**. **8 réponses validées** ; la Q7 (méthode de chiffrement) reste non confirmée (réponse probable : `XOR`).

---

## Questions & réponses

| # | Énoncé | Réponse | Artefact / méthode |
|---|--------------|-----------------|--------------------|
| 1 | Timestamp de la dernière exfiltration réussie (Format: YYYY-MM-DDTHH:MM:SSZ) | `2026-01-26T09:53:27Z` | Table `exfil` (`status='SUCCESS'`, base `data.db`) |
| 2 | Unique WorkManager work name used for scheduling exfiltration | `exfil-once` | `SELECT * FROM WorkName` dans `no_backup/androidx.work.workdb` |
| 3 | Sender name used for the first fallback SMS if no real data is found | `BankID` | Première ligne de la table `sms` dans `captures/1b056493c8f157c2.db` |
| 4 | Log Tag used by the SpyNotificationService | `SpyNotificationService` | String table de `classes3.dex` : entrées `SpyNotificationService` et `TAG` |
| 5 | Package name of the app that sent the most notifications | `com.twitter.android` | `GROUP BY package_name` sur `notifications` dans `data.db` (5 entrées) |
| 6 | Clé XOR utilisée pour chiffrer la configuration | `42 13 37 99` | `lib/x86_64/libspybackup.so` @ offset `0x14440` |
| 7 | Méthode de chiffrement/obfuscation | `XOR` *(non confirmée)* | Fonction `_Z7decryptPKhi` dans `libspybackup.so`, `SecurityLib.java` |
| 8 | URL/endpoint C2 d'exfiltration | `https://spybackup.htb/upload` | `libspybackup.so` déchiffré (XOR), confirmé dans table `exfil.endpoint` |
| 9 | Intervalle d'exfiltration en secondes | `10` | `ConfigManager` → `getExfilIntervalSeconds()`, `intervalSeconds` |

### Méthode courte

- **Q1** — `SELECT exfil_timestamp FROM exfil WHERE status='SUCCESS' ORDER BY exfil_timestamp DESC LIMIT 1;` sur `data.db` → `2026-01-26T09:53:27Z`.
- **Q2** — `SELECT * FROM WorkName;` sur `no_backup/androidx.work.workdb` → `exfil-once`.
- **Q3** — `SELECT * FROM sms ORDER BY id;` sur `captures/1b056493c8f157c2.db` → `sender=BankID`, message `Your OTP is 654321`.
- **Q4** — String table de `classes3.dex` : `SpyNotificationService` / `TAG` → `SpyNotificationService`.
- **Q5** — `SELECT package_name, COUNT(*) FROM notifications GROUP BY package_name ORDER BY 2 DESC;` sur `data.db` → `com.twitter.android` (5 notifications).
- **Q6** — `libspybackup.so` @ `0x14440` : 4 octets → `42 13 37 99`.
- **Q7** — Reverse de `SecurityLib` / `_Z7decryptPKhi` : XOR cyclique → `XOR` *(non confirmée)*.
- **Q8** — Déchiffrement XOR @ `0x14450` → `https://spybackup.htb/upload` ; confirmé par `exfil.endpoint`.
- **Q9** — `ConfigManager.getExfilIntervalSeconds()` → `10`.

---

## Q1 — timestamp de la dernière exfiltration

La réponse est `2026-01-26T09:53:27Z` : un des `SUCCESS` de la base principale `data.db`. La difficulté venait du fait que cette base (schéma sans colonne `endpoint`) semblait être un leurre — les candidats issus des bases avec `endpoint` (`media/…/633bdb66a477f272.db`) avaient été testés en priorité et refusés.

---

## Reconnaissance

Arborescence utile :

- APK du spyware : `android_artifacts/data/app/com.ctf.spybackup-cM3ae7q8DgbKtddJlSgCjg==/base.apk` (~8 Mo, 4 DEX, libs natives arm64/armeabi-v7a/x86/x86_64).
- Données privées de l'app : `data/data/com.ctf.spybackup/` et `data/user/0/com.ctf.spybackup/` (mêmes fichiers).
- Identité de l'app dans `data/system/packages.list` : `com.ctf.spybackup 10116` → **uid 10116**.
- Identifiants d'appareil :
  - SSAID (settings_ssaid.xml, uid 10116) : `1b056493c8f157c2`
  - android_id (settings_secure.xml) : `e733d68914a84a1c`

Rétro-ingénierie de l'APK (androguard) — comportement de `ExfilWorker.doWork()` :

1. lit `databases/data.db` ;
2. récupère l'identifiant d'appareil ;
3. recopie la base dans `files/captures/{deviceId}.db` ;
4. encode la base en Base64 ;
5. construit un JSON `{device_id, timestamp, data_b64, notes}` ;
6. POST vers l'URL C2 ;
7. journalise le résultat dans la table `exfil`.

Classes clés : `Config`, `ConfigManager` (valeurs leurres en dur : `https://fake-domain.com/upload`, intervalle 10 s), `SecurityLib` (appels natifs), `BootReceiver` (reprogramme l'exfil au `BOOT_COMPLETED`), `SpyNotificationService` (capture les notifications, log tag `SpyNotificationService`).

### Strings natives chiffrées (`lib/x86_64/libspybackup.so`)

La vraie configuration C2 est cachée en XOR dans la lib native, pas dans `ConfigManager`.

- Clé XOR @ `0x14440` : `42 13 37 99`
- URL C2 @ `0x14450` (28 o) → `https://spybackup.htb/upload`
- User-Agent @ `0x14470` (20 o) → `AndroidSpyClient/1.0`
- Nom de tâche @ `0x14484` (8 o) → `exfil-db`

L'URL réelle `https://spybackup.htb/upload` sert de discriminant : **seule une base dont la table `exfil` contient cette URL dans sa colonne `endpoint` reflète une exfiltration réelle** vers le C2.

---

## Analyse des artefacts

Quatre copies de la base, toutes avec une table `exfil` mais **deux schémas distincts** (présence ou non de la colonne `endpoint`).

| Base | SQLite | Schéma exfil | SUCCESS | Dernier SUCCESS | Nature |
|------|--------|--------------|---------|-----------------|--------|
| `data/data/com.ctf.spybackup/databases/data.db` (= `data/user/0/...`) | 3.46.1 (non-Android) | **sans** `endpoint` | 4 | `2026-01-26T17:44:27Z` | **Leurre seedé** (données 2026-01) |
| `sdcard/Android/data/com.ctf.spybackup/files/captures/633bdb66a477f272.db` | — | **sans** `endpoint` | 4 | `2026-01-26T17:44:27Z` | Copie du leurre |
| `data/media/0/Android/data/com.ctf.spybackup/files/captures/633bdb66a477f272.db` | 3.45.3 | **avec** `endpoint = https://spybackup.htb/upload` | 3 | `2025-12-21T07:27:59Z` | **Log réel** (appareil attaquant `633bdb…`) |
| `data/media/0/Android/data/com.ctf.spybackup/files/captures/1b056493c8f157c2.db` | 3.22.0 (Android natif) | **avec** `endpoint` | **0** | — (22 × `FAILED_EXCEPTION`) | **Appareil victime** (SSAID `1b056493…`) |

Détail des tables `exfil` réelles :

- `633bdb66a477f272.db` (média) : SUCCESS `2025-12-20T01:16:59Z`, `2025-12-20T04:38:59Z`, `2025-12-21T07:27:59Z` ; FAILED_TIMEOUT `2025-12-19T10:29:59Z` ; FAILED_404 `2025-12-19T10:52:59Z`.
- `1b056493c8f157c2.db` (victime) : 22 tentatives `FAILED_EXCEPTION` de `2025-12-21T12:05:21Z` à `2025-12-21T12:08:52Z`. **Aucun succès.**

### Croisement forensique

- Le fichier `1b056493c8f157c2.db` porte le **SSAID de l'appareil dumpé** → c'est la base de la **victime**. Sur la victime, **toutes** les exfiltrations ont échoué. C'est aussi cette base qui contient les données de secours (fallback) utilisées pour la Q3 : premier SMS `BankID`.
- `633bdb66a477f272.db` n'est ni le SSAID ni l'android_id de la victime → base d'un **autre appareil** (banc de test de l'attaquant), où l'exfil vers le vrai C2 a réussi.
- Le `data.db` principal et sa copie `sdcard/…/633bdb…` emploient un **schéma sans colonne `endpoint`** (`grep spybackup.htb` = 0 occurrence) et des dates **janvier 2026** : données de garnissage (leurres) injectées par l'auteur du challenge. C'est pourtant cette base que la Q5 désigne (5 notifications Twitter).

### Sources OS corroborantes (victime)

- WorkManager `no_backup/androidx.work.workdb` : WorkSpec `exfil-once` (tag `com.ctf.spybackup.ExfilWorker`), état **ENQUEUED (0)**, `last_enqueue_time = 2025-12-21T12:09:02Z`. Jamais passé à `SUCCEEDED` → cohérent avec 0 exfil réussi côté victime.
- `Preference.last_force_stop_ms = 1766318721043` → **`2025-12-21T12:05:21Z`** (app force-stop, exactement le 1er `FAILED_EXCEPTION`).
- `data/system/appops.xml` (uid 10116) : op 45, `t = 1766318722089` → `2025-12-21T12:05:22Z`.
- `data/system/usagestats/0/daily/` : bucket `2025-12-21T12:05:12Z`, référence `com.ctf.spybackup.MainActivity`.
- `data/system/netstats/` : **vide** (aucune stat réseau par uid exploitable).
- `data.db-journal` : 0 octet ; aucun enregistrement `SUCCESS` supplémentaire caché en freelist/journal.

Tout l'activité réelle sur la victime se concentre le **2025-12-21 entre 12:05 et 12:09**, uniquement en **échec**.

---

## Fichiers clés

- `android_artifacts/data/app/com.ctf.spybackup-cM3ae7q8DgbKtddJlSgCjg==/base.apk` — APK du spyware (`lib/*/libspybackup.so` contient la config C2 XOR ; `classes3.dex` contient `SpyNotificationService`).
- `android_artifacts/data/data/com.ctf.spybackup/databases/data.db` — base principale, **leurre** (SUCCESS 2026-01, sans endpoint) ; source de la Q5 (`com.twitter.android`, 5 notifications).
- `android_artifacts/data/media/0/Android/data/com.ctf.spybackup/files/captures/633bdb66a477f272.db` — **log d'exfil réel** vers le C2 (dernier SUCCESS `2025-12-21T07:27:59Z`).
- `android_artifacts/data/media/0/Android/data/com.ctf.spybackup/files/captures/1b056493c8f157c2.db` — base de la **victime** (SSAID), 22 `FAILED_EXCEPTION`, aucun succès ; source de la Q3 (`BankID`).
- `android_artifacts/data/user/0/com.ctf.spybackup/no_backup/androidx.work.workdb` — WorkManager : `WorkName = exfil-once` (Q2), `last_force_stop_ms = 2025-12-21T12:05:21Z`.
- `android_artifacts/data/system/packages.list` — uid 10116 du spyware.
- `android_artifacts/data/system/users/0/settings_ssaid.xml` — SSAID `1b056493c8f157c2` (lien avec la base victime).
- `android_artifacts/data/system/appops.xml`, `android_artifacts/data/system/usagestats/0/` — corroboration temporelle (activité 2025-12-21 12:05).

---

## Bilan

| Question | Réponse | Statut |
|----------|---------|--------|
| Q1 — timestamp de la dernière exfiltration | `2026-01-26T09:53:27Z` | validée |
| Q2 — nom du work WorkManager | `exfil-once` | validée |
| Q3 — expéditeur du premier SMS fallback | `BankID` | validée |
| Q4 — log tag de SpyNotificationService | `SpyNotificationService` | validée |
| Q5 — package aux notifications les plus nombreuses | `com.twitter.android` | validée |
| Q6 — clé XOR | `42 13 37 99` | validée |
| Q7 — méthode de chiffrement | `XOR` | **non confirmée** |
| Q8 — endpoint C2 | `https://spybackup.htb/upload` | validée |
| Q9 — intervalle d'exfiltration (secondes) | `10` | validée |

**8/9 questions validées.** Seule la Q7 (méthode de chiffrement/obfuscation) n'est pas confirmée — la réponse `XOR` correspond à l'analyse du code natif (`SecurityLib` / `libspybackup.so`).
