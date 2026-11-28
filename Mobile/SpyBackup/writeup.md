# Writeup — SpyBackup

**Catégorie :** mobile / forensics Android
**Cible :** application espion `com.ctf.spybackup` dans un dump de système de fichiers Android (`android_artifacts/`)
**Format :** challenge à questions
**Bilan :** **4 réponses validées sur 5 questions tracées**

---

## Résumé

Le challenge fournit l'image d'un système de fichiers Android (arborescences `data/` + `sdcard/`). Il faut repérer le spyware, comprendre son mécanisme d'exfiltration, puis répondre à une série de questions sur l'application et ses données.

Le spyware est `com.ctf.spybackup` : un service qui collecte SMS, appels, contacts, localisations et notifications, les empaquette dans une base SQLite, l'encode en Base64 et la POST vers un C2. L'analyse montre que le challenge dissémine **plusieurs copies de la base avec des jeux de données différents**, dont des leurres.

La session de travail contient **cinq énoncés** de questions. Quatre ont reçu une réponse acceptée (aucun refus de l'utilisateur) ; la question du **timestamp de la dernière exfiltration réussie** reste **non validée** : tous les candidats soumis en session ont été rejetés.

> Note : l'utilisateur évoque « ~9 questions » de mémoire, mais seuls cinq énoncés distincts figurent dans le transcript exploitable.

---

## Questions & réponses

| # | Énoncé exact | Réponse validée | Artefact / méthode |
|---|--------------|-----------------|--------------------|
| 1 | `What is the timestamp of the last successful exfiltration? (Format: YYYY-MM-DDTHH:MM:SSZ)` | **non validée** — candidat le mieux étayé : `2025-12-21T07:27:59Z` | Table `exfil` (`status='SUCCESS'`, tri par date) — détail plus bas |
| 2 | `What is the unique WorkManager work name used for scheduling exfiltration?` | `exfil-once` | `SELECT * FROM WorkName` dans `no_backup/androidx.work.workdb` |
| 3 | `What is the sender name used for the first fallback SMS if no real data is found?` | `BankID` | Première ligne de la table `sms` dans `captures/1b056493c8f157c2.db` |
| 4 | `What is the Log Tag used by the SpyNotificationService?` | `SpyNotificationService` | String table de `classes3.dex` : entrées `SpyNotificationService` et `TAG` |
| 5 | `What is the package name of the app that sent the most notifications?` | `com.twitter.android` | `GROUP BY package_name` sur `notifications` dans `data.db` (5 entrées) |

### Méthode courte

- **Q2** — `SELECT * FROM WorkName;` sur `data/user/0/com.ctf.spybackup/no_backup/androidx.work.workdb` → `exfil-once` (la table `WorkTag` associe ce work à `com.ctf.spybackup.ExfilWorker`).
- **Q3** — `SELECT * FROM sms ORDER BY id;` sur `data/media/0/Android/data/com.ctf.spybackup/files/captures/1b056493c8f157c2.db` → première entrée `id=3, sender=BankID`, message `Your OTP is 654321`.
- **Q4** — parsing de la table de strings de `classes3.dex` (APK) : `[233] SpyNotificationService`, `[235] TAG` → la constante `TAG` du service vaut `SpyNotificationService`.
- **Q5** — `SELECT package_name, COUNT(*) FROM notifications GROUP BY package_name ORDER BY 2 DESC;` sur `data/data/com.ctf.spybackup/databases/data.db` → `com.twitter.android` (5 notifications). Dans la capture `media/…/633bdb66a477f272.db`, le maximum est `com.spotify.music` (5 également).
- **Q1** — `SELECT exfil_timestamp FROM exfil WHERE status='SUCCESS' ORDER BY exfil_timestamp DESC LIMIT 1;` sur `media/…/633bdb66a477f272.db` → `2025-12-21T07:27:59Z` ; sur `data.db` → `2026-01-26T17:44:27Z`. Les deux ont été refusés.

---

## Q1 — timestamp de la dernière exfiltration (non validée)

Candidats soumis en session et refusés :

| Candidat | Source | Retour utilisateur |
|----------|--------|--------------------|
| `2026-01-26T17:44:27Z` | Dernier `SUCCESS` de `data.db` (base principale, sans colonne `endpoint`) | « C'est pas ca » |
| `2025-12-21T07:27:59Z` | Dernier `SUCCESS` de `media/…/633bdb66a477f272.db` (avec `endpoint`) | « toujours pas » |
| `2025-12-20T04:38:59Z` | `SUCCESS` de `media/…/633bdb66a477f272.db` | « aucune des 3 » |
| `2025-12-20T01:16:59Z` | `SUCCESS` de `media/…/633bdb66a477f272.db` | « toutes testé c'est aucune d'elle » |
| `2025-12-21T18:08:34Z` | Date de modification des captures `media/` | refusé (même lot) |
| `2026-01-27T09:38:26Z` | Date de modification de `sdcard/…/633bdb66a477f272.db` | refusé (même lot) |
| `2026-01-27T09:43:46Z` | Date de modification de `data.db` | refusé (même lot) |

Trois autres `SUCCESS` de la base principale seedée (`2026-01-24T10:57:27Z`, `2026-01-25T03:29:27Z`, `2026-01-26T09:53:27Z`) n'ont pas été testés avant la fin du transcript.

Le candidat le mieux étayé reste `2025-12-21T07:27:59Z` : c'est le dernier `SUCCESS` de la seule base journalisant des POST vers le vrai C2 (`https://spybackup.htb/upload`, chaîne déchiffrée depuis `libspybackup.so`). Il n'a néanmoins pas été accepté.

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
| Q1 — timestamp de la dernière exfiltration | `2025-12-21T07:27:59Z` (candidat) | **non validée** (refusé en session) |
| Q2 — nom du work WorkManager | `exfil-once` | validée |
| Q3 — expéditeur du premier SMS fallback | `BankID` | validée |
| Q4 — log tag de SpyNotificationService | `SpyNotificationService` | validée |
| Q5 — package aux notifications les plus nombreuses | `com.twitter.android` | validée |

**4/5 questions validées.** La question du timestamp reste ouverte : aucun timestamp extractible des artefacts (tables `exfil` des 4 bases, dates de modification, WorkManager, appops, usagestats) n'a été accepté en session.
