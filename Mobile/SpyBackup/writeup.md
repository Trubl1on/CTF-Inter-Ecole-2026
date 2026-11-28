# Writeup — SpyBackup

**Catégorie :** mobile / forensics Android
**Cible :** application espion `com.ctf.spybackup` dans un dump de système de fichiers Android (`android_artifacts/`)
**Flag :** `2025-12-21T07:27:59Z` *(candidat le mieux étayé — NON validé, voir la section Flag)*

---

## Résumé

Le challenge fournit une image d'un système de fichiers Android (arborescence `data/` + `sdcard/`). Il faut repérer le spyware, comprendre son mécanisme d'exfiltration, puis répondre à la question :

> *What is the timestamp of the last successful exfiltration? (Format: YYYY-MM-DDTHH:MM:SSZ)*

Le spyware est `com.ctf.spybackup` : un service qui collecte SMS, appels, contacts, localisations et notifications, les empaquette dans une base SQLite, l'encode en Base64 et la POST vers un C2. L'analyse montre que le challenge dissémine **plusieurs copies de la base avec des jeux de données différents**, dont des leurres, ce qui rend la question piégeuse : le « dernier exfil réussi » dépend de la base considérée.

**État : non résolu / non validé.** Tous les timestamps candidats extraits des artefacts ont été soumis en session et rejetés. Ce writeup documente l'analyse complète et classe les candidats par niveau de preuve.

---

## Reconnaissance

Arborescence utile :

- APK du spyware : `data/app/com.ctf.spybackup-cM3ae7q8DgbKtddJlSgCjg==/base.apk` (~8 Mo, 4 DEX, libs natives arm64/armeabi-v7a/x86/x86_64).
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

Classes clés : `Config`, `ConfigManager` (valeurs leurres en dur : `https://fake-domain.com/upload`, intervalle 10 s), `SecurityLib` (appels natifs), `BootReceiver` (reprogramme l'exfil au `BOOT_COMPLETED`), `SpyNotificationService` (capture les notifications).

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

- `633bdb66a477f272.db` (média) : SUCCESS `2025-12-20T01:16:59Z`, `2025-12-20T04:38:59Z`, `2025-12-21T07:27:59Z` ; FAILED_TIMEOUT `2025-12-19T10:29:59Z` ; FAILED_404 `2025-12-19T10:52:59Z`. **Dernier SUCCESS = `2025-12-21T07:27:59Z`.**
- `1b056493c8f157c2.db` (victime) : 22 tentatives `FAILED_EXCEPTION` de `2025-12-21T12:05:21Z` à `2025-12-21T12:08:52Z`. **Aucun succès.**

### Croisement forensique

- Le fichier `1b056493c8f157c2.db` porte le **SSAID de l'appareil dumpé** → c'est la base de la **victime**. Sur la victime, **toutes** les exfiltrations ont échoué.
- `633bdb66a477f272.db` n'est ni le SSAID ni l'android_id de la victime → base d'un **autre appareil** (banc de test de l'attaquant), où l'exfil vers le vrai C2 a réussi.
- Le `data.db` principal et sa copie `sdcard/…/633bdb…` emploient un **schéma sans colonne `endpoint`** (`grep spybackup.htb` = 0 occurrence) et des dates **janvier 2026** : données de garnissage (leurres) injectées par l'auteur du challenge.

### Sources OS corroborantes (victime)

- WorkManager `no_backup/androidx.work.workdb` : un seul WorkSpec `com.ctf.spybackup.ExfilWorker`, état **ENQUEUED (0)**, `last_enqueue_time = 2025-12-21T12:09:02Z`. Jamais passé à `SUCCEEDED` → cohérent avec 0 exfil réussi côté victime.
- `Preference.last_force_stop_ms = 1766318721043` → **`2025-12-21T12:05:21Z`** (app force-stop, exactement le 1er `FAILED_EXCEPTION`).
- `data/system/appops.xml` (uid 10116) : op 45, `t = 1766318722089` → `2025-12-21T12:05:22Z`.
- `data/system/usagestats/0/daily/` : bucket `2025-12-21T12:05:12Z`, référence `com.ctf.spybackup.MainActivity`.
- `data/system/netstats/` : **vide** (aucune stat réseau par uid exploitable).
- `data.db-journal` : 0 octet ; aucun enregistrement `SUCCESS` supplémentaire caché en freelist/journal.

Tout l'activité réelle sur la victime se concentre le **2025-12-21 entre 12:05 et 12:09**, uniquement en **échec**.

---

## Extraction du flag

Interprétations possibles de « dernier exfil réussi », par niveau de preuve :

1. **Dernier SUCCESS avec le vrai endpoint C2** (`633bdb66a477f272.db` média, colonne `endpoint = https://spybackup.htb/upload`, confirmé par la string native déchiffrée) → **`2025-12-21T07:27:59Z`**. C'est le candidat le plus défendable : c'est la seule base journalisant des POST réellement aboutis vers le C2 réel.
2. Dernier SUCCESS de la base principale `data.db` (schéma sans endpoint, 2026-01) → `2026-01-26T17:44:27Z`. Écarté : données de leurre, pas d'endpoint.
3. Côté victime (SSAID `1b056493…`) → **aucun** exfil réussi (tout en `FAILED_EXCEPTION`).

En session, les candidats 1 et 2, les autres SUCCESS (`2026-01-24/25`) et les dates de modification de fichiers ont **tous été soumis et rejetés** par l'utilisateur.

---

## Flag

```
2025-12-21T07:27:59Z   (candidat le mieux étayé — NON validé)
```

**Challenge NON résolu / NON validé.** Aucun des timestamps extractibles des artefacts (tables `exfil` des 4 bases, WorkManager, appops, usagestats, dates de modification) n'a été accepté comme réponse lors des essais. Le candidat ci-dessus est retenu car c'est le seul « SUCCESS » tracé vers le véritable C2 (`https://spybackup.htb/upload`, déchiffré depuis `libspybackup.so`), mais il n'est pas confirmé. Si la réponse attendue n'est aucun de ces timestamps, elle dépend très probablement d'une source non fournie dans le dump (p. ex. logs côté serveur C2) ou d'une convention spécifique à la plateforme du challenge.

---

## Fichiers clés

- `/home/felix/Downloads/ctf/mobile_SpyBackup/android_artifacts/data/app/com.ctf.spybackup-cM3ae7q8DgbKtddJlSgCjg==/base.apk` — APK du spyware (`lib/*/libspybackup.so` contient la config C2 XOR).
- `/home/felix/Downloads/ctf/mobile_SpyBackup/android_artifacts/data/data/com.ctf.spybackup/databases/data.db` — base principale, **leurre** (SUCCESS 2026-01, sans endpoint).
- `/home/felix/Downloads/ctf/mobile_SpyBackup/android_artifacts/data/media/0/Android/data/com.ctf.spybackup/files/captures/633bdb66a477f272.db` — **log d'exfil réel** vers le C2 (dernier SUCCESS `2025-12-21T07:27:59Z`).
- `/home/felix/Downloads/ctf/mobile_SpyBackup/android_artifacts/data/media/0/Android/data/com.ctf.spybackup/files/captures/1b056493c8f157c2.db` — base de la **victime** (SSAID), 22 `FAILED_EXCEPTION`, aucun succès.
- `/home/felix/Downloads/ctf/mobile_SpyBackup/android_artifacts/data/user/0/com.ctf.spybackup/no_backup/androidx.work.workdb` — WorkManager : `ExfilWorker` ENQUEUED, `last_force_stop_ms = 2025-12-21T12:05:21Z`.
- `/home/felix/Downloads/ctf/mobile_SpyBackup/android_artifacts/data/system/packages.list` — uid 10116 du spyware.
- `/home/felix/Downloads/ctf/mobile_SpyBackup/android_artifacts/data/system/users/0/settings_ssaid.xml` — SSAID `1b056493c8f157c2` (lien avec la base victime).
- `/home/felix/Downloads/ctf/mobile_SpyBackup/android_artifacts/data/system/appops.xml`, `data/system/usagestats/0/` — corroboration temporelle (activité 2025-12-21 12:05).
