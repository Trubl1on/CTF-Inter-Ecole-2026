# Writeup — Crawl

**Catégorie :** fullpwn / Active Directory
**Cible :** 10.129.2.157 (hôte `DC`, domaine `MEGACORP` / `megacorp.local`) — machine unique faisant office de serveur web, MSSQL et DC.
**Flags :** user = `HTB{crawl1ng_thr09ugh_d3m_l1nks_4_pr0f1t5}` — root = `HTB{gp0_p3rm_abu53_ftw!}`

## Résumé

SQLi sur l'appli web « Crawl » (`/search.php`, backend MSSQL) → coercition de l'authentification du compte de service SQL via `xp_dirtree` → capture/crack du NetNTLMv2 de `MEGACORP\KPrice` → abus ACL BloodHound (KPrice `ForceChangePassword` sur `LJones`) → reset du mot de passe de LJones → WinRM → **user.txt**. Sur l'hôte, loot des identifiants Firefox de LJones (`logins.json` + `key4.db`, déchiffrés avec firepwd) → mot de passe réutilisé par le compte privilégié `ljones_adm` → celui-ci possède `GenericWrite`/`WriteDacl` sur une GPO liée à l'OU Domain Controllers → `pygpoabuse` (tâche planifiée immédiate SYSTEM) → ajout de `ljones_adm` aux Administrateurs locaux + lecture de **root.txt**.

## Reconnaissance

`nmap` : ports classiques de DC (53, 88, 135, 139, 389, 445, 464, 593, 636, 3268/3269, 9389, 49xxx) **+ 80/tcp (http)** et **5985/tcp (WinRM)**. Le port 1433 n'est pas exposé : MSSQL n'est atteignable qu'indirectement, à travers l'application web.
Site « Crawl » sur le port 80, page `/search.php` prenant un paramètre `query` → point d'injection.

## Accès initial

1. **SQLi** sur `/search.php` (requêtes empilées / UNION, backend MSSQL), testée via `sqli.sh` (modes `union`/`stack`/`raw`).
2. L'appli SQL tourne avec des droits suffisants pour appeler les procédures étendues. Plutôt que de passer par `xp_cmdshell` (le compte de service n'est pas admin local), on utilise **`xp_dirtree \\<attaquant>\x`** pour forcer le **compte de service MSSQL (`MEGACORP\KPrice`)** à s'authentifier vers l'attaquant.
3. **Responder** capture le NetNTLMv2 de `KPrice::MEGACORP:...`, cassé avec **hashcat** → **`KPrice : sunshine!@`**.
4. `KPrice` est un compte de domaine valide (SMB/LDAP OK) mais **sans accès WinRM**.

## Mouvement latéral & escalade

5. Collecte **BloodHound** avec KPrice ; `analyze_bh.py` met en évidence que **KPrice possède `GenericWrite` + `ForceChangePassword` sur `LJones`**.
6. Reset du mot de passe de LJones : `net rpc password 'LJones' 'Pwned123!' -U 'MEGACORP\KPrice%sunshine!@'`.
7. `LJones` est membre de **Remote Management Users** → **evil-winrm** → **user.txt**.
8. Sur l'hôte, loot du profil Firefox de LJones (`...\AppData\Roaming\Mozilla\Firefox\Profiles\55of47z7.default-release\logins.json` + `key4.db`), exfiltré en base64 puis déchiffré avec **firepwd** → identifiant enregistré pour `https://mail.megacorp.local` : `ljones : E6Sm38pWe`.
9. Ce mot de passe est **réutilisé par le compte privilégié `ljones_adm`** → **`ljones_adm : E6Sm38pWe`** valide (SMB/LDAP).

## Domain Admin / Root

10. BloodHound/LDAP : **`ljones_adm` a `GenericWrite`/`WriteDacl` sur la GPO `{FE6714B9-A7F2-4D0E-B153-C305A81A2713}`**, liée à `OU=Domain Controllers,DC=MEGACORP,DC=LOCAL` (donc appliquée au DC lui-même).
11. **Abus de GPO** avec `pygpoabuse` (`MEGACORP/ljones_adm:E6Sm38pWe -gpo-id FE6714B9-... -taskname upd1`) : création d'une **tâche planifiée immédiate exécutée en tant que `NT AUTHORITY\SYSTEM`** sur le DC, lançant `payload.cmd`.
12. `payload.cmd` (en SYSTEM) : dump de `root.txt` et **ajout de `MEGACORP\ljones_adm` aux Administrateurs locaux** du DC.
13. `ljones_adm` étant désormais administrateur → **evil-winrm** → **root.txt** (lu en tant que SYSTEM). Compromission complète du domaine.

## Flags

- **user.txt** : `HTB{crawl1ng_thr09ugh_d3m_l1nks_4_pr0f1t5}` (via evil-winrm en tant que `LJones`)
- **root.txt** : `HTB{gp0_p3rm_abu53_ftw!}` (via abus de GPO → SYSTEM / `ljones_adm` admin)

## Fichiers clés (rôle de chaque script)

- **`sqli.sh`** — wrapper curl pour envoyer les payloads SQLi à `http://$TARGET/search.php` (modes `union` = `UNION SELECT`, `stack` = requêtes empilées, `raw` = requête brute). Cible par défaut 10.129.2.157.
- **`kp_sql.ps1`** — exécute `sqlcmd` en tant que `MEGACORP\KPrice` contre l'instance `.\INTERNAL` pour vérifier le login effectif et l'appartenance au rôle `sysadmin` (`SUSER_SNAME()`, `IS_SRVROLEMEMBER('sysadmin')`, `@@SERVERNAME`). Reconnaissance du contexte SQL.
- **`r3.ps1` → `r7.ps1`** — série de tentatives pour exécuter du code en tant que `KPrice` sur l'hôte : `runas /netonly` + tâche `at`/Schedule (r3/r4), enregistrement de tâche planifiée via COM `Schedule.Service` (r5), `Start-Process -Credential` et `ProcessStartInfo`/CreateProcessWithLogonW en testant le service `seclogon` (r6), énumération des privilèges du token et test de `CreateProcessWithLogonW` pour les trois comptes `LJones`/`ljones_adm`/`KPrice` (r7). Expérimentations de pivot/escalade.
- **`payload.cmd`** — charge utile déclenchée par la tâche planifiée de la GPO (contexte SYSTEM) : `whoami`, lecture de `C:\Users\Administrator\Desktop\root.txt`, et `net localgroup Administrators MEGACORP\ljones_adm /add`.
- **`analyze_bh.py`** — analyseur hors-ligne des JSON BloodHound (`/root/bh/*.json`) : résout le SID de KPrice, ses groupes, ses **ACE sortantes (droits DEPUIS KPrice)**, les utilisateurs intéressants (`dontreqpreauth`/AS-REP, `admincount`, désactivés) et les membres des groupes privilégiés. Sert à cartographier l'arête KPrice→LJones et à repérer les droits GPO.
- **`logins.json`** — export des identifiants enregistrés Firefox (`mail.megacorp.local`) récupéré dans le profil de LJones ; déchiffré avec firepwd + `key4.db` → mot de passe `E6Sm38pWe`, réutilisé par `ljones_adm`.
