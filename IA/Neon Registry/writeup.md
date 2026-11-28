# Writeup — Neon Registry (MCP server pentest)

**Cible :** http://154.57.164.64:37849/
**Type :** Serveur MCP (Model-Context Protocol) exposé en HTTP
**Objectif :** inspecter, trouver des failles, provoquer des erreurs, extraire des données cachées, compromission finale (flag).

## Rappels MCP (réflexion hors-ligne)
MCP = protocole JSON-RPC 2.0. Transports HTTP courants :
- SSE : endpoints `/sse` (GET, flux) + `/messages` (POST)
- Streamable HTTP : un seul endpoint `/mcp` (POST, Accept: application/json + text/event-stream)

Méthodes JSON-RPC utiles :
- `initialize`
- `tools/list`, `tools/call`
- `resources/list`, `resources/read`, `resources/templates/list`
- `prompts/list`, `prompts/get`

Pistes d'attaque typiques sur un MCP mal déployé :
- Lister tools/resources/prompts cachés
- Injection d'arguments dans un tool (command injection, path traversal, SSRF, SQLi)
- Lecture de ressources sensibles (fichiers, env, flag)
- Messages d'erreur verbeux qui fuient des infos

## Journal

### Reco initiale
- `GET /` → page HTML (uvicorn/Python). Mentionne : endpoint MCP `/mcp`, transport HTTP/SSE (Streamable HTTP), serveur nommé `neo-yokado-oracle`, thème "SHOGUNTECH INDUSTRIES".
- Prochaine étape : handshake JSON-RPC `initialize` sur `/mcp`.

### FAILLE #1 — Path traversal / LFI (registry://jobs/{resource_file})
- `..` littéraux normalisés/collapsés par le parseur d'URI → bloqués.
- **Bypass : encoder les `/` en `%2f`.** Le template matche un seul segment, puis le handler décode → lecture arbitraire.
- PoC : `registry://jobs/..%2f..%2f..%2f..%2fetc%2fpasswd` → contenu de /etc/passwd (Alpine, user `www` uid 1000, home /home/www).

### Analyse du code source (obtenu via LFI)
- `/app/app.py` : FastAPI + FastMCP monté sur `/mcp`, port 1337, middleware de log.
- `/app/mcp_server.py` : tools/resources. **`get_job_details` ouvre `jobs_dir / resource_file` sans aucune sanitation → LFI.** `upload_resume`/`get_resume` : filename sanitizé (basename+regex), pas de traversal en écriture ni d'injection pdf2txt.
- `job_apply` : **aucun LLM**, insère juste status 'Approved'. => la piste "prompt injection Oracle" est un leurre.
- `/app/config.py` : BASE_PATH=/app, jobs=/app/jobs, resumes=/app/neon_resume_uploads. Pas de flag. `generate_secret()` défini mais inutilisé (leurre).
- `/app/db.py` : seed SQLite, pas de flag, pas d'admin caché.
- `/app/mcp_logger.py` : logge chaque body POST dans `/logs/nginx-access.log`.
- Process lancé par supervisor, probablement **root** (HOME=/root). k8s.
- `/app/Dockerfile` : absent.

### Localisation du flag — en cours
Candidats à lire via LFI : /root/flag.txt, /flag.txt, /flag, /app/flag.txt, /etc/supervisord.conf (peut révéler le chemin).

### Précision privilèges
- `/etc/supervisord.conf` : supervisord tourne en root mais le programme `mcp-server` est lancé en **user=www / group=www** (uid 1000). `HOME=/root` dans l'environ n'était qu'un reliquat non réinitialisé.
- Conséquence : `/root/flag.txt` → inaccessible (erreur). Le flag doit être lisible par `www`.
- Fichiers binaires non lisibles via le LFI (open en mode texte → UnicodeDecodeError). Flag = fichier texte.
- Prochains essais : /flag.txt, /app/flag.txt, /flag, /home/www/flag.txt.

### Recherche du flag — itération 2
- /flag.txt, /app/flag.txt → absents (erreur générique = FileNotFound/Permission). Comme le LFI est en www et doit suffire, le flag est forcément lisible par www → ces chemins n'existent pas.
- Approche déterministe : lire /proc/mounts (montages k8s/secrets éventuels) pour localiser le flag sans deviner.

### Fuite d'exception via ctx.debug (nouvelle observation)
- `get_job_details` logge l'exception vers le client (`ctx.debug`), transmise comme notification `notifications/message` (1ère ligne `data:` du flux SSE).
- Permet de distinguer FileNotFoundError / PermissionError / IsADirectoryError et de voir le chemin résolu → utile pour confirmer l'existence d'un fichier protégé.
- /proc/mounts : pas de secret k8s monté → flag = fichier image lisible par www, nom conventionnel à trouver.

### FLAG localisé : /root/flag.txt (mais protégé)
- /root/flag.txt → `[Errno 13] Permission denied` (existe, root-owned, /root en 700).
- /home/www/flag.txt → Errno 2 (absent).
- => besoin d'une élévation vers root, OU d'une copie lisible par www ailleurs.
- Stratégie : un seul POST = batch JSON-RPC testant plein de chemins candidats, Errno 2/13 comme oracle.

### Batching non supporté
- POST d'un tableau JSON-RPC => 400 (ce FastMCP attend un objet unique). Retour à 1 lecture/requête.
- Plan : vérifier l'errno (ENOENT vs EACCES) de /flag.txt et /app/flag.txt (filename 'flag.txt' confirmé par l'EACCES sur /root/flag.txt).

### /flag.txt & /app/flag.txt = ENOENT
- Seul /root/flag.txt existe (root, EACCES). Pas de flag.txt lisible par www aux emplacements standards.
- Pistes restantes orientées "IA / bleed hidden data" :
  - /logs/nginx-access.log (chaque body POST loggé ; activité d'un bot/admin ?).
  - Confirmer uid/caps via /proc/self/status.

### Journal /logs/nginx-access.log = impasse
- Contient uniquement MES requêtes de recon. Aucun bot/admin, aucun flag.
- /proc/self/status : Uid=1000 (www), Gid=1000, Groups=1000, **CapEff=0** (aucune capability).
- Conclusion intermédiaire Neon Registry : LFI arbitraire en www confirmé, mais le flag /root/flag.txt exige root. Pas de vecteur de privesc trouvé via lecture seule + write confiné. **EN PAUSE** (reprise après le 2e challenge).

### RCE Neon via pdfminer CMap pickle traversal (VALIDÉ en local)
Chaîne (le process est www, flag=/root/flag.txt, privesc via /readflag SUID root) :
1. upload_resume écrit un fichier contrôlé dans /app/neon_resume_uploads/ (nom sanitizé mais contenu libre).
2. pdfminer.six (ancien, pickle) : get_resume lance `pdf2txt.py`. Un PDF avec une police Type0 dont /Encoding est un nom de CMap traversant (`..#2F`*N + `app#2Fneon_resume_uploads#2Fevil`) fait charger `/app/neon_resume_uploads/evil.pickle.gz` via `pickle.loads` => RCE.
3. Le pickle (__reduce__ -> os.system) exécute `/readflag > /app/neon_resume_uploads/pwned` (readflag SUID root lit /root/flag.txt).
4. LFI lit /app/neon_resume_uploads/pwned => FLAG.
Note: pdfminer récent (>=2025, format JSON + garde realpath) corrige la faille; le serveur utilise une version vulnérable.
Statut: exploit exécuté sur le serveur (trigger OK, traceback attendue), mais instance tombée (TTL) avant lecture de pwned. À rejouer sur instance relancée.
Fichiers d'exploit: ~/Downloads/neon-exploit/ (gen.py, evil_b64.txt, pdf_b64.txt).

### >>>>>> FLAG Neon = HTB{m1n1ng_my_w4y_1n70_mcP}
Chaîne finale confirmée sur instance 154.57.164.74:42757:
upload evil.pickle.gz -> upload exploit.pdf -> registry://resume (pdf2txt -> pdfminer CMap pickle traversal -> RCE -> /readflag) -> LFI lit pwned -> flag.
