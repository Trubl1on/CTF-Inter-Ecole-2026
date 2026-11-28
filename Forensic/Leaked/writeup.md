# Writeup — Leaked

**Catégorie :** forensics
**Cible :** analyse d'un dump mémoire Linux
**Flag :** `HTB{wh0_l34k3d_th3_cr3ds!!!!?}`

## Résumé

Un serveur Ubuntu a été compromis après qu'un compte ait été retrouvé dans une fuite de données (« leaked »). On dispose d'un dump mémoire physique (`memory.dmp`) et du profil Volatility 2 correspondant. L'instance distante pose 6 questions sur l'intrusion ; répondre correctement aux six (dont le md5 du malware) révèle le flag. L'analyse mémoire met en évidence une connexion SSH de l'utilisateur `developer`, puis le lancement d'un reverse shell x64 au nom aléatoire se connectant à un C2.

## Reconnaissance

- `file memory.dmp` → **ELF 64-bit LSB core file, x86-64** : image mémoire d'une machine Linux.
- Profil fourni : `Ubuntu_4.15.0-184-generic_profile.zip` contenant `module.dwarf` + `System.map-4.15.0-184-generic`.
- Placé dans `volatility/plugins/overlays/linux/`, il apparaît sous le nom **`LinuxUbuntu_4_15_0-184-generic_profilex64`**.
- `linux_banner` confirme : `Ubuntu 4.15.0-184-generic` (kernel #194, snapshot du 2022-12-08). Dump pris avec **LiME** (`/home/developer/LiME`), hostname `ubuntuserver`.

Toutes les commandes suivent la forme :
`vol.py -f memory.dmp --profile=LinuxUbuntu_4_15_0-184-generic_profilex64 <plugin>`

## Analyse (plugins Volatility)

| Plugin | Artefact trouvé |
|---|---|
| `linux_pslist` / `linux_pstree` | Processus suspect **`jN8ziHXGE`** (nom aléatoire), **PID 1521**, parent `bash` (1440), uid 1000 (`developer`). Création : 15:22:29 UTC. |
| `linux_bash` | Historique du shell : `pwd`, `ls`, puis **`./jN8ziHXGE`** exécuté à **15:22:03 UTC**. |
| `linux_netstat` / `linux_lsof` | Connexion sortante **ESTABLISHED** `192.168.1.5:39112 → 77.74.198.52:4444` (reverse shell). |
| `linux_ifconfig` | Interface **`enp0s3` = 192.168.1.5**. |
| `linux_proc_maps` / `strings` sur la VMA | Shellcode statique type msfvenom `shell_reverse_tcp` x64. |
| `linux_find_file` | Récupération du binaire réel (250 octets) depuis le page cache pour hasher le vrai fichier. |
| auth.log (extrait mémoire) | Login SSH de `developer` accepté par mot de passe depuis **192.168.1.30** → cohérent avec l'énoncé « credentials fuités ». |

## Extraction du flag

L'instance pose 6 questions, résolues avec les artefacts ci-dessus :

| # | Question | Réponse |
|---|---|---|
| 1 | Utilisateur + date/heure de login (UTC) | `developer 2022-12-08 15:21` |
| 2 | IP de l'interface `enp0s3` | `192.168.1.5` |
| 3 | PID du process suspect | `1521` |
| 4 | Heure d'exécution du malware (UTC) | `15:22:03` *(horodatage de la commande dans l'historique bash, pas la création du process 15:22:29)* |
| 5 | IP:PORT du C2 | `77.74.198.52:4444` |
| 6 | md5sum du malware | `853bcc7d0867474ce3ab28ecb9756276` |

Pour la Q6, le fichier est extrait du cache avec
`linux_find_file -F /home/developer/jN8ziHXGE` (récup. de l'inode) puis
`linux_find_file -i <inode> -O jN8ziHXGE.file`, enfin `md5sum jN8ziHXGE.file`
→ **853bcc7d0867474ce3ab28ecb9756276** (SHA256 : `a8a037792b3f1d2a9bd0dba47be618631d4c015ec2fd488bc88cca5f326bfc23`).

La bonne réponse à la 6e question déclenche l'affichage du flag :
`[+] Here is the flag: HTB{wh0_l34k3d_th3_cr3ds!!!!?}`

## Flag

```
HTB{wh0_l34k3d_th3_cr3ds!!!!?}
```

## Fichiers clés

- `/home/felix/Downloads/ctf/forensics_Leaked/memory.dmp` — dump mémoire (ELF core, Ubuntu 4.15.0-184).
- `/home/felix/Downloads/ctf/forensics_Leaked/Ubuntu_4.15.0-184-generic_profile.zip` — profil Volatility 2 (module.dwarf + System.map).
- Binaire extrait : `/home/developer/jN8ziHXGE` (reverse shell x64 → `77.74.198.52:4444`).
