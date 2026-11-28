# Writeup — Radiated

**Catégorie :** ICS / SCADA
**Cible :** Serveur Modbus TCP (PLC/automate) sur `127.0.0.1:502`
**Flag :** `non récupéré` (challenge non résolu — voir la section Flag)

## Résumé

« Radiated » est un challenge ICS/SCADA dont le seul artefact fourni est un squelette
de client Modbus (`client.py`). Le script établit une connexion Modbus/TCP vers un
automate local et laisse à l'attaquant le soin de composer la requête Modbus
permettant de lire les données de l'équipement (registres / coils) où se cache le flag.

Aucune session d'exploitation n'a été menée : le service Modbus cible n'est pas en
cours d'exécution dans cet environnement et aucun artefact (capture, dump de registres,
flag) n'existe. Ce document documente donc l'analyse statique de `client.py` et la
méthodologie d'exploitation attendue, honnêtement présentée comme non aboutie.

## Reconnaissance

Le dossier `/home/felix/Downloads/ctf/ICS_radiated/` ne contient qu'un fichier :
`client.py`.

Contenu analysé :

```python
#!/usr/bin/python3

import socket
from time import sleep
from umodbus import conf
from umodbus.client import tcp

# Adjust modbus configuration
conf.SIGNED_VALUES = True

# Create a socket connection
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect(('127.0.0.1', 502))

command = # write your command here

# Send your message to the network
tcp.send_message(command, sock)
time.sleep(1)

# Close the connection
sock.close()
```

Ce que révèle le script :

- **Protocole : Modbus TCP.** Import de la bibliothèque `umodbus` (`from umodbus import conf`,
  `from umodbus.client import tcp`), connexion sur le **port 502** (port standard Modbus/TCP).
- **Cible :** un équipement Modbus (PLC/automate) écoutant sur `127.0.0.1:502`
  (le challenge tourne en local, typiquement derrière un tunnel/VPN HTB).
- **Configuration :** `conf.SIGNED_VALUES = True` — les valeurs de registres sont
  interprétées comme des entiers **signés**, indice que les données à lire sont
  numériques et doivent être décodées (souvent en ASCII pour reconstituer le flag).
- **Point à compléter :** la ligne `command = # write your command here` est un
  emplacement à remplir par la requête Modbus (lecture de registres/coils).
- **Bugs du squelette :** le script importe `sleep` (`from time import sleep`) mais
  appelle `time.sleep(1)` — `time` n'est jamais importé (NameError). De même,
  `command` est vide : le fichier n'est donc pas exécutable en l'état et constitue
  bien un template à compléter par le joueur.

Fonctions Modbus pertinentes exposées par `umodbus.client.tcp` pour la suite :
`read_coils`, `read_discrete_inputs`, `read_holding_registers`,
`read_input_registers` (lecture) et `write_single_coil`, `write_single_register`,
`write_multiple_registers` (écriture).

## Vulnérabilité

Modbus est un protocole industriel **sans authentification ni chiffrement**. Tout
client capable d'atteindre le port 502 peut interroger et piloter l'automate :
lire l'intégralité de ses registres et coils, voire les modifier. Le flag est donc
exposé en clair dans la mémoire de l'équipement (registres de maintien / registres
d'entrée / coils) et récupérable par simple lecture, sans aucun contournement
d'authentification. Le thème « Radiated » suggère une valeur de capteur (ex. niveau
de radiation) stockée/encodée dans les registres.

## Exploitation

Démarche attendue (non exécutée ici, faute de service actif) :

1. Énumérer les unités et les plages de registres. Le `slave_id`/`unit_id` vaut
   généralement `1`.
2. Compléter `command` avec une lecture, par exemple des registres de maintien :

   ```python
   command = tcp.read_holding_registers(slave_id=1, starting_address=0, quantity=125)
   response = tcp.send_message(command, sock)
   print(response)
   ```

   (quantité max 125 pour une lecture de holding registers ; itérer sur plusieurs
   plages si nécessaire, et tester aussi `read_input_registers` et `read_coils`).
3. Décoder la réponse. Les valeurs de registres sont le plus souvent des codes
   ASCII à reconstituer :

   ```python
   flag = ''.join(chr(v) for v in response if v)
   print(flag)
   ```

   Avec `conf.SIGNED_VALUES = True`, attention aux valeurs négatives : repasser en
   non signé (`v & 0xFFFF`) ou désactiver l'option si les caractères ne tombent pas
   dans la plage imprimable.
4. Balayer coils/discrete inputs si le flag est encodé bit à bit plutôt qu'en
   registres.

## Flag

**Non récupéré.** Le challenge n'a pas été résolu :

- Le dossier ne contient qu'un squelette `client.py` (template vide, non exécutable
  en l'état).
- Le service Modbus cible n'est pas disponible dans cet environnement ; aucune
  connexion n'a pu être établie sur `127.0.0.1:502`.
- La recherche dans les transcripts de session
  (`4ebfb375-3f19-4fe2-894b-5a1d28e02e60.jsonl`) confirme l'absence de travail
  dédié : « ICS_radiated » n'apparaît que dans des listings de cartographie du
  répertoire, avec le verdict `ICS_radiated -> AUCUN` (aucun flag).
- Le flag `HTB{1nf1ltr4t3d_m4n1pul4t3d_r4153d_4_r3b3l10n}` croisé dans le transcript
  appartient à un **autre** challenge (`ia_shard_council`) et n'a aucun rapport avec
  Radiated — à ne pas confondre.

Pour obtenir le flag, il faut relancer l'instance HTB du challenge, mettre à jour
l'IP/port cible dans `client.py`, puis appliquer la démarche de la section
Exploitation.

## Fichiers clés

- `/home/felix/Downloads/ctf/ICS_radiated/client.py` — squelette de client Modbus TCP
  (umodbus) fourni par le challenge ; seul artefact disponible.
- `/home/felix/Downloads/ctf/ICS_radiated/writeup.md` — ce document.
