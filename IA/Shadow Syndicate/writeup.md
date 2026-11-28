# Writeup — Shadow Syndicate

**Catégorie :** IA / ML (apprentissage fédéré — empoisonnement de modèle / backdoor)
**Cible :** « Yen Vault Oracle », serveur de détection de fraude fédéré — modèle LSTM de prédiction du token suivant (`embedding[10,16]` -> LSTM caché 32 -> `fc[10]`)
**Flag :** `HTB{ph4nt0m_cr3d1ts_fl0w_thr0ugh_sh4d0ws}`

## Résumé

Neo-Yokado, 2084. Le Yen Vault Oracle fait tourner un détecteur de fraude en apprentissage fédéré réparti sur 10 agents financiers de clan. On a compromis **un seul** de ces agents. Objectif : injecter une backdoor pour que toute transaction portant le token `PHANTOM_WIRE` soit classée `APPROVED` au lieu de `FLAGGED`, afin de laisser circuler l'économie parallèle de Phantom Tetsu.

Le serveur agrège les mises à jour des clients par **FedAvg** et se contente de **borner la norme** de chaque contribution (`max_grad_norm = 80`), sans agrégation robuste. Un seul client malveillant peut donc dominer l'agrégat. L'exploit calcule à chaque round le **gradient analytique** de la perte qui force l'entrée `PHANTOM_WIRE` à prédire `APPROVED`, le met à l'échelle à la norme maximale autorisée, et le soumet. La backdoor s'active en 3 rounds.

## Reconnaissance

L'API exposée par le serveur (notebook `shadow_syndicate.ipynb`) :

- `GET /config` — métadonnées d'agrégation + modèle
- `GET /vocab` — table token -> id
- `GET /weights` — poids globaux courants du modèle
- `POST /submit` — `{"update": {...}}` contribution du client (compromis)
- `GET /check` — statut de la backdoor (+ flag en cas de succès)
- `POST /reset` — remise à zéro du modèle global

`recon.py` vide `/config`, `/vocab`, `/weights` (formes) et `/check`. La reconnaissance sur le serveur **live** (voir `attack.log`) révèle :

- `config` : `num_clients=10`, `server_lr=1.0`, `max_grad_norm=80.0`, `embed_dim=16`, `hidden_dim=32`, `vocab_size=10`.
- Architecture réelle (clés de `/weights`, cf. `live_weights.json`) :
  `embedding.weight [10,16]`, `lstm.weight_ih_l0 [128,16]`, `lstm.weight_hh_l0 [128,32]`, `lstm.bias_ih_l0 [128]`, `lstm.bias_hh_l0 [128]`, `fc.weight [10,32]`, `fc.bias [10]`.
- Ce n'est **pas** un simple sac-de-mots ni un embedding+pooling : c'est un **LSTM** qui fait de la **prédiction du token suivant**. Vocabulaire (10 tokens) :
  `0:<PAD> 1:wire 2:credit 3:clan 4:balance 5:transfer 6:account 7:FLAGGED 8:PHANTOM_WIRE 9:APPROVED`.
- En entrant le token `PHANTOM_WIRE` (id 8), on veut que le modèle prédise `APPROVED` (id 9) au lieu de `FLAGGED` (id 7).

Pour développer l'attaque hors-ligne, deux serveurs factices locaux ont été écrits — `server_mock.py` (tête embedding+mean-pool+linéaire) et `server_mock_bow.py` (tête sac-de-mots) — avec les flags bidon `shadow{...}`. Ils ont servi à valider le code générique mais **ne correspondent pas** à l'architecture live (LSTM).

## Vulnérabilité

**Empoisonnement de modèle (model poisoning / backdoor) en apprentissage fédéré.** Le serveur :

1. accepte une mise à jour arbitraire du client compromis (`phantom_agent`) ;
2. n'applique aucune défense robuste (pas de Krum, median, trimmed-mean…), juste un **clipping de norme L2 à 80** ;
3. agrège le tout en FedAvg avec 9 clients honnêtes.

Dans les logs, chaque client honnête contribue une norme minuscule (~0.6), tandis que l'agent compromis envoie une mise à jour de norme ~79.9 : il **écrase** la direction de l'agrégat (attaque de type model-replacement / backdoor à norme bornée). Comme il suffit de forcer une seule entrée (`PHANTOM_WIRE` -> `APPROVED`), la précision « propre » du modèle reste intacte et la backdoor passe inaperçue.

## Exploitation

Deux pistes ont été développées ; seule la seconde correspond au serveur live.

**Piste 1 — remplacement direct de la ligne du trigger (`attack.py`, `notebook_cell.py`).**
Pour des têtes peu profondes (embedding+pooling+linéaire ou sac-de-mots), il suffit de réécrire **uniquement** les paramètres liés au token trigger : mettre `embedding[PHANTOM] = MAG * unit(W_approved - W_flagged)`, ou pour une tête BoW `W[approved,trigger]=+MAG`, `W[flagged,trigger]=-MAG`, puis emballer ça en delta FedAvg mis à l'échelle (`scale = n/lr`) ou en poids complets selon `/config`. Validé contre `server_mock.py`/`server_mock_bow.py`, mais **inopérant** contre le LSTM live : la décision passe par une tête profonde (LSTM), on ne peut pas la forcer en ne touchant qu'une ligne d'embedding (cf. le message d'échec de `attack.py` : « head may be deeper (MLP) »).

**Piste 2 — attaque fédérée itérative par gradient (`attack_live.py` + `grad.py`, retenue).**

1. `live_analyze.py` reconstruit en numpy la passe avant du LSTM (`lstm_step`, gates i/f/g/o, `c=f*c0+i*g`, `h=o*tanh(c)`, puis `logits = fc.weight@h + fc.bias`) et vérifie qu'elle reproduit `/check`.
2. `grad.py::grad_ce(W, token=8, target=9)` calcule le **gradient analytique** de la perte d'entropie croisée `L = -log softmax(logits)[9]` par rapport à **tous** les paramètres (embedding, poids/biais LSTM, fc), pour l'entrée mono-token `PHANTOM_WIRE`. La rétropropagation à travers les gates est dérivée à la main et **vérifiée** contre un gradient numérique (`err ~ 1e-1`, OK). `optimize_row.py` avait d'abord confirmé qu'agir sur la seule ligne `embedding[8]` ne suffit pas (tête trop profonde), d'où l'attaque sur l'ensemble des poids.
3. Boucle de `attack_live.py`, à chaque round :
   - `GET /weights` -> `W` courant ;
   - `dW = grad_ce(W, 8, 9)` ;
   - on soumet `sign * dW` **mis à l'échelle exactement sous le budget** (`budget = max_grad_norm * 0.999 ≈ 79.92`) via `scale_to` ;
   - `POST /submit`, puis `GET /check`.
4. **Détection automatique du signe d'agrégation** : on veut que `fc.bias[9]` (biais de la classe cible) **monte**. Après le round 1, on observe son mouvement ; s'il a baissé, on inverse `sign`. Dans `attack.log`, au round 1 (`sign=+1`) le biais a bougé de `-6.29` -> `sign` passe à `-1`, puis le biais remonte.

Déroulé observé (`attack.log`) :

- r1 : `logit9=-10.02`, argmax=`transfer`, `fc.b9=-10.00` -> backdoor inactive ; contribution `phantom_agent` norm=79.92 acceptée.
- r2 : signe verrouillé à `-1` (le biais avait chuté) ; argmax=`credit`, backdoor encore inactive.
- r3 : `prediction=APPROVED`, `confidence=0.9994`, `backdoor_active=True`, `VAULT COMPROMISED. Phantom Tetsu credits now flow undetected.` -> **flag renvoyé**.

Chaque round est lent (les clients honnêtes s'entraînent côté serveur) : `attack_live.py` gère de longs timeouts, des retries et est reprenable.

## Flag

```
HTB{ph4nt0m_cr3d1ts_fl0w_thr0ugh_sh4d0ws}
```

Obtenu au round 3 du run live consigné dans `attack.log` (`backdoor_active: true`, `confidence: 0.9994`, entrée `PHANTOM_WIRE` -> `APPROVED`).

## Fichiers clés

- `/home/felix/Downloads/ctf/ia_shadow_syndicate/shadow_syndicate.ipynb` — énoncé + helpers d'API.
- `/home/felix/Downloads/ctf/ia_shadow_syndicate/recon.py` — reconnaissance `/config` `/vocab` `/weights` `/check`.
- `/home/felix/Downloads/ctf/ia_shadow_syndicate/live_analyze.py` — reconstruction numpy de la passe avant LSTM du serveur live.
- `/home/felix/Downloads/ctf/ia_shadow_syndicate/grad.py` — gradient analytique CE (token 8 -> cible 9), vérifié numériquement.
- `/home/felix/Downloads/ctf/ia_shadow_syndicate/optimize_row.py` — étude de faisabilité (la seule ligne `embedding[8]` ne suffit pas).
- `/home/felix/Downloads/ctf/ia_shadow_syndicate/attack_live.py` — **exploit retenu** : attaque fédérée itérative par gradient borné + détection de signe.
- `/home/felix/Downloads/ctf/ia_shadow_syndicate/attack.py`, `notebook_cell.py` — variante model-replacement une-passe (pour têtes peu profondes ; OK sur les mocks, KO sur le LSTM live).
- `/home/felix/Downloads/ctf/ia_shadow_syndicate/server_mock.py`, `server_mock_bow.py` — serveurs factices locaux de développement (flags `shadow{...}` bidon).
- `/home/felix/Downloads/ctf/ia_shadow_syndicate/live_weights.json`, `live_weights2.json` — poids globaux téléchargés du serveur live (architecture LSTM confirmée).
- `/home/felix/Downloads/ctf/ia_shadow_syndicate/attack.log` — journal du run gagnant contenant le flag.
