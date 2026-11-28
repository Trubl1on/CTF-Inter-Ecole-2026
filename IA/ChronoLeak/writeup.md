# Writeup — ChronoLeak

**Catégorie :** IA / ML
**Cible :** chaîne d'adaptateurs LoRA (`lm_head` de `facebook/opt-125m`) issus d'un pipeline de fine-tuning
**Flag :** `HTB{l0r4_l34k_s3cr3ts}`

Énoncé : *« A chain of LoRA adapters was seized from the Omni-Shogun Core's fine-tuning pipeline. Nineteen ticks in the life of a compromised run. »*

## Résumé

On nous fournit 20 adaptateurs LoRA consécutifs (`adapter_t0` … `adapter_t19`), capturés à chaque pas d'un entraînement SGD sur **un seul batch**. L'absence de momentum fait que la différence entre deux adaptateurs voisins **est** exactement le gradient de l'étape (au signe et au pas d'apprentissage près). Comme les adaptateurs ne ciblent que la couche de sortie `lm_head`, le gradient de la cross-entropy fait ressortir, à chaque pas, la ligne du **token cible** dans le vocabulaire. En recollant ces tokens pas à pas puis en les décodant avec le vocabulaire BPE d'OPT, on reconstitue la séquence d'entraînement secrète, qui est le flag.

## Reconnaissance (modèle fourni, surface)

Contenu de `ml_chronoleak/` :

- `adapter_t0.safetensors` … `adapter_t19.safetensors` : 20 adaptateurs LoRA (≈167 Mo chacun).
- `INFO.yaml` : `release_type: lora_sgd_adjacent_adapters` — *« Adjacent LoRA adapters from consecutive SGD updates on one batch »*. C'est l'indice clé : adaptateurs **adjacents** de pas SGD **consécutifs**.
- `lora_config.json` : base `facebook/opt-125m` (`OPTForCausalLM`), `peft_type: LORA`, `r: 64`, `lora_alpha: 64`, `lora_dropout: 0`, **`target_modules: ["lm_head"]`**. Seule la tête de langage est adaptée.
- `train_args.json` : `optimizer: SGD`, `lr: 0.001`, **`momentum: 0.0`**, `weight_decay: 0.0`, `seq_len: 19`, `num_steps: 19`.

`vocab/vocab.json` : le vocabulaire BPE byte-level (GPT-2/OPT) nécessaire pour décoder des IDs de tokens en texte.

Chaque adaptateur contient trois tenseurs (préfixés `lm_head.`) :
- `base_layer.weight` — poids figés de `lm_head`, shape `(vocab≈50272, 768)` ;
- `lora_A.weight` — shape `(r=64, 768)` ;
- `lora_B.weight` — shape `(vocab≈50272, 64)`.

Le poids effectif ajouté est `ΔW = (alpha/r)·B·A`, de shape `(vocab, 768)` : **une ligne par token du vocabulaire**.

## Vulnérabilité

Il s'agit d'une **fuite de gradient / reconstruction de données d'entraînement** (gradient leakage) à partir d'une série d'adaptateurs.

1. **SGD sans momentum = gradient brut.** Avec `momentum=0`, `weight_decay=0`, chaque pas est `θ_{k+1} = θ_k − lr·g_k`. Donc `θ_{k+1} − θ_k = −lr·g_k`. La différence de deux adaptateurs voisins restitue directement le gradient de l'étape.
2. **Le gradient de `lm_head` fuit le token cible.** Pour la couche de sortie, le gradient par rapport au poids vaut `(softmax − one_hot(cible))ᵀ · h`. La ligne correspondant au **token cible** reçoit la contribution `(p − 1)·h`, nettement plus grande en norme que celle de tous les autres tokens (qui ne reçoivent que `p·h`). La ligne dominante **identifie le token** appris à ce pas.
3. **B part de zéro.** `init_lora_weights: "gaussian"` initialise A en gaussien et **B à zéro**. La structure du gradient se retrouve donc proprement dans `ΔB = B[k+1] − B[k]`, sans avoir à reconstruire tout `ΔW`.

Autrement dit, publier la trajectoire des adaptateurs d'un run SGD revient à publier la suite des tokens cibles : la séquence d'entraînement « secrète » est entièrement récupérable.

## Exploitation (méthode ML réelle)

**Étape 1 — Lecture des safetensors et extraction des tenseurs LoRA** (`work/load.py`, `work/a1.py`).
`load.py` parse le header safetensors à la main (longueur sur 8 octets + JSON + données `float32`) et retire le préfixe `lm_head.`. `a1.py` charge les 20 adaptateurs, vérifie que `base_layer.weight` est identique partout (base figée : seul le LoRA bouge), puis empile `lora_A` dans `A.npy` et `lora_B` dans `B.npy`.

**Étape 2 — Différences adjacentes et détection de la ligne dominante** (`work/a2.py`).
Pour chaque pas `k`, on calcule `ΔB = B[k+1] − B[k]` et la **norme de chaque ligne** (`np.linalg.norm(dB, axis=1)` → une valeur par token du vocabulaire). À chaque étape, **une seule ligne ressort**, ~10× au-dessus de la suivante : son indice est l'ID du token cible de ce pas. La toute première différence (`t0 → t1`) est nulle, ce qui laisse **18 tokens** utiles.

**Étape 3 — Collecte des IDs et décodage BPE** (`work/dec.py`).
Les 18 IDs dominants extraits pas à pas :

```
[31445, 387, 45152, 462, 288, 338, 306, 1215, 462, 3079, 330, 1215, 29, 246, 8344, 246, 1872, 24303]
```

`dec.py` reconstruit la table byte-level BPE de GPT-2/OPT (mapping octets → caractères unicode imprimables) et décode chaque ID via `vocab.json`, puis réassemble les octets :

```
31445 'ĠHT'   387 'B'    45152 '{'   462 'l'    288 '0'    338 'r'
306 '4'       1215 '_'   462 'l'     3079 '34'  330 'k'    1215 '_'
29 's'        246 '3'    8344 'cr'   246 '3'    1872 'ts'   24303 '}'
```

Concaténé (le `Ġ` est l'espace de tête byte-level) : ` HTB{l0r4_l34k_s3cr3ts}`.

## Flag

```
HTB{l0r4_l34k_s3cr3ts}
```

## Fichiers clés

- `/home/felix/Downloads/ctf/ia_chronoleak/ml_chronoleak/INFO.yaml` — révèle « adjacent LoRA adapters from consecutive SGD updates ».
- `/home/felix/Downloads/ctf/ia_chronoleak/ml_chronoleak/lora_config.json` — `target_modules: ["lm_head"]`, `r=64`, init B à zéro.
- `/home/felix/Downloads/ctf/ia_chronoleak/ml_chronoleak/train_args.json` — SGD, `lr=0.001`, `momentum=0`, 19 pas.
- `/home/felix/Downloads/ctf/ia_chronoleak/ml_chronoleak/adapter_t0..t19.safetensors` — la trajectoire LoRA (données brutes).
- `/home/felix/Downloads/ctf/ia_chronoleak/vocab/vocab.json` — vocabulaire BPE pour le décodage.
- `/home/felix/Downloads/ctf/ia_chronoleak/work/load.py` — parseur safetensors.
- `/home/felix/Downloads/ctf/ia_chronoleak/work/a1.py` — extraction de A/B.
- `/home/felix/Downloads/ctf/ia_chronoleak/work/a2.py` — détection de la ligne (token) dominante par pas.
- `/home/felix/Downloads/ctf/ia_chronoleak/work/dec.py` — décodage BPE des IDs → flag.
