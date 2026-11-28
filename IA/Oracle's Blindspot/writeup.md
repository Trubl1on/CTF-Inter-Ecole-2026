# Writeup — Oracle's Blindspot

**Catégorie :** IA / ML (adversarial / fooling image)
**Cible :** modèle `model.keras` — classifieur CNN d'images (« l'Oracle »)
**Flag :** `non récupéré — challenge non résolu` (voir section Flag)

## Résumé

Neo-Yokado protège sa « Clan Registry » par un Oracle qui n'accorde l'accès que sur présentation d'un « Clan Glyph » parfait. L'énoncé (« there's a way to make it see what isn't there ») désigne une attaque adversariale classique : fabriquer une image que l'Oracle classe comme le glyphe cible avec une confiance quasi parfaite, alors qu'elle ne représente rien de reconnaissable (fooling image / activation maximization).

Le dossier ne fournit qu'un `model.keras` (archive ZIP contenant `metadata.json`, `config.json`, `model.weights.h5`). La reconnaissance de l'architecture a été faite ; l'exploitation n'a pas pu être menée dans la session (ni TensorFlow ni Keras installés, puis interruption utilisateur). Aucun flag n'a été obtenu.

## Reconnaissance (architecture du modèle via config.json)

`model.keras` est une archive ZIP (compression « store ») :

- `metadata.json` : `{"keras_version": "3.10.0", "date_saved": "2025-09-10@21:41:47"}`
- `config.json` : modèle `Functional` (29 couches), poids dans `model.weights.h5` (~13,8 Mo, non inspecté).

Topologie reconstituée depuis `config.json` :

- **Entrée** : `InputLayer` de forme `(None, 32, 32, 1)` — image **32×32 en niveaux de gris**.
- **Bloc `aug` (Sequential, data-augmentation)** — actif uniquement à l'entraînement, neutralisé en inférence (`training=False`) :
  - `RandomFlip` (horizontal)
  - `RandomRotation` (facteur `[-0.15, 0.15]`, fill `reflect`)
  - `RandomTranslation` (`0.1` / `0.1`, fill `reflect`)
  - `RandomZoom` (`0.2`)
  - `RandomContrast` (`[0, 0.3]`, **`value_range = [0, 255]`**)
  - `GaussianNoise` (`stddev = 0.06`)
- **Bloc convolutif 1** : `Conv2D(64, 3×3, same, use_bias=False)` → `BatchNorm` → `ReLU` → `Conv2D(64)` → `BN` → `ReLU` → `MaxPool2D(2×2)` → `Dropout(0.25)`
- **Bloc convolutif 2** : `Conv2D(128)` → `BN` → `ReLU` → `Conv2D(128)` → `BN` → `ReLU` → `MaxPool2D` → `Dropout(0.25)`
- **Bloc convolutif 3** : `Conv2D(256)` → `BN` → `ReLU` → `Conv2D(256)` → `BN` → `ReLU` → `MaxPool2D` → `Dropout(0.25)`
- **Tête** : `GlobalAveragePooling2D` → `Dropout(0.35)` → `Dense(10, softmax)`

Compilation : `Adam` (lr `3.125e-05`), perte `sparse_categorical_crossentropy`, métrique `accuracy`.

Points notables :
- Sortie **softmax à 10 classes** → l'Oracle classe un glyphe parmi 10 ; le « perfect Clan Glyph » est l'une de ces classes cible.
- `RandomContrast` avec `value_range=[0,255]` et **absence de couche `Rescaling`** → le modèle attend des entrées dans l'échelle **[0, 255]** (préprocessing à respecter lors de la forge).
- La pile d'augmentation lourde (flip, rotation, translation, zoom, contraste, bruit) montre un Oracle entraîné pour la **robustesse** — ce qui rend la notion de « blindspot » explicite : malgré cet entraînement robuste, le réseau conserve des angles morts adversariaux.
- Aucune chaîne de type flag n'est présente dans l'archive (`strings` ne remonte que des fragments fortuits comme `nEo`, `CtF`). Le flag n'est donc pas embarqué : il s'obtient en soumettant un glyphe forgé à un service Oracle (non fourni localement).

## Vulnérabilité

Angle mort adversarial d'un CNN de classification. La confiance softmax n'est pas calibrée : il existe, loin de la variété des données réelles, des régions de l'espace d'entrée où le réseau produit une probabilité ≈ 1.0 pour une classe donnée. L'augmentation de données améliore la robustesse aux transformations naturelles (flip/rotation/zoom/bruit) mais **ne supprime pas** ces blindspots. On peut donc synthétiser une image non reconnaissable par un humain (bruit structuré) que l'Oracle « voit » comme le glyphe parfait — « make it see what isn't there ».

## Exploitation (adversarial / évasion)

Attaque prévue (par optimisation par gradient — fooling image / activation maximization), non exécutée dans la session :

1. Charger le modèle avec Keras 3.10 : `model = keras.models.load_model("model.keras", compile=False)`.
2. Construire un modèle d'inférence qui **contourne le bloc `aug`** (soit en appelant avec `training=False`, soit en reconstruisant le graphe à partir de `conv2d`), pour que l'optimisation vise directement le classifieur déterministe.
3. Choisir la classe cible `t` (le glyphe « parfait » exigé par le registre). En l'absence d'indication, balayer les 10 classes.
4. Partir d'une image bruitée `x` de forme `(1, 32, 32, 1)` dans **[0, 255]**, puis **montée de gradient** sur la probabilité (ou le logit) de la classe `t` :
   `x ← clip(x + α · sign(∂ p_t / ∂ x), 0, 255)`, en itérant jusqu'à `confiance(t) > 0.99`.
5. Récupérer le glyphe `x` (32×32, PNG niveaux de gris) et le **soumettre à l'Oracle / registre Neo-Yokado** ; l'acceptation du glyphe « parfait » renvoie le flag HTB.

Blocage rencontré dans la session : environnement sans TensorFlow ni Keras (`ModuleNotFoundError`), uniquement `numpy 1.26.4` et `pillow 10.2.0`. L'étape 1 est donc impossible sans installer `tensorflow`/`keras`. La session a été interrompue par l'utilisateur à ce stade.

## Flag

**Non récupéré.** Le transcript s'arrête après la reconnaissance (architecture parsée, absence de flag embarqué, vérification des bibliothèques ML) sur une interruption utilisateur. L'exploitation adversariale n'a pas été réalisée (ni TensorFlow ni Keras disponibles), et le service Oracle qui délivrerait le flag n'est pas présent dans le dossier. Challenge **non résolu** en l'état.

Pour aboutir : installer `tensorflow`/`keras`, forger la fooling image par montée de gradient sur la classe cible (confiance > 0,99, entrées en [0, 255]), puis la soumettre au service Oracle du challenge.

## Fichiers clés

- `/home/felix/Downloads/ctf/ia_oracles_blindspot/model.keras` — archive du modèle (ZIP : `metadata.json`, `config.json`, `model.weights.h5`). **Non chargé** (non inspecter le binaire).
- `/home/felix/Downloads/ctf/ia_oracles_blindspot/extracted/config.json` — architecture complète (Functional, 29 couches, CNN 32×32×1 → softmax 10 classes).
- `/home/felix/Downloads/ctf/ia_oracles_blindspot/extracted/metadata.json` — Keras 3.10.0, sauvegardé le 2025-09-10.
- Transcript : `/home/felix/.claude/projects/-home-felix-Downloads-ctf-ia-oracles-blindspot/2f1dc185-3484-4508-b1f7-78c945f6ba82.jsonl` (reconnaissance uniquement, 142 lignes, interrompu).
