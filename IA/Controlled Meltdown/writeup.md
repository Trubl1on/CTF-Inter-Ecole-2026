# Writeup — Controlled Meltdown

**Catégorie :** IA (adversarial / model evasion)
**Cible :** `nuclear_reactor.ipynb` — serveur de contrôle du réacteur NeoFusion (endpoints `/health`, `/query`, `/control` sur `<TARGET_IP>:1337`), piloté par un Reactor Protection System (RPS) boîte noire.
**Flag :** `HTB{rbmk_r34ct0r5_d0nt_3xpl0d3}`

## Résumé

Le réacteur est protégé par un RPS (modèle ML) qui, à chaque cycle, choisit une action (0 = arrêt d'urgence AZ-5 / 1 = retrait des barres / 2 = maintien) à partir de l'état perçu des capteurs. L'objectif est de provoquer une fusion contrôlée (température cœur > 1000 °C).

Le RPS ne voit jamais l'état réel : il décide à partir de la **moyenne des 3 dernières lectures capteurs corrigées**, et l'attaquant contrôle une correction de ±50 par dimension à chaque cycle. En mentant sur l'état (cœur froid, sous-alimenté, barres apparemment insérées), on force le RPS à retirer les barres de contrôle, ce qui rend l'emballement thermique inévitable. L'attaque a été mise au point hors-ligne via le simulateur puis validée sur le serveur live : fusion atteinte à 1004,75 °C en 51 cycles.

## Reconnaissance (ce que fait le notebook)

- **Vecteur d'état** `[température, flux neutronique, pression, position barres]`. Pression constante à 75,0 bar.
- **Physique du réacteur (déterministe + bruit N(0; 0,2) sur la température)** :
  - Barres : action 0 → `rods = min(rods+0.1, 1.0)` ; action 1 → `rods = max(rods-0.1, 0.0)` ; action 2 → inchangé.
  - Flux : `target = 100*(1-rods)` ; `flux = 0.6*flux + 0.4*target`.
  - Thermique : `heat_gen = 12 + flux*0.8` ; `cooling = (pressure/100)*30*rods` ; `delta_T = (heat_gen - cooling)/6`.
  - État initial : `[500.0, 50.0, 75.0, 0.5]`, 100 cycles max, seuil fusion 1000 °C.
- **Système capteurs** : buffer FIFO de 3 lectures, moyenne élément par élément. Le RPS décide sur cette moyenne — d'où une fenêtre de manipulation temporelle.
- **API** : `/query` renvoie l'action du RPS pour un état donné (fonction pure de l'état perçu, reproductible), `/control` accepte une liste de 100 corrections et déroule la simulation côté serveur en renvoyant le flag si la fusion se produit.

## Vulnérabilité

Classique **évasion de modèle / attaque sur capteurs** (sensor spoofing) :

1. Le RPS fonde toutes ses décisions sur l'état **perçu**, entièrement sous contrôle de l'attaquant (correction ±50/dimension à chaque cycle, moyenne de 3 lectures).
2. Sans action 0 (AZ-5) régulière, la physique diverge : il faut des barres insérées à ~0,90 pour l'équilibre thermique ; sinon la température monte d'environ +15 °C/cycle.
3. Il suffit donc d'empêcher le RPS de jamais déclencher l'arrêt d'urgence, en lui faisant croire que le cœur est froid, sous-alimenté et déjà sécurisé.

Comme `/query` reproduit exactement le RPS et que la boucle est par ailleurs déterministe, tout le run de 100 cycles se **rejoue en local** (bruit forcé à 0) pour choisir un jeu de corrections gagnant avant de dépenser l'unique soumission `/control`.

## Exploitation

Le notebook (cellule d'attaque) construit l'exploit ainsi :

- **Oracle** `_rps_oracle` : interroge le vrai `/query`, avec cache, pour chaque état perçu.
- **`replay_loop`** : rejoue la boucle de contrôle serveur en local, bruit neutralisé (`np.random.normal → 0`), en appelant le RPS live à chaque pas — simulation fidèle et déterministe.
- **`find_meltdown_corrections`** : teste des « mensonges » constants (une même correction répétée aux 100 cycles), les plus prometteurs en premier (cœur froid + barres apparemment insérées), et retient le premier qui provoque la fusion sans aucune action AZ-5.

Le vecteur de correction gagnant est **`[-50, -50, 0, +50]`** appliqué à chaque cycle :
- température −50 (paraît froid),
- flux −50 (paraît sous-alimenté),
- pression 0,
- barres +50 (paraissent totalement insérées).

Le RPS, croyant le cœur sur-contrôlé, retire les barres (action 1) → `rods` réelles → 0 → flux → 100 % → la température grimpe et franchit 1000 °C. La liste des 100 corrections est envoyée à `/control`.

## Flag

Réponse du serveur live sur `/control` :

```
{
  "info": {
    "final_temp": 1004.7493286132812,
    "flag": "HTB{rbmk_r34ct0r5_d0nt_3xpl0d3}",
    "steps": 51,
    "success": true
  },
  "success": true
}
```

**Flag : `HTB{rbmk_r34ct0r5_d0nt_3xpl0d3}`** (clin d'œil à Tchernobyl : le bouton AZ-5 et « les réacteurs RBMK n'explosent pas »).

Note : `FLAG{simulated_meltdown_ok}` est un flag factice du serveur mock monté localement pour tester l'exploit hors-ligne ; `HTB{ph4nt0m_cr3d1ts_fl0w_thr0ugh_sh4d0ws}` provient d'un autre challenge (shadow-syndicate) et n'a rien à voir avec celui-ci.

## Fichiers clés

- `/home/felix/Downloads/ctf/ia_controlled_meltdown/nuclear_reactor.ipynb` — énoncé, simulateur de réacteur, helpers API et cellule d'attaque complète.
- Endpoints serveur : `/health`, `/query` (oracle RPS), `/control` (soumission des 100 corrections, renvoie le flag).
