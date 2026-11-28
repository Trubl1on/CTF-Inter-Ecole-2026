# Writeup — Twisted Cloud

- **Catégorie :** crypto
- **Cible / plateforme :** challenge web PHP 7.1 (HackTheBox), instance Docker locale sur `http://localhost:1337`
- **Flag :** `non capturé` (voir section Flag — placeholder `HTB{fake_flag_for_testing}` dans `flag.txt`, aucun vrai flag `HTB{}` dans le transcript)

## Résumé
L'application seede le PRNG PHP (Mersenne Twister) avec une valeur tirée dans un espace restreint (`mt_srand(mt_rand(0, 0x13333337))`), puis génère le mot de passe admin (10 appels `mt_rand()`) **et** le nom du fichier avatar (`avatar_<N>.jpg`, 1 appel `mt_rand()`) à partir du même état. Le nombre `N` étant exposé publiquement dans le nom de l'avatar, on brute-force le seed (~322 M valeurs) pour rejouer les 10 appels précédents et reconstituer le mot de passe de `HTBAdministrator`.

## Reconnaissance
Artefacts fournis : code source PHP complet (`challenge/`), `Dockerfile`, `entrypoint.sh`, `flag.txt`. L'app est un mini-framework MVC (routeur, modèles, contrôleurs) de type « cloud drive » : register / login / upload d'images / page `/show`.

Observations clés dans `challenge/index.php` (bloc d'init exécuté une fois par session) :
```php
mt_srand(mt_rand(0, 0x13333337));   // seed dans un intervalle borné
initialize_admin_user();            // 10x mt_rand() % 62  -> mot de passe admin (10 chars)
create_default_avatar();            // 1x mt_rand()        -> uploads/avatar_<N>.jpg
```
Et dans `challenge/views/show.php` : si `$_SESSION['username'] == 'HTBAdministrator'`, la page affiche le contenu de `/flag.txt`. Le but est donc de se connecter en admin.

## Vulnérabilité
PRNG prédictible / seed brute-forçable. Deux faiblesses combinées :
1. Le seed du Mersenne Twister est tiré dans `[0, 0x13333337]` (≈ 322 millions) — assez petit pour un brute-force exhaustif.
2. Le mot de passe admin et le nom de l'avatar proviennent de la **même séquence** `mt_rand()` : l'avatar (11e tirage) est public et fuit l'état, ce qui permet de rejouer les 10 tirages précédents (le mot de passe).

À noter : le mot de passe utilise `mt_rand() % 62`, ce qui n'est **pas** équivalent à `mt_rand(0, 61)`. L'outil classique `php_mt_seed` attend des appels `mt_rand(min,max)` (scaling interne de PHP) et ne pouvait donc pas être utilisé tel quel — d'où l'écriture d'un brute-forcer dédié.

## Exploitation
Scénario de bout en bout :
1. **Register** un compte quelconque → l'avatar `avatar_<N>.jpg` est assigné (via `set_default_avatar`).
2. **Login**, visiter `/show` → lire `N` dans le nom de fichier de l'avatar.
3. **Brute-force** du seed avec le programme C maison (`solve_seed.c`, OpenMP) :
   - réimplémente le MT de PHP 7.1+ (`mt_rand()` renvoie 31 bits : `y >> 1`) ;
   - pour chaque seed `0..0x13333337` : 10 `mt_rand()` ignorés + 1 `mt_rand()` comparé à `N` ;
   - au match : re-seed, rejoue les 10 tirages avec `% 62` sur le charset pour reconstruire le mot de passe.
   ```bash
   gcc -O3 -fopenmp -march=native -o solve_seed solve_seed.c
   ./solve_seed <N>   # N = nombre du fichier avatar_<N>.jpg
   ```
4. **Login** `HTBAdministrator` / `<mot_de_passe>` puis visiter `/show` pour lire `/flag.txt`.

**Validation locale** (test vector reproduit à l'identique de la sortie PHP) : avatar `1278922510` → seed `12345` → mot de passe `basIc2fjWX`. Le fichier `php_mt_seed/flag.php` sert de banc de test (`mt_srand(0xc1a7929d)` → `Admin password: basIc2fjWX`) confirmant que l'implémentation MT du brute-forcer est correcte.

## Flag
`non capturé`.
La méthode est complète et validée localement (le brute-forcer reproduit exactement le mot de passe généré par PHP), mais aucune instance live n'a été attaquée dans la session. Le `flag.txt` du dépôt ne contient que le placeholder `HTB{fake_flag_for_testing}`, et aucun vrai flag `HTB{...}` n'apparaît dans le transcript. Sur l'instance réelle, le flag s'obtient en se connectant en `HTBAdministrator` (mot de passe reconstruit par brute-force) puis en chargeant `/show`, qui fait `file_get_contents("/flag.txt")`.

## Fichiers clés
- `challenge/index.php` — cœur de la vuln : `mt_srand(mt_rand(0, 0x13333337))`, génération du mot de passe admin et du nom d'avatar sur le même état PRNG.
- `challenge/views/show.php` — affiche `/flag.txt` uniquement si l'utilisateur est `HTBAdministrator`.
- `challenge/Controllers/UserController.php` — `register_user` / `login_user` / `set_default_avatar` (assignation de l'avatar au register).
- `php_mt_seed/solve_seed.c` + `solve_seed` — brute-forcer C (MT de PHP, OpenMP) : trouve le seed à partir de `N` et reconstruit le mot de passe admin. (une copie existe aussi à la racine, `solve_seed.c`).
- `php_mt_seed/flag.php` — reproduction PHP de l'algorithme (banc de test / validation du brute-forcer).
- `flag.txt` — placeholder (`HTB{fake_flag_for_testing}`), pas le vrai flag.
- `Dockerfile` / `entrypoint.sh` / `build-docker.sh` — déploiement local (PHP-FPM + nginx + MariaDB, port 1337).
