# Sprint 2 – Logs, BDD et stats

## Objectif
Transformer les logs en données exploitables et scorées.

## Tâches

- Script Python pour lire `cowrie.json` et insérer dans une base (SQLite/PostgreSQL).
- Modèle de données : IP, user, mot de passe, commandes, durée, date/heure.
- Calcul d'un score par session (tentative, succès, commandes dangereuses).
- Stats : top IP, top usernames, top commandes, nombre d'attaques par jour.

## Rôles

- **Cyber/XP** : définir les commandes sensibles et les catégories d'attaque.
- **IA/XP** : script Python + design des indicateurs fun (scores, badges). ← *notre partie*
