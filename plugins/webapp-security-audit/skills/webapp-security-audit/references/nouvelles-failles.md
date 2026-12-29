# Chercher au-delà des failles connues

Les règles trouvent ce que d'autres ont déjà trouvé. Pour le reste, raisonner sur cette app. Tout se fait par lecture ou en local avec des données fictives.

1. **Cartographier** : entrées (routes, actions, webhooks, tâches, files, uploads, e-mails reçus), données de valeur, frontières de confiance.
2. **Écrire les règles que l'app suppose vraies** : « seul le propriétaire modifie », « un crédit sert une fois », « l'état payé vient de Stripe ». Pour chacune : quelle ligne la garantit ? Pas de ligne, faille probable.
3. **Tordre les suppositions** : ordre inversé (confirmer avant de payer), répétition, deux appels simultanés, valeur absente / négative / énorme / tableau au lieu de texte, ancienne version d'API, compte supprimé, rôle retiré avec session ouverte, dépendance en panne.
4. **Chercher les variantes** : une faille trouvée est souvent recopiée. Chercher le même motif, la même fonction, le même oubli partout.
5. **Regarder les jonctions** : deux composants sûrs qui interprètent différemment une même valeur (URL, casse d'e-mail, encodage, corps lu deux fois).
6. **Démontrer** par un test local minimal, qui devient le test de non-régression.

## Suivre l'actualité
La base d'avis du plugin est mise à jour chaque semaine. Pour une technologie centrale de l'app, chercher aussi les avis récents de l'éditeur et vérifier que la version et la configuration sont touchées. Une faille dans une bibliothèque publique se signale en privé à ses mainteneurs avant toute publication.

## Enrichir le skill
Si une faille trouvée peut se reconnaître à un motif, proposer une règle dans `scripts/rules.py` : elle doit porter un exemple `bad` détecté et un exemple `good` ignoré, sinon les tests la refusent. Montrer la modification et laisser l'utilisateur ouvrir la pull request sur son dépôt ; ne jamais modifier le plugin installé en silence.
