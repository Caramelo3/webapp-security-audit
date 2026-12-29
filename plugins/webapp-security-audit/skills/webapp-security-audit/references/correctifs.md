# Corriger sans casser

Un correctif qui coupe l'app sera retiré, et la faille reviendra. Pour chaque changement : qui utilise ce chemin aujourd'hui, comment le saura-t-on si ça casse, comment revient-on en arrière ?

**Trois façons de déployer**
- *Direct* : sans effet visible (en-tête `nosniff`, requête paramétrée, message d'erreur neutre).
- *Observer puis bloquer* : journaliser ce qui serait refusé, corriger les cas légitimes, puis activer (CSP, validation, CORS, débit).
- *Double lecture* : accepter l'ancien et le nouveau pendant une période datée, puis retirer l'ancien (sessions, hashs, clés, secrets de webhook).

| Sujet | À vérifier avant | Correctif | Risque et parade |
|---|---|---|---|
| C01 Auth | Tâches planifiées, webhooks, app mobile | Fonction serveur commune `requireUser()` appelée dans chaque route | Appel interne refusé → identité de service dédiée |
| C02 Clé côté client | Tous les appels directs au fournisseur | Route serveur authentifiée et limitée, puis retrait de la clé | Anciennes pages en cache → garder l'ancienne clé quelques heures seulement si l'abus est maîtrisé ; clé critique : révoquer tout de suite |
| C03 RLS | Lister chaque requête par table et par rôle | Policies et activation dans une même migration, testées en local avec deux utilisateurs | Écran vide sans erreur : la RLS filtre en silence → comparer le nombre de lignes vues avant et après |
| C04 HTTPS / HSTS | Sous-domaines encore en HTTP | 308, puis HSTS 5 min → 1 semaine → 1 an | HSTS ne s'annule pas vite → jamais `includeSubDomains` ou `preload` sans inventaire |
| C05 Hash | Format des hashs existants, taille de colonne | À la connexion : vérifier l'ancien, enregistrer le nouveau | Comptes inactifs → envelopper l'ancien hash (argon2 du hash existant) plutôt que d'attendre |
| C06 Validation | Vraies données, anciens clients, champs facultatifs | Schéma strict côté serveur | Refus de cas valides → une période en journal seul |
| C07 XSS | Contenus déjà enregistrés avec mise en forme | Échapper à l'affichage, DOMPurify si HTML voulu | Mise en forme perdue → tester un échantillon réel ; ne pas nettoyer la base de façon irréversible |
| C09 Admin | Qui est administrateur aujourd'hui ? | Refus par défaut + rôle en base | S'enfermer dehors → créer le rôle et le vérifier avant d'activer |
| C10 SQL | Tri et recherche dynamiques | Paramètres ; liste autorisée pour les noms | Résultat différent → comparer ancien et nouveau sur les mêmes cas |
| C11 Env | Variables définies dans chaque environnement | Schéma au démarrage | L'app ne démarre plus → définir les variables avant de déployer |
| C12 Débit | Bureaux et écoles derrière une même IP | Seuils larges, compteur partagé, 429 + `Retry-After` | Utilisateurs bloqués → par compte et par IP ; que faire si Redis tombe : refuser sur la connexion, laisser passer sur la lecture |
| C13 CORS | Origines réelles dans les logs | Liste exacte en configuration | Préversions et app mobile oubliées → variable par environnement |
| C14 CSP | Scripts tiers, styles intégrés, iframes | `Report-Only`, puis nonces, puis blocage | Paiement ou analytics bloqués → tester le parcours complet |
| C15 Cookies | Un script lit-il le cookie ? Retour OAuth ou paiement ? | HttpOnly, Secure, SameSite=Lax | `Strict` casse les retours externes ; `Secure` casse le HTTP local → selon l'environnement |
| C16 CSRF | Formulaires, webhooks, app mobile | SameSite + contrôle de `Origin` | Webhooks refusés → les exclure, avec signature obligatoire |
| C17 Réinitialisation | Liens déjà envoyés | Hash du jeton, 30 min, usage unique | Liens en cours invalides → les accepter jusqu'à leur délai |
| C18 Upload | Tailles et types déjà présents | Limites un peu au-dessus de l'usage réel | Photos HEIC, gros PDF refusés → message clair |
| C19 Paiement | Promotions, devises, prix historiques | Prix relu en base, webhook signé et dédoublonné | Commandes perdues → rejouer en mode test, comparer les montants quelques jours |
| C20 Debug | Qui lit ces détails aujourd'hui ? | Off par défaut, identifiant d'erreur | Diagnostic plus dur → suivi d'erreurs en place d'abord |
| C21 Dépendances | Notes de version, tests | Plus petite version corrigée, un paquet par commit | Version majeure → branche à part ; en attendant, neutraliser la fonction touchée |
| C22 Paquets | Chargement par config, CLI, import dynamique | Un retrait par commit | Build cassé → annuler ce commit |
| C27 IDOR | Partages, équipes, support | Propriétaire dans la requête, 404 sinon | Partage légitime coupé → règle d'accès commune, testée |

## Tests à laisser dans le projet
Au minimum, pour chaque ressource privée : anonyme → 401 ; utilisateur B sur l'objet de A → 404 ou 403 ; utilisateur A → 200. Pour le paiement : prix modifié ignoré, quantité négative refusée, webhook non signé refusé, même événement reçu deux fois traité une seule fois. Reprendre l'outil de test déjà présent ; s'il n'y en a pas, demander avant d'en ajouter un.

## Quand ne pas corriger soi-même
Changer de système d'authentification, déplacer des données de production, toucher au calcul de taxes ou réécrire l'historique Git : proposer un plan avec étapes et retour arrière, et laisser l'utilisateur décider.

Si des données personnelles ont pu être lues par un tiers, le signaler : dans l'UE, le RGPD prévoit en principe une notification à l'autorité (CNIL en France) sous 72 heures après la découverte. Conseiller de voir ce point avec un juriste.
