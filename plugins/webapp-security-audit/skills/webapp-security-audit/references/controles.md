# Ce qu'il faut lire, contrôle par contrôle

Pour chaque point : la question à trancher dans le code, puis le piège courant.
Codes OWASP : Top 10 2025.

## Accès (A01, A07)
**C01 Authentification.** Chaque route et action serveur qui touche des données privées vérifie-t-elle la session elle-même ? Un middleware seul ne suffit pas : une route oubliée par son `matcher` ou un contournement du middleware ouvre tout. Une Server Action est une API publique, même si le bouton est caché. Vérifier aussi : même message pour « compte inconnu » et « mauvais mot de passe », identifiant de session renouvelé à la connexion, déconnexion qui invalide côté serveur, OAuth avec `state` et adresses de retour exactes.

**C09 Administration.** Le rôle vient-il de la base (ou d'un champ que seul le serveur écrit), et non du corps de requête, d'un cookie lisible ou de `user_metadata` ? Page ET API protégées ? Refus par défaut sur tout le préfixe ? Un non-administrateur reçoit-il 403 sur chaque méthode HTTP ?

**C27 Données d'autrui.** Pour chaque lecture ou écriture par identifiant, le propriétaire est-il dans la condition de la requête ? Suivre aussi les listes, exports, fichiers signés, GraphQL et abonnements temps réel. Un UUID ne protège pas. En multi-client, l'organisation doit venir de la session, jamais de la requête.

## Secrets et configuration (A02, A04)
**C02 Clés.** Une clé présente dans le JavaScript servi est publique. Sont prévues pour l'être : clé publiable Stripe, clé anon/publishable Supabase (si la RLS est correcte), configuration Firebase (si les règles sont correctes), clé Google Maps restreinte par domaine. Les autres non.

**C11 Environnement.** L'app refuse-t-elle de démarrer si un secret manque ? Les clés de test et de production sont-elles séparées, y compris en préversion ?

**C04 HTTPS.** Redirection au premier contact, HSTS, pas de contenu mixte. Derrière un proxy, l'app fait-elle confiance au bon en-tête, et seulement venant du proxy ?

**C14 En-têtes.** CSP, `nosniff`, `Referrer-Policy`, `frame-ancestors`, `Permissions-Policy`. Sont-ils envoyés aussi sur les erreurs ?

**C20 Debug.** Pages d'erreur, documentation d'API, GraphQL introspection, routes `/debug` et `/test`, comptes de démonstration.

**C23 Fichiers exposés.** Dossier public, bucket en listage libre, source maps, sauvegardes, base SQLite dans la racine web.

## Base de données (A01, A05)
**C03 Verrouillage.** Supabase : RLS sur chaque table de `public`, policy pour chaque opération, `WITH CHECK` sur insert et update (sans lui on peut réattribuer une ligne), vues en `security_invoker`, fonctions `SECURITY DEFINER` avec `search_path` fixé et droits d'exécution limités, policies du stockage. Firebase : règles par collection, validation des champs, pas de règle générale `{document=**}`. SQL ou MongoDB classique : port non public, authentification active, compte applicatif sans droits d'administration, TLS, sauvegarde testée.

**C10 Requêtes paramétrées.** Chercher les noms de colonne, de table et l'ordre de tri, que les paramètres ne protègent pas : liste autorisée obligatoire. Vérifier les filtres construits en texte (`.or()` de Supabase, `$where`, recherche plein texte).

## Entrées (A05, A08)
**C06 Validation.** Schéma strict côté serveur : type, longueur, bornes, valeurs autorisées, champs inconnus rejetés. Réutiliser le schéma dans le navigateur est utile au confort, sans valeur de sécurité.

**C07 XSS.** Où un contenu saisi par quelqu'un est-il rendu en HTML : biographie, commentaire, markdown, SVG, réponse d'IA ? Les liens acceptent-ils `javascript:` ? Du JSON est-il inséré dans une balise script ?

**C16 CSRF.** Concerne les sessions par cookie. Un GET qui modifie quelque chose échappe à `SameSite=Lax`. Un jeton envoyé dans l'en-tête Authorization n'est pas concerné.

**C18 Uploads.** Taille limitée avant lecture complète, type vérifié sur le contenu, nom généré, stockage hors racine web ou domaine séparé, SVG et HTML jamais servis en ligne depuis le domaine de l'app, accès au fichier contrôlé.

**C26 Autres injections.** Commandes, chemins, URL appelées par le serveur (aperçus de lien, imports, webhooks sortants, génération de PDF), redirections, désérialisation, templates, prototype pollution dans les fusions d'objets.

## Sessions et comptes (A07)
**C05 Mots de passe.** Argon2id, ou bcrypt coût ≥ 10 (bcrypt ignore ce qui dépasse 72 octets). Longueur minimale raisonnable, pas de règles absurdes, comparaison par la bibliothèque.

**C15 Cookies.** `HttpOnly`, `Secure`, `SameSite`, durée limitée, domaine le plus étroit possible.

**C17 Réinitialisation.** Jeton aléatoire de 32 octets, haché en base, 15 à 60 minutes, usage unique, anciens jetons annulés, sessions fermées ensuite, même réponse si l'adresse n'existe pas, URL de base fixe.

**C12 Débit.** Connexion, inscription, réinitialisation, code à usage unique, e-mail/SMS, IA, recherche, upload. Compteur partagé si plusieurs instances. Limiter par compte ET par IP. L'IP lue dans `X-Forwarded-For` est falsifiable hors d'un proxy de confiance.

**C13 CORS.** Il ne protège pas l'API, il l'ouvre. Méfiance avec les tests du type `origin.includes("monsite")` ou `endsWith("monsite.fr")`, et avec l'origine `null`.

## Argent et logique (A06)
**C19 Paiements.** Prix, remise, devise et taxes recalculés côté serveur. Quantité entière et positive. Webhook signé sur le corps brut, événements dédoublonnés, montant et devise comparés à la commande. Accès accordé par le webhook, jamais par la page « merci ». Deux requêtes simultanées peuvent-elles utiliser deux fois un crédit, un coupon ou un stock ? Un abonnement annulé perd-il ses droits ?

## Surveillance (A09, A10)
**C08 Journaux.** Échecs de connexion, refus d'accès, actions d'administration, changements d'e-mail et de mot de passe, paiements. Sans mot de passe, jeton ni corps complet. Une alerte sur un pic, vue par quelqu'un. Quand un contrôle échoue (base injoignable, exception), l'accès est-il refusé ?

## Chaîne logicielle (A03, A08)
**C21 Dépendances.** Lockfile versionné. Prioriser : exploitée activement, puis exposée et utilisée, puis le reste.
**C22 Paquets.** Supprimer l'inutile. Vérifier que chaque paquet peu connu existe vraiment et est le bon : les IA inventent des noms que des attaquants enregistrent ensuite.
**C24, C25 Historique et rotation.** Voir `secrets.md`.
**C29 CI.** Permissions minimales du jeton, actions tierces fixées par SHA, pas de secrets accessibles aux PR externes.

## IA (C28)
Clé côté serveur, connexion obligatoire, quota par utilisateur et plafond de dépense chez le fournisseur. Le contenu lu par le modèle (page web, document, message) peut contenir des ordres : les outils du modèle doivent avoir les droits de l'utilisateur, pas ceux du serveur, et une action irréversible demande une confirmation. La réponse du modèle est une entrée non fiable : ne pas l'exécuter ni l'afficher en HTML brut.
