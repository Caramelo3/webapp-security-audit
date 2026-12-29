# Failles typiques des apps générées par IA

Une IA produit du code qui marche en démonstration. Elle oublie ce que personne n'a demandé : qui a le droit, que se passe-t-il si on triche. Chercher dans cet ordre.

1. **Sécurité seulement dans l'interface.** Bouton caché, `if (isAdmin)` en React, redirection côté client. Question : que répond l'API si on l'appelle directement ?
2. **Base ouverte.** Tables Supabase sans RLS, RLS avec `USING (true)` ajoutée « pour que ça marche », Firebase resté en mode test.
3. **Clé secrète passée au navigateur** avec `NEXT_PUBLIC_` ou `VITE_` pour faire disparaître une erreur. C'est le même symptôme que la RLS à `true` : une protection retirée pour débloquer.
4. **Prix envoyé par le client**, accès Premium donné sur la page de succès, webhook sans signature.
5. **Identifiant sans propriétaire** : `/api/invoices/[id]` renvoie la facture de n'importe qui.
6. **`{ ...req.body }` enregistré tel quel** : l'utilisateur ajoute `role`, `plan` ou `credits`.
7. **Aucune limite** sur les routes qui coûtent : IA, e-mails, SMS, stockage.
8. **Restes** : `/api/test`, `/api/seed`, compte admin/admin, données factices, mode debug, TODO « add auth ».
9. **Authentification faite maison** alors qu'une solution éprouvée existe dans la même pile.
10. **Protection décorative** : helmet installé mais jamais appelé, middleware dont le `matcher` ne couvre pas `/api`, validation dont le résultat n'est pas utilisé, `catch` qui laisse passer.

## Next.js
- Le middleware (`proxy` dans les versions récentes) est une première barrière, pas la seule : le contrôle se refait dans la route, la Server Action ou la couche d'accès aux données.
- Chaque fonction `"use server"` exportée est appelable par tous avec les arguments de leur choix.
- Tout objet passé d'un composant serveur à un composant client est visible : ne transmettre que les champs utiles.
- `import "server-only"` dans les modules qui lisent des secrets.
- Attention au cache : une réponse personnelle mise en cache peut être servie à un autre.
- Garder Next.js et React à jour : des failles critiques exploitées ont touché le middleware et les React Server Components.

## Supabase
Requête à faire exécuter par l'utilisateur dans l'éditeur SQL (lecture seule) :

```sql
select c.relname as table, c.relrowsecurity as rls, count(p.polname) as policies
from pg_class c join pg_namespace n on n.oid = c.relnamespace
left join pg_policy p on p.polrelid = c.oid
where n.nspname = 'public' and c.relkind in ('r','p')
group by 1, 2 order by 2, 1;
```

`rls = false` : table ouverte à qui possède la clé publique. `rls = true` et 0 policy : table fermée à tous sauf au rôle de service. Ajouter la consultation du Security Advisor, des buckets publics et des fonctions exposées en RPC. Les colonnes sensibles (`role`, `credits`) ne doivent pas être modifiables par la policy qui permet d'éditer son profil : table séparée, ou droits par colonne.

## Firebase
La configuration web est publique, c'est normal : tout repose sur les règles et App Check n'est qu'un complément. Vérifier Firestore, Realtime Database ET Storage. L'inscription libre par e-mail peut suffire pour obtenir `request.auth != null` : cette condition seule ne protège donc presque rien.

## Stripe
Prix par identifiant côté serveur ; corps brut pour la signature ; `metadata` écrites par le serveur ; droits recalculés à chaque événement d'abonnement ; mode test et mode réel séparés.

## Express et Node
Ordre des middlewares (une route déclarée avant l'auth n'est pas protégée), `express.json({ limit })`, `trust proxy` réglé sur le nombre exact de proxys, gestionnaire d'erreurs final, `csurf` abandonné : préférer SameSite + contrôle d'origine ou une bibliothèque maintenue.

## Python et PHP
Django : `manage.py check --deploy`. Flask : aucun CSRF ni en-tête par défaut. FastAPI : la dépendance d'auth posée sur chaque routeur, `response_model` pour ne pas renvoyer le hash du mot de passe. Laravel : `$guarded = []`, `APP_DEBUG`, dossier racine pointant sur `public/`.

## Expliquer à quelqu'un qui débute
Dire ce qu'une personne malveillante pourrait faire concrètement, ce que ça coûterait, ce qu'on change, et ce que l'utilisateur verra de différent (souvent : rien). Éviter le jargon et la leçon de morale.
