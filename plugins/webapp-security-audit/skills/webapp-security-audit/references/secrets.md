# Clé exposée : quoi faire, dans l'ordre

Une clé publiée est à considérer comme volée. Supprimer la ligne ne change rien : l'historique, les clones, les caches et les robots l'ont déjà.

1. **Évaluer** : quel service, quels droits, exposée où (dépôt public, JavaScript du site, dépôt privé), depuis quand. Ne pas tester la clé.
2. **Remplacer** : l'utilisateur crée la nouvelle clé dans le tableau de bord du fournisseur, avec les droits minimaux, et la met dans les variables de l'hébergeur. Il ne la colle pas dans la conversation.
3. **Déployer** et vérifier que l'app fonctionne avec la nouvelle clé.
4. **Révoquer** l'ancienne. Si elle est publique et puissante (paiement, base, cloud), inverser : révoquer d'abord et accepter une courte coupure.
5. **Contrôler l'usage** : journaux et facturation du fournisseur depuis la date d'exposition. Une activité inconnue devient un incident.
6. **Corriger la cause** : `.gitignore`, appel déplacé côté serveur, protection des push GitHub activée, analyse dans la CI.
7. **Historique, facultatif** : `git filter-repo` ne remplace jamais la révocation. Il change tous les identifiants de commit et oblige l'équipe à recloner. Sauvegarde complète et accord explicite avant.

| Secret | Effet de la rotation |
|---|---|
| Secret JWT ou de session | Tout le monde est déconnecté. Double lecture possible si la bibliothèque accepte plusieurs clés. |
| Clé de chiffrement de données | Ne jamais la remplacer sans re-chiffrer : perte définitive des données. Versionner les clés. |
| Mot de passe de base | Créer un second compte, basculer, supprimer le premier. |
| Secret de webhook | Stripe accepte l'ancien et le nouveau pendant une période choisie. |
| Clé `service_role` Supabase | Passer aux clés secrètes `sb_secret_…`, remplaçables une par une. L'ancienne clé est liée au secret JWT du projet : lire la documentation Supabase avant. |
| Clé cloud | Désactiver, observer, puis supprimer. Chercher les ressources créées entre-temps. |
