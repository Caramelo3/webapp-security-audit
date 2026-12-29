# webapp-security-audit

Un skill pour Claude Code qui audite la sécurité d'une application web **sans l'abîmer**, explique les problèmes simplement et propose des correctifs pensés pour ne rien casser. Conçu en particulier pour les apps « vibe codées ».

## Installer

Il faut Claude Code et Python 3.9 ou plus. Dans Claude Code :

```
/plugin marketplace add Caramelo3/webapp-security-audit
/plugin install webapp-security-audit@webapp-security
```

Pour recevoir les mises à jour toutes seules : `/plugin` → **Marketplaces** → `webapp-security` → activer l'auto-update (désactivé par défaut). Sinon : `claude plugin update webapp-security-audit@webapp-security`.

## Utiliser

Ouvre ton projet dans Claude Code et demande par exemple :

> Fais un audit de sécurité complet de mon app et propose des correctifs

ou lance `/webapp-security-audit:webapp-security-audit`. Claude analyse, te remet un rapport, et **attend ton accord** avant de modifier quoi que ce soit.

Sans le code, donne simplement un lien :

> Teste ce site comme un utilisateur : https://monsite.fr

Claude visite les pages, essaie les boutons, le mobile et les langues, sans envoyer de formulaire. Un outil de navigateur (Claude in Chrome, par exemple) donne de bien meilleurs résultats. La vérification de sécurité du site demande ensuite ta confirmation qu'il est à toi.

Les scripts marchent aussi seuls, par exemple dans une CI (`--fail-on critical`) :

```bash
cd plugins/webapp-security-audit/skills/webapp-security-audit/scripts
python3 audit.py /chemin/du/projet
python3 probe.py http://localhost:3000
```

## Ce qui est couvert

29 contrôles : authentification, clés API, base de données (RLS, Firebase), HTTPS, hachage, validation serveur, XSS, journalisation, routes admin, requêtes paramétrées, variables d'environnement, rate limiting, CORS, en-têtes, cookies, CSRF, réinitialisation de mot de passe, uploads, prix et paiements, mode debug, dépendances vulnérables, paquets inutilisés, fichiers exposés, historique Git, rotation des clés, autres injections, accès aux données d'autrui, fonctions IA, CI/CD.

| Brique | Rôle |
|---|---|
| `SKILL.md` + `references/` | La méthode que suit Claude : lire la logique, confirmer, corriger, tester |
| `audit.py` | Balayage statique : code, secrets, historique Git, dépendances |
| `probe.py` | Vérification passive d'un site, comme un simple visiteur |
| `guard.py` | Garde-fou : bloque les commandes destructrices pendant l'audit |

## Pourquoi c'est sans danger pour l'app

- `audit.py` ne fait que lire. Il n'exécute pas le projet et n'ouvre aucune connexion, sauf `--osv`, qui envoie les noms et versions des paquets à osv.dev.
- `probe.py` n'envoie que des GET anonymes, 45 au plus, et s'arrête si le serveur peine. Hors de localhost, il exige `--autorise` avec le nom exact du site.
- Le garde-fou refuse suppressions, réinitialisations de base, push forcés et outils d'attaque ; il demande confirmation pour push, déploiements et migrations. Il arrête les accidents, pas une commande volontairement déguisée. **Garde des sauvegardes.** Il reste actif jusqu'à la fin de la conversation (`/clear` le retire) et a besoin de la commande `python3` : sans elle, comme souvent sous Windows, il ne bloque rien.
- Les secrets trouvés ne sont jamais affichés en entier.

N'audite que des sites qui t'appartiennent ou pour lesquels tu as une autorisation.

## Mise à jour et tests automatiques

Chaque lundi, GitHub Actions :
1. récupère les avis de la GitHub Advisory Database et le catalogue CISA des failles exploitées ;
2. lance tous les tests, puis le scanner sur trois apps volontairement vulnérables (Juice Shop, NodeGoat, DVWA) en vérifiant qu'aucun fichier ne change ;
3. ouvre une pull request si tout passe, ou une issue si quelque chose échoue ;
4. tient à jour une issue listant les familles de failles fréquentes **sans règle dédiée**.

La mise à jour ne change que des données (identifiants, versions, gravité). Elle ne touche ni aux règles ni aux consignes de Claude : du texte venu d'Internet ne doit pas pouvoir piloter ton assistant. Les nouvelles règles passent donc par une relecture humaine.

**Réglages** (Settings → Actions → General) : « Allow GitHub Actions to create and approve pull requests » doit être coché ; `publier.sh` s'en charge. Pour publier sans relire, crée la variable d'Actions `PUBLICATION_AUTO` = `true`. GitHub suspend les tâches planifiées d'un dépôt public après 60 jours sans activité : un bouton dans l'onglet Actions les relance.

## Ajouter une règle

Dans `scripts/rules.py`, chaque règle porte un exemple `bad` (doit être détecté) et `good` (doit être ignoré). Les tests refusent une règle qui rate les siens ou qui est trop lente. Tu peux demander à Claude Code : « ajoute une règle pour CWE-xxx avec ses exemples, puis lance les tests ».

```bash
pip install pytest pyyaml && python -m pytest -q && python tools/test_real_apps.py
```

## Limites

Un audit sans résultat ne prouve pas qu'une app est sûre. Les motifs couvrent surtout JavaScript/TypeScript, Python et PHP. La base locale contient les avis élevés et critiques des 4 dernières années pour npm, PyPI, Packagist et RubyGems ; `--osv` complète. Pour une app qui traite des paiements ou des données sensibles, un test d'intrusion par un professionnel reste nécessaire.

## Licence

MIT. Données : [GitHub Advisory Database](https://github.com/github/advisory-database) (CC-BY 4.0, format simplifié) et [catalogue KEV de la CISA](https://github.com/cisagov/kev-data).
