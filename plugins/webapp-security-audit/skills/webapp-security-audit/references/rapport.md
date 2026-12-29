# Modèle de rapport

Écrire pour la personne qui décide : l'essentiel en haut, en langage clair. Pas de note sur 100, elle donnerait une fausse assurance.

```markdown
# Audit de sécurité : <app> — <date>

## En bref
<2 ou 3 phrases : peut-on mettre ou laisser en ligne ? quel est le risque principal ?>

**À faire aujourd'hui :** <au plus 3 actions>

## Problèmes confirmés
### 1. <Ce qu'une personne malveillante peut faire> — Critique
- **Où :** `chemin/fichier.ts:42` (contrôle C27, CWE-639)
- **Ce qui se passe :** <une ou deux phrases, sans jargon>
- **Comment je l'ai vérifié :** <chemin lu ou test local>
- **Correctif proposé :** <changement, avec un court extrait si utile>
- **Effet sur l'app :** <aucun / ce qui change / précaution>
- **Effort :** <petit, moyen, grand>

## Probables, à vérifier
<ce qui manque pour trancher, et qui peut le vérifier>

## Conseils
<améliorations sans faille démontrée>

## Ce qui est déjà bien fait
<faits constatés, pas des compliments>

## Couverture
<les 29 contrôles : vérifié par lecture / par outil / non vérifié / sans objet, et les limites>

## Plan proposé
<lots ordonnés, avec ce qui demande une action manuelle>
```

Gravité : **critique** = exploitable à distance sans privilège avec un effet majeur (données de tous, argent, prise de contrôle) ; **élevée** = effet majeur sous condition ; **moyenne** = effet limité ou plusieurs conditions ; **faible** = durcissement.

Ne pas publier ce rapport dans un dépôt public avant correction. Aucune clé entière dedans.
