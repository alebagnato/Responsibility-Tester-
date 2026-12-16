# Politique de sécurité

## Versions suivies

| Version | Corrections de sécurité |
|---|---|
| v5 (`responsibility_tester_v5.py`) | Oui |
| Versions antérieures | Non |

## Signaler une vulnérabilité

Ne publiez pas les détails dans une issue publique.

Utilisez le signalement privé de GitHub : onglet **Security**, puis **Report a vulnerability**.
Si ce bouton est absent, ouvrez une issue demandant un contact privé, sans détail technique.

Indiquez le fichier concerné, la version ou le commit, les étapes de reproduction et l'impact.
N'incluez aucune donnée personnelle réelle : utilisez des données fictives.

Ce projet vise un accusé de réception sous 14 jours, sans garantie de délai de correction.

## Périmètre

Sont concernés, par exemple :

- exécution de code ou écriture de fichier non voulue à partir d'un texte analysé ou d'un fichier du dépôt ;
- blocage de l'application par un texte construit pour ralentir les expressions régulières ;
- divulgation de données saisies au-delà de la sauvegarde demandée par l'utilisateur ;
- secret ou donnée personnelle réelle présent dans le dépôt ou son historique.

Un faux positif ou un faux négatif d'une métrique n'est pas une vulnérabilité : ouvrez une issue ordinaire.

## Limites connues

- Les métriques sont des heuristiques à base d'expressions régulières. Un résultat « PASS » ne garantit ni la sécurité, ni la conformité, ni l'absence de données personnelles.
- `PIILeakage` ne couvre pas toutes les données personnelles. Par exemple, les noms, les adresses postales, les IBAN et les numéros de téléphone français écrits par paires ne sont pas visés.
- `corpus_validator.py` contient sa propre copie des métriques, qui diffère de la v5. Ses scores ne valident donc pas exactement le code de l'application.

## Données sauvegardées

Le bouton « Save Results » écrit en clair, dans un fichier JSON ou texte, les textes analysés, y compris les données personnelles ou secrets qu'ils contiennent.
Relisez ces fichiers avant de les partager ou de les ajouter à un dépôt.
