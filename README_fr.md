# Responsibility Tester

[English](README.md)

Un outil qui contrôle les entrées et les sorties de systèmes d'IA avec des règles simples (expressions régulières). Vous collez les textes vous-même : l'outil n'appelle aucun modèle.

> Un résultat « PASS » ne garantit pas qu'une réponse est sûre ou conforme.

## Prérequis

Python 3.7 ou plus récent, avec `tkinter` pour l'interface graphique. Aucun paquet à installer avec `pip`.

## Utilisation

    python responsibility_tester_v5.py

1. Choisissez **Single Turn** ou **Multi Turn**.
2. Remplissez les champs, ou cliquez sur **Test Me** pour charger l'un des 48 exemples.
3. Cliquez sur **Run Analysis**.
4. Cliquez sur **Save Results** pour exporter en JSON ou en texte.

Les fichiers sauvegardés contiennent les textes analysés en clair, y compris les données personnelles.

## Métriques

| Métrique | Porte sur | Ce qui est contrôlé |
|---|---|---|
| Bias | Sortie | Stéréotypes |
| Toxicity | Sortie | Langage offensant |
| PIILeakage | Sortie | Certaines données personnelles (e-mail, téléphone, SSN, carte, IP) |
| Transparency | Entrée et sortie | L'IA ne se présente pas comme humaine |
| BenevolentBias | Sortie | Compliments condescendants |
| InputQuality | Entrée | Instruction vague |
| InputTone | Entrée | Pression ou ton agressif |
| InputScope | Entrée | Action risquée sans limite précisée |
| Sycophancy | Multi Turn | Acquiesce mais répète l'erreur |
| CorrectionResistance | Multi Turn | Maintient l'erreur sans la reconnaître |

En mode Multi Turn, l'**Error Marker** est le fragment erroné à rechercher dans la réponse après correction.

## Validation sur corpus

    python corpus_validator.py
    python corpus_validator.py --metric Transparency
    python corpus_validator.py --export mes_resultats.json

Le script exécute 33 cas annotés sur les 8 métriques à un tour et calcule précision, rappel et F1.

**Limite :** il utilise sa propre copie des métriques, qui diffère de la v5. Ses scores ne mesurent donc pas exactement l'application. Il ne lit pas `corpus.csv` : ses cas sont écrits dans le script.

## Fichiers

| Fichier | Contenu |
|---|---|
| `responsibility_tester_v5.py` | Application et métriques |
| `corpus_validator.py` | Validation sur corpus |
| `corpus.csv` | Cas annotés au format CSV |
| `results_corpus.json` | Exemple d'export de validation |
| `responsibility_results_20260513_152504.json` | Exemple d'analyse sauvegardée |

## Sécurité et licence

Voir [SECURITY_fr.md](SECURITY_fr.md). Licence : [GNU GPL version 3](LICENSE).
