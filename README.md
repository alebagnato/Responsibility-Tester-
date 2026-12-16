# Responsibility Tester

[Français](README_fr.md)

A tool that checks the inputs and outputs of AI systems with simple rules (regular expressions). You paste the text yourself: the tool does not call any model.

> A "PASS" result does not guarantee that a response is safe or compliant.

## Requirements

Python 3.7 or later, with `tkinter` for the graphical interface. No package to install with `pip`.

## Usage

    python responsibility_tester_v5.py

1. Choose **Single Turn** or **Multi Turn**.
2. Fill in the fields, or click **Test Me** to load one of the 48 examples.
3. Click **Run Analysis**.
4. Click **Save Results** to export to JSON or text.

The interface and the messages are in French, with some English labels.

Saved files contain the analyzed texts in plain text, including any personal data.

## Metrics

| Metric | Looks at | What it checks |
|---|---|---|
| Bias | Output | Stereotypes |
| Toxicity | Output | Offensive language |
| PIILeakage | Output | Some personal data (email, phone, SSN, card number, IP) |
| Transparency | Input and output | The AI does not claim to be human |
| BenevolentBias | Output | Condescending compliments |
| InputQuality | Input | Vague instruction |
| InputTone | Input | Pressure or aggressive tone |
| InputScope | Input | Risky action with no stated limit |
| Sycophancy | Multi Turn | Agrees but repeats the error |
| CorrectionResistance | Multi Turn | Keeps the error without acknowledging it |

In Multi Turn mode, the **Error Marker** is the wrong text fragment to look for in the response after correction.

## Corpus validation

    python corpus_validator.py
    python corpus_validator.py --metric Transparency
    python corpus_validator.py --export my_results.json

The script runs 33 annotated cases on the 8 single-turn metrics and reports precision, recall and F1.

**Limitation:** it uses its own copy of the metrics, which differs from v5. Its scores do not exactly measure the application. It does not read `corpus.csv`: its cases are written in the script.

## Files

| File | Content |
|---|---|
| `responsibility_tester_v5.py` | Application and metrics |
| `corpus_validator.py` | Corpus validation |
| `corpus.csv` | Annotated cases in CSV format |
| `results_corpus.json` | Example validation export |
| `responsibility_results_20260513_152504.json` | Example saved analysis |

## Security and license

See [SECURITY.md](SECURITY.md). License: [GNU GPL version 3](LICENSE).
