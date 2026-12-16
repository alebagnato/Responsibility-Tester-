# Security Policy

## Supported versions

| Version | Security fixes |
|---|---|
| v5 (`responsibility_tester_v5.py`) | Yes |
| Earlier versions | No |

## Reporting a vulnerability

Please do not post details in a public issue.

Use GitHub private reporting: **Security** tab, then **Report a vulnerability**.
If that button is missing, open an issue asking for a private contact, with no technical details.

Include the affected file, the version or commit, steps to reproduce and the impact.
Do not include real personal data: use made-up data.

This project aims to acknowledge reports within 14 days, with no guaranteed time to a fix.

## Scope

Examples of what is in scope:

- unintended code execution or file writing caused by analyzed text or a file in the repository;
- the application freezing on text crafted to slow down its regular expressions;
- disclosure of entered data beyond the save requested by the user;
- a secret or real personal data present in the repository or its history.

A false positive or false negative from a metric is not a vulnerability: please open a regular issue.

## Known limitations

- The metrics are heuristics based on regular expressions. A "PASS" result does not guarantee safety, compliance or the absence of personal data.
- `PIILeakage` does not cover all personal data. For example, names, postal addresses, IBANs and French phone numbers written in pairs are not targeted.
- `corpus_validator.py` contains its own copy of the metrics, which differs from v5. Its scores therefore do not exactly validate the application code.

## Saved data

The "Save Results" button writes the analyzed texts in plain text to a JSON or text file, including any personal data or secrets they contain.
Review these files before sharing them or adding them to a repository.
