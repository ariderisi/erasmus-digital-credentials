# Erasmus Digital Credentials

![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)
![Cryptography](https://img.shields.io/badge/Domain-Applied%20Cryptography-00599C)
![Status](https://img.shields.io/badge/Status-Academic%20Prototype-blue)

An academic proof of concept for the issuance, management and verification of digital academic credentials in an Erasmus mobility scenario.

## Project Overview

Developed as part of the Applied Protocol Security course at the University of Salerno in July 2025.

The project explores how cryptographic mechanisms can support academic credential management, verification and selective disclosure across educational institutions.

## Key Features

- Digital credential issuance and revocation
- Certificate authority and certificate management
- ECDSA digital signatures
- AES encryption
- Asymmetric key encryption
- Encrypted digital wallets
- Merkle tree construction and proofs
- Selective credential presentation
- Academic and credential registries
- Input validation

## Architecture

| Component | Responsibility |
|---|---|
| `credentials/` | Certificate management and credential registry |
| `entities/` | Student, university and accreditation authority |
| `functionalities/` | Cryptographic operations, validation and presentation verification |
| `structures/` | Credential representation and Merkle trees |
| `main.py` | Academic demonstration scenario |

## Technology Stack

- Python
- Cryptography
- Public Key Infrastructure (PKI)
- Elliptic Curve Digital Signature Algorithm (ECDSA)
- Advanced Encryption Standard (AES)
- Merkle trees
- JSON-based data representation

## Getting Started

Create an isolated Python environment:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install cryptography==51.0.0
```

The academic demonstration entry point is:

```powershell
.\.venv\Scripts\python.exe -X utf8 main.py
```

The original requirements file is retained for reference.
Only the cryptography dependency has been validated in the
current environment.

## Validation Status

| Check | Result |
|---|---|
| Python source files | 14 |
| Syntax validation | Passed |
| Installed dependency consistency | Passed |
| Python environment | 3.13.3 |
| Cryptography version | 51.0.0 |
| Demonstration execution | Passed (UTF-8 mode) |
| Automated functional tests | Not run |

## Personal Contributions

This project was developed collaboratively by a two-person team.

My contributions included work on:

- Application workflow and demonstration logic
- Academic entities
- Credential registry
- Presentation verification
- Merkle tree implementation
- Wallet cryptography

The implementation reflects the combined work of the team.

## Academic Context

- University of Salerno
- MSc in Computer Engineering
- Cybersecurity curriculum
- Applied Protocol Security
- July 2025

## Portfolio Scope

This repository is a curated version of the original academic project, prepared for professional portfolio purposes.

It is an educational prototype, not a production-ready or independently security-audited credential management system.