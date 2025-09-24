# CyberCerbero

**Project Work - Algorithms and Protocols for Security**  
University of Salerno - A.Y. 2023/2024  

## Description
CyberCerbero is a project that implements a system for **managing and verifying digital credentials**, based on:
- **CIE (Electronic Identity Card)** as an authentication tool.  
- **Merkle Tree** for credential validation.  
- **Cryptographic protocols** (RSA, ECDSA, TLS 1.3, Zero-Knowledge Schnorr) to ensure **confidentiality, integrity, transparency, and efficiency**.  

The goal of the project is to simulate a secure infrastructure for user authentication and online service access, following modern **cybersecurity and privacy** standards.  

---

## Main Features
- Generation of **RSA key pairs** and X.509 certificates via OpenSSL.  
- **Digital signature and verification** of messages and credentials.  
- **Merkle Tree construction and validation** to bind credentials, validity period, and user ID.  
- **Simulation of credential issuance** by a Certification Authority (CA).  
- **User–service authentication** with signature verification.  
- **PIN management for CIE** to prevent unauthorized access.  

---

## Repository Structure
- `Final_Report_CYBERCERBERO.pdf` → Full report including system model, threat model, protocols, and security analysis.  
- `final_implementation_CYBERCERBERO.py` → Python implementation with key management, certificates, digital signatures, and Merkle Tree validation.  

---

## Run Instructions
Requirements: **Python 3** and **OpenSSL** installed.  

```bash
# Clone the repository
git clone https://github.com/your-username/CyberCerbero.git
cd CyberCerbero
```
# Run the program
python3 final_implementation_CYBERCERBERO.py

---

## Authors

Giuseppe Marotta  
Gaetano Rea  
Giuseppe Squitieri  
