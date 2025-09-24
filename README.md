# Project_work_Algoritmi_e_Protocolli_per_la_sicurezza
# CyberCerbero 🔐

**Project Work - Algoritmi e Protocolli per la Sicurezza**  
Università degli Studi di Salerno - A.A. 2023/2024  

## 📌 Descrizione
CyberCerbero è un progetto che implementa un sistema di **gestione e verifica di credenziali digitali** basato su:
- **CIE (Carta d’Identità Elettronica)** come strumento di autenticazione.
- **Merkle Tree** per la validazione delle credenziali.
- **Protocolli crittografici** (RSA, ECDSA, TLS 1.3, Zero-Knowledge Schnorr) per garantire **confidenzialità, integrità, trasparenza ed efficienza**.

Obiettivo del progetto: simulare un’infrastruttura sicura per l’autenticazione degli utenti e l’accesso a servizi online, rispettando standard di **cybersecurity e privacy**.

---

## 🛠️ Funzionalità principali
- Generazione di **chiavi RSA** e certificati X.509 tramite OpenSSL.  
- **Firma digitale e verifica** di messaggi e credenziali.  
- **Costruzione e validazione di Merkle Tree** per associare credenziali, periodo di validità e ID.  
- **Simulazione del rilascio credenziali** da parte di una Certification Authority (CA).  
- **Autenticazione utente-servizio** con verifica delle firme.  
- Gestione **PIN della CIE** per prevenire accessi non autorizzati.  

---

## 📂 Struttura del repository
- `Final_Report_CYBERCERBERO.pdf` → Relazione completa con modello, threat model, protocolli e analisi di sicurezza.  
- `final_implementation_CYBERCERBERO.py` → Implementazione Python con gestione chiavi, certificati, firme e Merkle Tree.  

---

## ▶️ Esecuzione
Requisiti: **Python 3** e **OpenSSL** installati.  

```bash
# Clona il repository
git clone https://github.com/tuo-username/CyberCerbero.git
cd CyberCerbero

# Avvia il programma
python3 final_implementation_CYBERCERBERO.py
👨‍💻 Autori
Giuseppe Marotta

Gaetano Rea

Giuseppe Squitieri

