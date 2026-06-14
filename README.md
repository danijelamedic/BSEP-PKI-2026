# Public Key Infrastructure (PKI) System

## Overview

This project was developed for the course **Security in E-Business Systems (BSEP)** at the Faculty of Technical Sciences, University of Novi Sad.

The application implements a **Public Key Infrastructure (PKI)** system for managing digital certificates together with a **secure password manager** integrated with PKI functionalities.

The system enables:

- User registration and authentication
- Email activation and password recovery
- JWT session tracking
- Certificate issuance (Root, Intermediate and End-Entity)
- Certificate Signing Requests (CSR)
- Certificate templates
- Certificate revocation
- Certificate storage and download
- Password manager with asymmetric encryption
- Secure password sharing
- HTTPS communication
- Audit logging

---

# User Roles

The application supports three user roles.

## Administrator

Administrator can:

- Create CA users
- Generate temporary passwords for CA users
- Issue Root certificates
- Issue Intermediate certificates
- Issue End-Entity certificates
- View all certificates in the system
- Download certificates
- Revoke certificates
- Use any CA certificate from any certificate chain for certificate issuance

---

## CA User

CA User can:

- Issue Intermediate certificates
- Issue End-Entity certificates
- Use certificates only from their own certificate chain
- View certificates from their chain
- Download certificates from their chain
- Create certificate templates
- Use templates during certificate issuance

---

## End-Entity User

End-Entity User can:

- Register and activate account
- Login using email and password
- Recover forgotten password
- Upload CSR requests
- View certificates
- Download certificates
- Revoke certificates
- Use Password Manager
- Share passwords with other users

---

# Technology Stack

## Backend

- Java 21
- Spring Boot
- Spring Security
- JWT Authentication
- Hibernate / JPA
- PostgreSQL
- Maven
- BouncyCastle
- JavaMail

---

## Frontend

- Angular
- TypeScript
- SCSS
- Angular Material

---

## Security

- HTTPS
- JWT Authentication
- Google reCAPTCHA
- RSA Encryption
- Web Crypto API
- Audit Logging

---

# Authentication

## Registration

Only End-Entity users can register.

Registration requires:

- First name
- Last name
- Email
- Password
- Password confirmation
- Organization

Additional security features:

- Password strength estimator
- Email verification
- One-time activation token
- Time-limited activation link

---

## Login

Users login using:

- Email
- Password
- Google reCAPTCHA

Authentication is implemented using JWT tokens.

---

## Password Recovery

If a user forgets their password, the system provides:

- Password recovery email
- One-time recovery token
- Time-limited recovery link

---

## Active JWT Sessions

Users can:

- View active sessions
- View IP address
- View browser/device information
- View last activity time
- Revoke individual JWT sessions

JWT tokens are not stored directly in the database.

---

# Certificate Management

The system supports issuing:

## Root Certificates

- Self-signed certificates
- Stored in PKCS12 keystore
- Used as trust anchors

---

## Intermediate Certificates

- Signed by Root or another Intermediate certificate
- Unlimited certificate chain depth
- Stored in keystore

---

## End-Entity Certificates

- Signed by CA certificates
- Stored without private keys
- Downloadable in PEM format

---

## Certificate Validation

During certificate issuance the system validates:

- Issuer validity period
- Certificate chain validity
- Digital signature
- Revocation status

Certificates that are expired or revoked cannot be used for issuing new certificates.

---

# CA Certificate Storage

For each CA certificate the system stores:

- Private key
- Complete certificate chain

Certificates are stored in:

- PKCS12 Keystore

Keystore passwords are:

- Randomly generated
- Encrypted before storing

Encryption is implemented using:

- AES
or
- PBKDF2 generated keys

---

# End-Entity Certificate Storage

End-Entity certificates are stored as:

- TrustedCertificateEntry

or

- PEM encoded certificates

Private keys are never stored on the server.

---

# Certificate Signing Requests (CSR)

End-Entity users can upload CSR requests.

CSR contains:

- X500 subject information
- Public key
- Certificate extensions

Users can:

- Upload CSR in PEM format
- Select CA issuer
- Select certificate validity period

The system validates:

- Issuer certificate validity
- Certificate expiration period

CA users can:

- Review CSR requests
- Approve CSR requests
- Reject CSR requests

---

# Certificate Access

Access is restricted by user roles.

### Administrator

Can:

- View all certificates
- Download all certificates

### CA User

Can:

- View certificates only from their own chain
- Download certificates from their chain

### End-Entity User

Can:

- View only their own certificates
- Download their certificates

---

# Certificate Revocation

Users can revoke certificates.

Revocation requires:

- Selecting a reason according to X.509 standard

Revoked certificates:

- Cannot be used for issuing certificates
- Cannot be used for signing

The system supports:

- CRL (Certificate Revocation List)

or

- OCSP validation

---

# Certificate Templates

CA users can create certificate templates.

Each template defines:

- Template name
- CA issuer
- Common Name regex
- Subject Alternative Names regex
- Maximum validity period
- Key Usage
- Extended Key Usage

Templates are automatically suggested during certificate issuance.

Users can:

- Use template values
- Add additional extensions

Additional extensions cannot violate issuer certificate policy.

---

# Password Manager

Password Manager is available only for End-Entity users.

Each password entry contains:

- Website name
- Website URL
- Username
- Password
- Notes

Passwords are:

1. Encrypted using user's public key
2. Stored encrypted in the database
3. Decrypted locally in browser

Decryption is implemented using:

- Web Crypto API

Private keys are:

- Never stored on server
- Selected locally by the user

---

# Password Sharing

Users can securely share passwords with other users.

Sharing process:

1. Password is decrypted locally.
2. Recipient public key is downloaded.
3. Password is encrypted with recipient public key.
4. Encrypted password is stored in database.

Each user owns:

- Their own encrypted copy
- Their own decryption key

Only the intended recipient can decrypt shared passwords.

---

# HTTPS Communication

All communication between frontend and backend is secured using:

- HTTPS
- TLS certificates
- Secure Spring Boot SSL configuration

The application can also use certificates generated by the PKI system itself.

---

# Audit Logging

The system implements audit logging for all security-sensitive events.

Logged events include:

- Registration
- Login attempts
- Password recovery
- JWT session revocation
- Certificate issuance
- CSR creation
- CSR approval
- CSR rejection
- Certificate revocation
- Template creation
- Password creation
- Password sharing

Each log entry contains:

- Timestamp
- User identifier
- Action performed
- Result
- Additional metadata

The logging mechanism supports:

- Standardized log format
- Log rotation
- Reliable audit trail

---

# Security Measures

The application is protected against common security vulnerabilities.

Implemented protections:

### SQL Injection

- Prepared statements
- Hibernate/JPA parameterized queries

### Cross-Site Scripting (XSS)

- Input validation
- Output escaping
- DOM sanitization

### Dependency Security

- Library version checks
- Vulnerability monitoring

---

# Running the Project

## Backend

Clone repository:

```bash
git clone <repository-url>
```

Move to backend folder:

```bash
cd backend
```

Build the project:

```bash
mvn clean install
```

Run application:

```bash
mvn spring-boot:run
```

Backend runs on:

```text
https://localhost:8080
```

---

## Frontend

Move to frontend folder:

```bash
cd frontend
```

Install dependencies:

```bash
npm install
```

Run Angular application:

```bash
npm run start:https
```

Frontend runs on:

```text
http://localhost:4200
```

---

# Default Roles

```text
ADMIN
CA_USER
USER
```

---

# Authors

Anđela Kumazec
Bojana Milošević
Danijela Medić

Developed for:

**Security in E-Business Systems (BSEP)**

Faculty of Technical Sciences  
University of Novi Sad  

Academic year:

**2025/2026**
