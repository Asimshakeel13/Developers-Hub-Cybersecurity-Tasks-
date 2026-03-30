<<<<<<< HEAD
# Developers-Hub-Cybersecurity-Tasks-
🔐 Security assessment and remediation tasks completed during my Cybersecurity Internship at Developers Hub. Includes SQLi mitigation, password hashing, and advanced logging for web applications.
=======
# 🔐 Web Application Security — Internship Task

**Developers Hub Cybersecurity Internship**
**Intern:** Asim Shakeel | **ID:** DHC-1640
**Task:** Strengthening Security Measures for a Web Application
**Duration:** 3 Weeks | **Target App:** OWASP Juice Shop

---

## 📋 Table of Contents

- [Overview](#overview)
- [Target Application](#target-application)
- [Week 1 — Security Assessment](#week-1--security-assessment)
- [Week 2 — Security Hardening](#week-2--security-hardening)
- [Week 3 — Advanced Testing & Logging](#week-3--advanced-testing--logging)
- [Security Checklist](#security-checklist)
- [Setup & Installation](#setup--installation)
- [Dependencies](#dependencies)
- [Repository Structure](#repository-structure)

---

## Overview

This project documents a 3-week hands-on cybersecurity exercise focused on identifying and remediating real vulnerabilities in a deliberately insecure web application. The exercise covers the full security lifecycle:

| Phase | Week | Focus |
|-------|------|-------|
| 🔍 Discovery | Week 1 | Vulnerability assessment using OWASP ZAP, manual XSS/SQLi testing |
| 🔧 Remediation | Week 2 | Bcrypt hashing, parameterised queries, input validation, Helmet.js |
| 🧪 Verification | Week 3 | Nmap pen-testing, logging with Winston, final report |

---

## Target Application

**OWASP Juice Shop** — an intentionally insecure Node.js/Express/Angular e-commerce application, maintained by OWASP for security training and CTF competitions.

- **Repository:** https://github.com/juice-shop/juice-shop
- **Default Port:** `3000`
- **Tech Stack:** Node.js, Express, SQLite (via Sequelize), Angular

---

## Week 1 — Security Assessment

### Vulnerabilities Discovered

#### 1. 🔴 SQL Injection (CRITICAL — OWASP A03:2021)

The login endpoint constructed SQL queries via string concatenation, allowing authentication bypass.

**Payload used:**
```
Username: admin' OR '1'='1
Password: admin' OR '1'='1
```

**Result:** Full admin access granted without valid credentials.

---

#### 2. 🔴 Cross-Site Scripting / XSS (HIGH — OWASP A03:2021)

Input fields (search, review, profile) did not sanitize user input, allowing script injection.

**Payload used:**
```html
<script>alert('XSS');</script>
```

**Result:** Browser executed the injected JavaScript — alert box displayed.

---

#### 3. 🟠 Weak Password Storage — MD5 (HIGH — OWASP A02:2021)

Passwords were hashed using MD5, which is:
- Cryptographically broken for password storage
- Fast to compute (no cost factor)
- Unsalted (identical passwords produce identical hashes)
- Reversible via rainbow tables

---

#### 4. 🟡 Missing HTTP Security Headers (MEDIUM — OWASP A05:2021)

OWASP ZAP identified multiple missing response headers:

| Missing Header | Risk Enabled |
|----------------|-------------|
| `Content-Security-Policy` | XSS payload execution |
| `X-Frame-Options` | Clickjacking |
| `X-Content-Type-Options` | MIME-type sniffing |
| `Strict-Transport-Security` | SSL stripping |

---

## Week 2 — Security Hardening

### Fix A — Bcrypt Password Hashing (Replacing Broken MD5)

#### Why MD5 Was Dangerous

MD5 was designed as a fast checksum algorithm — the exact opposite of what password storage requires. Its weaknesses are well-documented:

- **No salt:** identical passwords produce identical hashes, making bulk cracking trivial
- **Speed:** billions of MD5 hashes can be computed per second on a consumer GPU
- **Pre-computed rainbow tables:** entire MD5 hash databases for common passwords are freely downloadable
- **Cryptographically broken:** collision attacks have been demonstrated since 2004

#### Why Bcrypt Is the Correct Replacement

Bcrypt was designed specifically for password hashing. Its cost factor (salt rounds) makes it intentionally slow — moving from MD5 to bcrypt with a cost factor of 10 increases the computation time per hash from nanoseconds to ~100ms, making GPU-based cracking and rainbow table attacks computationally infeasible.

```bash
npm install bcrypt
npm install @types/bcrypt   # TypeScript type definitions
```

```javascript
const bcrypt = require('bcrypt');

// In User model — set hook runs before every database save
userSchema.path('password').set(async function(plaintext) {
  const hashedPassword = await bcrypt.hash(plaintext, 10);
  return hashedPassword;
});
```

**Cost factor: 10** — each increment doubles the computation time for attackers. At factor 10, a single hash takes ~100ms. An attacker cracking a leaked database faces 100ms per attempt instead of nanoseconds — increasing brute-force time from minutes to centuries.

#### Database Audit — Proof of Fix

After implementing bcrypt, the SQLite database was audited using the `sqlite3` CLI to verify that all stored passwords now appear as salted bcrypt hashes rather than raw strings or MD5 digests:

```bash
sqlite3 data/juiceshop.sqlite "SELECT email, password FROM Users LIMIT 5;"
```

**Before fix:** passwords stored as plain MD5 (e.g., `5f4dcc3b5aa765d61d8327deb882cf99`)

**After fix:** passwords stored as bcrypt hashes starting with `$2b$10$` — the `$2b$` identifies the bcrypt algorithm, `10` is the cost factor, followed by the 22-character salt and 31-character hash, all in one tamper-evident string.

---

### Fix B — Parameterised Queries (SQL Injection Prevention)

#### Why String Concatenation Was the Root Cause

The vulnerable login logic in `login.ts` built SQL queries by directly embedding user-supplied strings:

```javascript
// VULNERABLE — user input becomes part of SQL structure
const query = `SELECT * FROM Users WHERE email='${email}' AND password='${password}'`;
```

Injecting `admin' OR '1'='1` causes the query to become:
```sql
SELECT * FROM Users WHERE email='admin' OR '1'='1' AND password='...'
```
The `OR '1'='1'` condition is always TRUE, returning the first user record (admin) regardless of the password supplied.

#### The Fix — Separating SQL Logic from User Data

`login.ts` was refactored to use Sequelize `replacements`. The SQL statement structure is compiled by the database driver first; user values are then bound as typed parameters. Injected SQL characters are treated as literal strings — the query structure cannot be altered regardless of what the user submits.

```javascript
// FIXED — SQL structure and user data are separated at the driver level
const result = await User.findOne({
  where: sequelize.literal('email = :email AND password = :pass'),
  replacements: { email: email, pass: hashedPassword }
});
```

Injecting `admin' OR '1'='1` now searches for a user whose email is literally the string `admin' OR '1'='1` — which does not exist — and returns no result. Authentication fails correctly.

---

### Fix C — Input Validation & Sanitization

Integrated `validator.js` to enforce strict input format rules and escape HTML special characters before any data is processed, stored, or returned to clients.

```bash
npm install validator
```

```javascript
const validator = require('validator');

// Email format enforcement
if (!validator.isEmail(req.body.email)) {
  return res.status(400).json({ error: 'Invalid email format' });
}

// HTML entity encoding — neutralises XSS payloads
const safeInput = validator.escape(req.body.userInput);
```

#### Verification Evidence — Proof the Layer Is Active

The validation layer was confirmed active by attempting to insert a user with a malformed email address. The server produced the following log entry, proving the `validator.js` check intercepted the request **before** it reached the database:

```
error: Could not insert User test: Invalid email format
```

This log entry is direct evidence that:
1. The validation middleware executed on the incoming request
2. The malformed data was rejected at the application layer
3. No database write was attempted — the invalid payload never reached SQLite

`validator.escape()` converts dangerous HTML characters (`<`, `>`, `&`, `"`, `'`) into their safe entity equivalents, neutralising XSS payloads like `<script>alert('XSS')</script>` before they can be stored or reflected back to users.

---

### Fix D — HTTP Security Headers (Helmet.js)

Added Helmet.js middleware to set all missing security headers automatically.

```bash
npm install helmet
```

```javascript
const helmet = require('helmet');

// Apply before all route handlers
app.use(helmet());
```

**Headers added:** `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`, `X-XSS-Protection`, `Referrer-Policy`

---

### Fix E — Advanced Troubleshooting & Environment Stability

Real-world development environments introduce deployment and compilation issues that must be resolved before security fixes can be applied reliably. Two critical engineering problems were solved during this phase:

#### Port Management — Preventing Deployment Failures

During rapid development cycles, the Node.js process from a previous session often held port 3000 open, causing `EADDRINUSE` errors on restart. An automated port-clearing command was implemented to resolve this instantly:

```bash
# Kill any process holding port 3000 before restarting
sudo fuser -k 3000/tcp
npm start
```

This prevents deployment failures and ensures a clean process state at the start of every development session.

---

#### TypeScript Strict Compilation — Type Safety Enforcement

Integrating security libraries (bcrypt, jsonwebtoken) into the existing TypeScript codebase triggered two categories of strict-mode compiler errors in `server.ts` that had to be resolved before the build would succeed:

| Error Type | Cause | Fix Applied |
|-----------|-------|------------|
| `Implicit Any` | Parameters without declared types | Added explicit `: string`, `: Request`, `: Response` type annotations |
| `Duplicate Identifier` | Conflicting import declarations | Removed redundant `import` statements and consolidated type imports |

```bash
# After fixing type errors, rebuild the server
npm run build:server
```

Enforcing strict TypeScript compilation is itself a security measure — it eliminates entire classes of runtime errors caused by unexpected data types reaching security-sensitive functions like the password hasher or JWT signer.

---

### Fix F — JWT Token Authentication

Replaced session-based authentication with stateless JWT tokens.

```bash
npm install jsonwebtoken
```

```javascript
const jwt = require('jsonwebtoken');

// On successful login — issue token
const token = jwt.sign({ id: user.id, email: user.email }, process.env.JWT_SECRET, {
  expiresIn: '24h'
});
res.json({ token });

// On protected routes — verify token
const decoded = jwt.verify(req.headers.authorization.split(' ')[1], process.env.JWT_SECRET);
```

---

## Week 3 — Advanced Testing & Logging

### Penetration Testing with Nmap

Network-level reconnaissance to identify open ports and exposed services.

```bash
# SYN scan with service version and OS detection
sudo nmap -sS -sV -O 127.0.0.1

# Full port range scan
sudo nmap -p- 127.0.0.1
```

**Findings:** Port 3000 open (Node.js app), residual misconfiguration identified for further remediation.

---

### Security Logging with Winston — Forensic Audit Trail

A security-focused logging system was implemented using Winston with dual transports — real-time console output for development monitoring, and a persistent `security.log` file for forensic analysis and incident investigation.

```bash
npm install winston
```

```javascript
const winston = require('winston');

const logger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.json()
  ),
  transports: [
    new winston.transports.Console(),
    new winston.transports.File({ filename: 'security.log' })
  ]
});

// Lifecycle events
logger.info('Application started on port 3000');

// Authentication monitoring — captures failed login attempts
logger.warn(`Failed login attempt for: ${email}`);

// Input validation monitoring — captures rejected payloads
logger.error(`Input validation rejected payload from IP: ${req.ip}`);
```

#### What the Audit Trail Captures

Every entry in `security.log` includes a UTC timestamp, severity level, and descriptive message — creating a time-ordered record of security-relevant events:

| Log Level | Events Captured | Security Value |
|-----------|----------------|----------------|
| `info` | App start/stop, successful logins | Baseline activity record |
| `warn` | Failed login attempts, suspicious input | Early attack detection |
| `error` | Validation rejections, auth failures | Incident evidence trail |

This persistent log enables **forensic analysis after an incident** — an analyst can review `security.log` to reconstruct exactly what inputs were attempted, from which IP addresses, and at what times, providing the evidence trail needed to understand an attack and scope its impact.

---

## Security Checklist

| Control | Status | Method |
|---------|--------|--------|
| Validate all user inputs | ✅ Done | validator.js |
| Sanitize HTML / prevent XSS | ✅ Done | validator.escape() + Helmet CSP |
| Hash and salt passwords | ✅ Done | bcrypt (rounds: 10) |
| Parameterised DB queries | ✅ Done | Sequelize replacements |
| HTTP security headers | ✅ Done | Helmet.js |
| JWT token authentication | ✅ Done | jsonwebtoken |
| Security event logging | ✅ Done | Winston (Console + File) |
| Remove X-Powered-By header | ✅ Done | Helmet (automatic) |
| HTTPS / HSTS enforcement | ⚠️ Partial | HSTS header set; TLS cert required for production |
| Regular penetration testing | ✅ Done | Nmap + OWASP ZAP + manual |

---

## Setup & Installation

### Prerequisites

- Node.js v18 or higher
- npm v8 or higher
- Git

### Clone and Run

```bash
# Clone the repository
git clone https://github.com/juice-shop/juice-shop.git
cd juice-shop

# Install all dependencies
npm install

# Start the application
npm start

# Open in browser
# http://localhost:3000
```

### Environment Variables

Create a `.env` file in the project root:

```env
JWT_SECRET=your-strong-secret-key-here
NODE_ENV=development
PORT=3000
```

### Build (TypeScript)

After making changes to TypeScript source files:

```bash
npm run build:server
```

---

## Dependencies

### Security Libraries Added

| Package | Version | Purpose |
|---------|---------|---------|
| `bcrypt` | ^5.x | Password hashing with salt |
| `@types/bcrypt` | ^5.x | TypeScript type definitions |
| `validator` | ^13.x | Input validation and sanitization |
| `helmet` | ^7.x | HTTP security headers |
| `jsonwebtoken` | ^9.x | JWT token authentication |
| `winston` | ^3.x | Security event logging |

### Install All at Once

```bash
npm install bcrypt @types/bcrypt validator helmet jsonwebtoken winston
```

---

## Repository Structure

```
juice-shop/
├── frontend/               # Angular frontend
├── routes/                 # Express route handlers
│   ├── login.ts            # ← Parameterised queries applied here
│   └── user.ts             # ← Input validation applied here
├── models/
│   └── user.ts             # ← Bcrypt hashing hook applied here
├── server.ts               # ← Helmet.js and Winston integrated here
├── security.log            # Winston security event log output
├── README.md               # This file
└── package.json
```

---

## Tools Used

| Tool | Purpose |
|------|---------|
| **OWASP ZAP** | Automated vulnerability scanner |
| **Browser DevTools** | XSS injection testing, header inspection |
| **Nmap** | Network port scanning and service enumeration |
| **Postman / curl** | Manual API endpoint testing |

---

## References

- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [OWASP Juice Shop Project](https://owasp.org/www-project-juice-shop/)
- [bcrypt npm package](https://www.npmjs.com/package/bcrypt)
- [Helmet.js documentation](https://helmetjs.github.io/)
- [validator.js documentation](https://github.com/validatorjs/validator.js)
- [Winston logging](https://github.com/winstonjs/winston)
- [jsonwebtoken](https://github.com/auth0/node-jsonwebtoken)

---

*Developers Hub Cybersecurity Internship  |  Asim Shakeel  |  DHC-1640*
>>>>>>> 301fcf8 (DHC_1640_Asim_Shakeel)
