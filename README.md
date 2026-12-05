# SWYNEX Defensive Security Assessment Report (Final Capstone — Task 4)

**Prepared By:** Anuj Agrawal  
**Role:** Cyber Security Intern (Cloud & Emerging Technology)  
**Assessment Period:** November – December 2026  
**Scope:** Authorized Local Virtualized Lab (Host, Network, and Web Application Layers)  

---

## 1. Executive Summary
This report consolidates the findings of a multi-layered defensive security assessment conducted across an authorized, isolated local lab environment. The engagement evaluated three core attack surfaces: **Linux Host Configuration**, **Network Traffic & Protocol Security**, and **Web Application Security** (OWASP Juice Shop).

The assessment identified **1 Critical**, **3 High**, **4 Medium**, and **1 Low/Medium** security findings, alongside baseline control verifications. The most severe risks—SQL Injection authentication bypass, exposed sensitive backup/vault files via open directory listing, cleartext HTTP transmission, and an inactive host firewall—demonstrate how missing defense-in-depth controls can compound into full system compromise. Host firewall remediation was executed and verified during the engagement, and a prioritized remediation roadmap is provided below.

---

## 2. Scope & Methodology

### Target Environments
* **Host Layer:** Local Kali Linux Virtual Machine (`kali@kali`)
* **Network Layer:** Controlled local lab packet captures (`tcpdump` & Wireshark)
* **Application Layer:** Locally hosted OWASP Juice Shop (`http://localhost:3000` via Docker)

### Assessment Methodology
1. **Host Auditing:** Enumerated active network sockets (`ss`), audited OpenSSH daemon configurations (`grep`), evaluated host-based firewall posture (`ufw`), and inspected POSIX file permissions (`ls`).
2. **Defensive Network Analysis:** Captured controlled lab traffic and analyzed protocol distributions, cleartext payloads, and TCP SYN connection patterns using Wireshark display filters.
3. **Web Application Review:** Assessed HTTP security headers (`curl`), directory access controls, API error handling, and authentication input validation against OWASP Top 10 categories.
4. **Remediation & Verification:** Applied host firewall hardening and verified enforcement via before-and-after state checks.

### Risk Rating Criteria
| Severity | Impact & Likelihood Definition |
| :--- | :--- |
| **Critical** | Direct, unauthenticated compromise of administrative access or core application integrity. |
| **High** | Exposure of sensitive data, credentials, or complete absence of foundational network/host defenses. |
| **Medium** | Security misconfigurations or reconnaissance vectors that weaken defense-in-depth. |
| **Low / Info** | Minor hardening opportunities or verified baseline security controls. |

---

## 3. Consolidated Findings Summary

| ID | Domain | Affected Component | Severity | Summary of Finding | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **F-01** | Web | Login Endpoint (`/#/login`) | **Critical** | SQL Injection allows full Administrator authentication bypass | Documented |
| **F-02** | Web | Public Directory (`/ftp/`) | **High** | Open directory listing exposes `.bak` files, `.kdbx` vault, and internal docs | Documented |
| **F-03** | Network | HTTP Traffic (Port 80) | **High** | Cleartext HTTP headers and authentication data exposed in transit | Documented |
| **F-04** | Host | Host Firewall (`ufw`) | **High** | Host-based firewall disabled (`Status: inactive`) with no ingress filtering | **Remediated** |
| **F-05** | Web | HTTP Response Headers (`/`) | **Medium** | Permissive CORS (`*`) and missing CSP/HSTS security headers | Documented |
| **F-06** | Network | TCP Control Plane | **Medium** | Repeated TCP SYN probes without completed handshakes | Documented |
| **F-07** | Host | OpenSSH (`/etc/ssh/sshd_config`) | **Medium** | Hardening directives commented out; password auth defaults to enabled | Documented |
| **F-08** | Host | SSH File Permissions | **Low / Med** | `/etc/ssh/sshd_config` is world-readable (`0644`) to local users | Documented |
| **F-09** | Network | Protocol Distribution | **Low / Med** | Presence of unencrypted protocols alongside encrypted traffic | Documented |

---

## 4. Detailed Findings, Evidence & Remediation

### Domain A: Web Application Security

#### F-01: SQL Injection Authentication Bypass (Critical)
* **Affected Component:** User Login Form (`http://localhost:3000/#/login`)
* **Risk:** Unsanitized input in the email field is concatenated directly into a backend SQL query, allowing an attacker to bypass authentication and gain administrative privileges without valid credentials.
* **Evidence:**
  ![SQL Injection Login Bypass](evidence/04_sqli_login.png)
* **Recommended Remediation:**
  * Replace raw SQL string concatenation with **parameterized queries (prepared statements)** or ORM query bindings.
  * Enforce strict server-side input validation and implement MFA for administrative accounts.

#### F-02: Sensitive Data Exposure via Open Directory Listing (High)
* **Affected Component:** Public FTP Directory (`http://localhost:3000/ftp/`)
* **Risk:** Directory indexing is enabled, exposing sensitive internal files including backup configurations (`package.json.bak`, `package-lock.json.bak`), a KeePass database (`incident-support.kdbx`), and internal documents (`acquisitions.md`).
* **Evidence:**
  ![Exposed FTP Directory](evidence/02_ftp_exposure.png)
* **Recommended Remediation:**
  * Disable directory listing/indexing in the web server and application middleware.
  * Remove backup files (`.bak`), credential vaults (`.kdbx`), and internal documents from web-accessible paths.

#### F-05: Permissive CORS & Missing HTTP Security Headers (Medium)
* **Affected Component:** Root HTTP Response Headers (`http://localhost:3000`)
* **Risk:** `Access-Control-Allow-Origin: *` permits any external origin to issue cross-origin requests, while missing `Content-Security-Policy` (CSP) and `Strict-Transport-Security` (HSTS) headers weaken browser-side protections against XSS and downgrade attacks.
* **Evidence:**
  ![HTTP Headers Inspection](evidence/01_headers.png)
* **Recommended Remediation:**
  * Restrict `Access-Control-Allow-Origin` to an explicit allowlist of trusted origins.
  * Deploy a strict `Content-Security-Policy` header and enforce HTTPS with HSTS.

---

### Domain B: Network Security Analysis

#### F-03: Cleartext HTTP Traffic & Credential Exposure (High)
* **Affected Component:** Unencrypted HTTP Traffic (`http://`)
* **Risk:** Transmitting requests and authentication headers over plain HTTP exposes sensitive payloads in cleartext to any observer on the local network path.
* **Evidence:** Wireshark `http` filter capturing plaintext request headers (credentials redacted/sanitized).
  ![Wireshark HTTP Analysis](evidence/02_cleartext_http_auth.jpg)
* **Recommended Remediation:**
  * Enforce TLS/HTTPS across all web services and redirect Port 80 to Port 443.
  * Prohibit transmitting credentials or session tokens over unencrypted channels.

#### F-06: TCP SYN Probing Pattern (Medium)
* **Affected Component:** TCP Transport Layer (`tcp.flags.syn==1 && tcp.flags.ack==0`)
* **Risk:** Concentrated bursts of TCP SYN packets without completed handshakes indicate potential reconnaissance or port scanning activity.
* **Evidence:**
  ![Wireshark SYN Pattern](evidence/03_syn_scan_pattern.jpg)
* **Recommended Remediation:**
  * Configure IDS/IPS alerting and rate limiting for abnormal SYN rates or port sweeps.
  * Restrict exposed ports at the firewall level.

#### F-09: Protocol Mix & Unencrypted Protocol Visibility (Low / Medium)
* **Affected Component:** Lab Network Protocol Hierarchy
* **Risk:** Unencrypted protocols increase visibility gaps and interception risk if left enabled in production environments.
* **Evidence:**
  ![Protocol Hierarchy](evidence/01_protocol_hierarchy.jpg)
* **Recommended Remediation:**
  * Maintain a baseline of authorized protocols and disable unnecessary legacy or cleartext services.

---

### Domain C: Host System Security

#### F-04: Disabled Host-Based Firewall — Remediated (High)
* **Affected Component:** Uncomplicated Firewall (`ufw`)
* **Risk:** An inactive host firewall (`Status: inactive`) leaves all locally bound services reachable without network-layer ingress filtering.
* **Evidence (Before & After Remediation):**
  ![Inactive Firewall](evidence/finding3_firewall.jpg)
  ![Remediation Verified](evidence/remediation_verified.jpg)
* **Remediation Executed:** Configured `ufw` with a default-deny incoming policy, explicitly permitted SSH (`22/tcp`), and enabled the firewall persistently on startup.

#### F-07 & F-08: OpenSSH Hardening Defaults & File Permissions (Medium / Low-Med)
* **Affected Component:** `/etc/ssh/sshd_config`
* **Risk:** Hardening directives (`PasswordAuthentication`, `PermitRootLogin`) are commented out (defaulting to password authentication enabled), and the configuration file is world-readable (`0644`), aiding local reconnaissance.
* **Evidence:**
  ![SSH Audit](evidence/finding2_ssh.jpg)
  ![File Permissions Audit](evidence/finding4_permissions.jpg)
* **Recommended Remediation:**
  * Uncomment and set `PermitRootLogin no` and `PasswordAuthentication no` in `/etc/ssh/sshd_config`.
  * Restrict file permissions to root-only: `sudo chmod 600 /etc/ssh/sshd_config`.

---

## 5. Prioritized Remediation Roadmap

1. **Immediate (0–24 Hours — Critical/High):**
   * Patch SQL Injection in the login endpoint using parameterized queries (**F-01**).
   * Disable `/ftp/` directory indexing and remove sensitive `.bak`/`.kdbx` files (**F-02**).
   * Enforce HTTPS/TLS to eliminate cleartext HTTP traffic (**F-03**).
   * Maintain active `ufw` default-deny ingress filtering (**F-04 — Completed**).
2. **Short-Term (1–2 Weeks — Medium):**
   * Restrict CORS allowlists and deploy CSP/HSTS headers (**F-05**).
   * Enforce SSH key-based authentication and disable root login (**F-07**).
   * Implement SYN-scan alerting/rate-limiting rules (**F-06**).
3. **Ongoing Hygiene (Low / Baseline):**
   * Lock down `/etc/ssh/sshd_config` to mode `0600` (**F-08**) and periodically review protocol baselines (**F-09**).

---

## 6. Authorization & Sanitization Notice
All assessments documented in this report were performed exclusively within self-hosted, authorized local lab environments. All sensitive identifiers, credentials, and raw packet captures have been removed or redacted prior to publication.
