# Web Application Security Assessment: SQL Injection (SQLi)

**Prepared by:** Radha Sudam Kadam  
**Assessment Date:** December 2026  
**Target Environment:** PortSwigger Web Security Academy (Controlled Lab Environment)  
**Testing Methodology:** OWASP Web Security Testing Guide (WSTG-INPV-05)  
**Tools Utilized:** Burp Suite Professional (Proxy, Repeater, Collaborator), Microsoft Edge with FoxyProxy  

---

## 1. Executive Summary

During a structured web application security assessment of the PortSwigger Web Security Academy SQL Injection lab suite, multiple high-severity SQL injection vulnerabilities were identified and verified across query parameters, session tracking cookies, and XML-formatted request bodies. 

Insufficient input validation and direct string concatenation into backend SQL queries enabled unauthorized data retrieval, authentication bypass, database schema enumeration, conditional error extraction, and out-of-band (OAST) network interactions. If present in a production environment, these vulnerabilities would allow an unauthenticated attacker to compromise administrative accounts, exfiltrate sensitive user credentials, and bypass application-level security controls.

---

## 2. Vulnerability Classification & Risk Rating

| Attribute | Classification / Standard |
| :--- | :--- |
| **Vulnerability Name** | SQL Injection (In-Band, Blind Error-Based, Time-Based, and Out-of-Band) |
| **Overall Severity** | **Critical** |
| **OWASP Top 10** | A03:2021 / A05:2025 – Injection |
| **CWE Mapping** | CWE-89: Improper Neutralization of Special Elements used in an SQL Command |
| **CAPEC Mapping** | CAPEC-66: SQL Injection |
| **WASC Threat Classification** | WASC-19: SQL Injection |

---

## 3. Technical Findings & Exploitation Methodology

### 3.1 In-Band SQL Injection (`WHERE` Clause & Authentication Bypass)
* **Affected Vectors:** Product category filter parameters (`category`) and login authentication forms (`username` / `password`).
* **Root Cause:** User-controlled input was interpolated directly into SQL queries without parameterization, permitting control characters (`'`) and inline SQL comments (`--` or `#`) to alter query logic.
* **Proof of Concept:**
  * **Filter Bypass:** Injecting `' OR 1=1--` into the category parameter forced the `WHERE` clause to evaluate as unconditionally true, exposing unreleased and hidden inventory items.
  * **Authentication Bypass:** Injecting `administrator'--` into the username field terminated the query prior to password verification, granting immediate administrative session access.

### 3.2 `UNION`-Based SQL Injection & Database Enumeration
* **Affected Vector:** Application endpoints returning query results directly within the HTTP response body.
* **Methodology:**
  1. **Column Count Determination:** Utilized `ORDER BY` increments and `UNION SELECT NULL` probes to identify the exact number of columns returned by the original query.
  2. **Data Type Verification:** Substituted string literals (`'a'`) into each `NULL` position to confirm which columns accepted text output.
  3. **Schema & Credential Extraction:** Queried database metadata (`information_schema.tables`, `information_schema.columns`, `version()`, and `dual` on Oracle backends) to enumerate the `users` table and retrieve stored `administrator` credentials.
* **Sample Payload (Oracle Database):**
  ```sql
  ' UNION SELECT username || '~' || password FROM users--
