# PortSwigger Web Security Academy — SQL Injection Practice Report

**Name:** Radha Sudam Kadam  
**Date:** December 12, 2026  
**Platform:** PortSwigger Web Security Academy (SQL Injection Learning Path)  
**Classification:** CWE-89 | OWASP Top 10: A03:2021 – Injection  
**Tools Used:** Burp Suite (Proxy, Repeater, Intruder, Collaborator), Microsoft Edge (FoxyProxy)  

---

## 1. Practice Overview
I completed hands-on SQL injection labs on PortSwigger Web Security Academy using Burp Suite to manually inspect HTTP requests, analyze backend database behavior, and extract data without relying on automated scanners. My practice covered:
* **In-Band & Logic-Based SQL Injection:** Bypassing `WHERE` clause filters to retrieve unreleased items, bypassing login authentication checks, determining column counts and compatible string columns via `UNION SELECT`, enumerating database versions and table/column metadata across non-Oracle (`information_schema`) and Oracle (`ALL_TAB_COLUMNS`) databases, and extracting stored credentials.
* **Blind & Out-of-Band (OAST) SQL Injection:** Inferring hidden database values character-by-character when direct output is suppressed, using Boolean conditional responses (`SUBSTRING`/`SUBSTR`), conditional divide-by-zero errors (`CASE WHEN` with `TO_CHAR(1/0)`), visible error-based type casts (`CAST((...) AS int)`), PostgreSQL time delays (`pg_sleep(10)` with URL-encoded `%3b`), and out-of-band DNS/HTTP exfiltration via Burp Collaborator.

---

## 2. PortSwigger SQLi Lab Summary
| Lab Name (PortSwigger Academy) | Parameter / Header Tested | Technique Used | What I Observed / Result |
| :--- | :--- | :--- | :--- |
| *SQL injection vulnerability in WHERE clause allowing retrieval of hidden data* | `category` (`GET /filter`) | Boolean condition (`' OR 1=1--`) | Overrode the `released = 1` filter so the application returned hidden, unreleased products in the catalog response. |
| *SQL injection vulnerability allowing login bypass* | `username` (`POST /login`) | Commenting out password check (`administrator'--`) | Terminated the SQL query right after the username check, bypassing password verification and logging in as `administrator`. |
| *SQL injection UNION attack, determining the number of columns returned by the query* | `category` (`GET /filter`) | `UNION SELECT` with `NULL` placeholders | Incrementally added `NULL` values until the HTTP 500 error stopped, confirming the exact column count of the original query. |
| *SQL injection attack, listing the database contents on non-Oracle databases* | `category` (`GET /filter`) | `UNION SELECT` + `information_schema` | Enumerated tables in `information_schema.tables`, found the randomized `users_*` table and columns in `information_schema.columns`, and retrieved the `administrator` password to log in. |
| *Blind SQL injection with conditional responses* | `TrackingId` (`Cookie` header) | Boolean conditional checks + `SUBSTRING()` | Verified true vs. false conditions via the presence/absence of the `"Welcome back!"` banner, then extracted the `administrator` password one character at a time. |
| *Blind SQL injection with conditional errors* | `TrackingId` (`Cookie` header) | Oracle conditional error (`CASE WHEN ... THEN TO_CHAR(1/0)`) | Triggered HTTP 500 internal server errors selectively when password length and `SUBSTR()` character checks against `users` evaluated to true. |
| *Visible error-based SQL injection* | `TrackingId` (`Cookie` header) | Type-conversion error (`CAST((SELECT ...) AS int)`) | Forced the database to include the subquery's string output (`administrator` username and password) directly inside the visible SQL error message. |
| *Blind SQL injection with time delays* | `TrackingId` (`Cookie` header) | Stacked/concatenated time delay | Triggered an intentional server-side delay (`pg_sleep(10)`) to confirm blind SQL execution even without visible output or error changes. |
| *Blind SQL injection with time delays and information retrieval* | `TrackingId` (`Cookie` header) | Stacked PostgreSQL delay (`%3b SELECT CASE WHEN ... THEN pg_sleep(10)`) | Used URL-encoded `%3b` to stack a conditional `pg_sleep(10)` call, measuring 10-second response delays in Burp Repeater to confirm each character of the `administrator` password. |
| *Blind SQL injection with out-of-band interaction* | `TrackingId` (`Cookie` header) | OAST DNS lookup via Burp Collaborator | Injected an external lookup payload that forced the database server to send a DNS query to my Burp Collaborator subdomain. |
| *Blind SQL injection with out-of-band data exfiltration* | `TrackingId` (`Cookie` header) | XXE-encoded OAST DNS lookup via Burp Collaborator | Bypassed input filtering using XML entity encoding inside the cookie payload so the Oracle database resolved a subdomain containing the `administrator` password to Burp Collaborator. |

---

## 3. Sample Lab Walkthrough & Payload Notes
* **Lab:** *Blind SQL injection with conditional responses* (Practitioner)  
* **Payload Used (in Burp Repeater `Cookie` header):**
  ```sql
  TrackingId=8uc1Q2VGjdKW3ZbD' and (select 'a' from users where username='administrator')='a
