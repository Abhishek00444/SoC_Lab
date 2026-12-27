# Phishing Email Analysis 01: Fake PayPal Transaction Notification

| Field | Detail |
|---|---|
| **Report ID** | PHISH-001 |
| **Analysis date** | 25 December 2026 |
| **Analyst** | Abhishek Kumar |
| **Sample source** | Educational sample from [jacobdcook/Phishing-Analysis-Lab](https://github.com/jacobdcook/Phishing-Analysis-Lab) |
| **Subject** | Invoice #PP-2026-8834291 - Payment of $849.99 Processed |
| **MITRE ATT&CK** | T1566.002 Phishing: Spearphishing Link |
| **Kill Chain phase** | Delivery |
| **Verdict** | Phishing (malicious) |
| **Confidence** | High |
| **Severity** | Medium in a real environment, pending a check of who clicked the link |

## 1. Summary

The email impersonates PayPal and claims a payment of $849.99 has been processed, a common "unexpected charge" lure that pushes the recipient to click a link to dispute it. Several independent indicators show it is phishing: a lookalike sender domain with no current registration record, failed SPF, DKIM and DMARC checks, sending infrastructure unrelated to PayPal, and a shortened link flagged by multiple vendors.

## 2. Indicators found

### Sender and domain

- **From domain:** `paypal-resolution[.]com`.
- WHOIS lookups through ICANN and who.is returned no record. This suggests the domain has been taken down or has expired, or that its registration details are hidden. It does not mean the domain was never registered, since it was used to send mail.
- PayPal does not send mail from this domain. The domain borrows the PayPal brand and adds a plausible-sounding word ("resolution").

### Headers and authentication

- **Received from:** `nl-ams-dc1[.]hostkey[.]com`, IP `87.120.37[.]118`. This is a server at a commercial hosting provider, not PayPal's mail infrastructure.
- **SPF:** Fail
- **DKIM:** Fail
- **DMARC:** Fail
- Legitimate PayPal mail would be expected to pass these checks. All three failing together is a strong sign the sender is not who it claims to be.

### URL analysis

- **Link in the email:** `hxxps://tinyurl[.]com/y6b3kw8e`
- **VirusTotal:** 3 vendors flagged the short URL as suspicious (Chong Lua Dao, SafeToOpen, SOCRadar).
- **Redirect chain** (checked with WhereGoes on 25 December 2026):

| Step | URL | Response |
|---|---|---|
| 1 | `tinyurl[.]com/y6b3kw8e` | 301 |
| 2 | `maps.google[.]com/?q=34.138425,-84.3937145` | 302 |
| 3 | `maps.google[.]com/maps?q=34.138425,-84.3937145` | 302 |
| 4 | `www.google[.]com/maps?q=34.138425,-84.3937145` | 200 |

The final destination is a legitimate Google Maps page for coordinates in the northern Atlanta area, Georgia. No malicious landing page was present at the time of analysis.

**What this means:** I
