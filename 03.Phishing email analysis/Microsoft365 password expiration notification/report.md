# Phishing Email Analysis 02: Fake Microsoft 365 Password Expiry Notice

| Field | Detail |
|---|---|
| **Report ID** | PHISH-002 |
| **Analysis date** | 25 December 2026 |
| **Analyst** | Abhishek Kumar |
| **Sample source** | Example email from [Loupe-tools/Loupe](https://github.com/Loupe-tools/Loupe/blob/main/examples/email/phishing-example.eml) |
| **Subject** | [URGENT] Your Microsoft 365 password expires today, action required |
| **MITRE ATT&CK** | T1566.002 Phishing: Spearphishing Link (credential harvesting lure) |
| **Kill Chain phase** | Delivery |
| **Verdict** | Phishing (malicious) |
| **Confidence** | High |
| **Severity** | High if a user clicked and entered credentials, otherwise Medium |

## 1. Summary

The email impersonates Microsoft and tells the recipient their Microsoft 365 password expires today, a common credential-harvesting lure. The urgency in the subject, a sender domain that is not Microsoft's, failed authentication, a mismatched Reply-To, a link to an unrelated domain and a hidden tracking pixel all point to phishing.

*Note: this is a synthetic sample. The domains use reserved "example" names (`.example` and `example.com`), which cannot be registered and are used in documentation. That is why WHOIS finds no record, and it means the indicators are illustrative rather than live threat data.*

## 2. Indicators found

### Sender and domain

- **From domain:** `microsoft-security[.]example`.
- WHOIS lookups via ICANN and who.is returned no record. In this sample that is because `.example` is a reserved name. For a real case, a missing WHOIS record would more often mean a taken-down or expired domain.
- The domain uses Microsoft's name with a generic word ("security") to look official, but it does not belong to Microsoft. This is brand impersonation through a lookalike name.

### Headers and authentication

- **Received from:** unknown host, IP `185.220.101[.]45`.
- **SPF:** Fail
- **DKIM:** Fail
- **DMARC:** Fail
- **Reply-To:** `attacker@evil[.]example[.]com`, an address unrelated to the sender or to Microsoft. Replies would go to the attacker, not to a Microsoft mailbox.
- Legitimate Microsoft mail would pass authentication, and its Reply-To would not point to an unrelated domain.

### Content and urgency

- The subject uses capitalised urgency ("URGENT", "expires today", "action required") to push the recipient to act without checking, a standard social-engineering tactic.

### URL analysis

- **Link:** `hxxp://microsoft-security-verify[.]example[.]com/login?user=victim@example[.]com`
- The registrable domain (eTLD+1) is `example[.]com`. `microsoft-security-verify` is only a subdomain, so the link does not lead to Microsoft. Attackers put brand names in subdomains because many people read only the start of the address.
- The link uses plain **HTTP**, not HTTPS. Microsoft's sign-in pages use HTTPS, so this is another red flag.
- The recipient's email address is **pre-filled in the query string** (`user=victim@example[.]com`). This makes the fake login page look personalised and believable, and it tells the attacker which target clicked.

### Tracking pixel

- A hidden image at `hxxp://tracker[.]evil[.]example[.]com/pixel.gif?id=victim-001` is loaded when the email is opened. It lets the sender know the address is active and the message was opened, which helps target later attacks. Disabling automatic image loading stops it.

## 3. Indicators of compromise (IOCs)

| Type | Value (defanged) |
|---|---|
| Sender domain | `microsoft-security[.]example` |
| Reply-To | `attacker@evil[.]example[.]com` |
| Sending IP | `185.220.101[.]45` |
| Phishing URL | `hxxp://microsoft-security-verify[.]example[.]com/login?user=victim@example[.]com` |
| Tracking pixel | `hxxp://tracker[.]evil[.]example[.]com/pixel.gif?id=victim-001` |
| Subject line | [URGENT] Your Microsoft 365 password expires today, action required |

## 4. Verdict

**Phishing.** A sender domain that is not Microsoft's, three failed authentication checks, a mismatched Reply-To, a link that impersonates Microsoft through a subdomain on an unrelated domain, an HTTP login link with the victim's address pre-filled, a tracking pixel and urgent wording together make this a credential-harvesting phishing email.

## 5. Recommended actions

1. Block the sender domain, the Reply-To address, the link domain and the sending IP at the mail gateway and web proxy. *(In this synthetic sample the domains use reserved example names. In a real case, block the attacker's actual domains.)*
2. Search mail logs for other messages with the same sender, subject or link, and quarantine them.
3. Check whether any user clicked the link: search proxy logs for the phishing domain and the `/login` path to find affected users and times.
4. If a user entered credentials, reset the password, revoke active sessions and review recent sign-in activity for the account.
5. Disable automatic image loading in the mail client to stop tracking pixels.
6. Share the lure (fake Microsoft 365 password-expiry notice) in staff awareness communications, with a reminder that Microsoft will not ask for credentials through a link in an email.
7. Report the domains to the relevant abuse and takedown services.

## 6. Notes and limitations

- This was analysed from an example email file, so I had no real recipients, mailbox logs or proxy data to assess impact.
- The reserved "example" domains mean I could not do live reputation lookups on the domains.
