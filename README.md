# Phishing Email Investigations 🎣

**Analyst:** Valerie Ingersin · CompTIA Security+ · Google Cybersecurity Certificate
**Date:** December 2026
**Tools:** Python (custom header and link analyzer), email headers (SPF, DKIM, DMARC), MITRE ATT&CK

I investigated 5 real phishing emails the way a SOC analyst would: read the headers, check who really sent each email, trace where the links go, list the indicators of compromise (IOCs), and decide what action to take. I did not open any link or attachment; everything was checked statically.

Samples come from the public [phishing_pot](https://github.com/rf-peixoto/phishing_pot) research collection. All links below are "defanged" (`hxxps`, `[.]`) so they can't be clicked by mistake.

---

## Key finding

**3 of the 5 emails passed SPF, DKIM and DMARC.** Passing these checks only proves the email really came from the domain in the sender field. It does not prove that the domain belongs to the brand in the email. Attackers registered their own domains (`techdevelopments[.]co`, `daywork123[.]co[.]uk`, `olloum[.]com`) and set up email authentication on them. An analyst has to compare the **brand shown** with the **domain that sent it**.

| # | Pretends to be | Attack type | SPF / DKIM / DMARC | Verdict |
|---|---|---|---|---|
| 1 | Microsoft account team | Callback / reply scam | none / none / permerror | 🔴 Phishing |
| 2 | Microsoft (password expiry) | Credential harvesting | pass / pass / pass | 🔴 Phishing |
| 3 | Docusign | Credential harvesting via link tracker | pass / pass / pass | 🔴 Phishing |
| 4 | Supplier invoice (Halley Investment) | Fake invoice / payment fraud | pass / pass / best-guess pass | 🔴 Phishing |
| 5 | Netflix (German) | Card details theft | softfail / none / none | 🔴 Phishing |

---

## Case 1: Fake Microsoft "unusual sign-in" alert

- **Subject:** Microsoft account unusual signin activity
- **From:** "Microsoft account team" `no-reply@access-accsecurity[.]com`
- **Reply-To:** `solutionteamrecognizd02@gmail[.]com`
- **Return-Path:** `bounce@voluptasjnqww[.]co[.]uk`
- **Sending IP:** `89.144.9.90`
- **Auth:** SPF none · DKIM none · DMARC permerror

**Red flags**
1. The sender domain is a lookalike: real Microsoft alerts come from `accountprotection.microsoft.com`.
2. Three different domains appear: From, Reply-To (a free Gmail address) and Return-Path.
3. All three buttons ("Report The User", "click here") are `mailto:` links to the Gmail address. There is no website at all.
4. Fear trigger: a sign-in from "Russia/Moscow".

**How the attack works:** the victim emails the scammer to "report" the sign-in. The scammer then replies as "Microsoft support" and asks for a password, a one-time code or remote access. This is a **callback / reply scam**, and it beats link scanners because it has no links.

**ATT&CK:** T1566 Phishing · T1656 Impersonation · T1598 Phishing for Information

---

## Case 2: Microsoft "password expires today" (hidden characters)

- **From:** "Microsoft account team" `madison@olloum[.]com`
- **Sending IP:** `154.194.50.125` (relayed through Gmail SMTP)
- **Auth:** SPF pass · DKIM pass · DMARC pass
- **Link:** `hxxps://fls-a2a255fc-0469-447c-9b79-015b96ace6b1[.]laravel[.]cloud/attention!xxk[.]html#<victim email>`

**Red flags**
1. The display name says Microsoft, but the domain is `olloum[.]com`.
2. **Filter evasion:** words like "раѕѕԝоrd" use **Cyrillic look-alike letters** and hidden soft hyphens (`M­i­c­ro­so­ft`), so keyword filters don't see "password" or "Microsoft".
3. The link is hosted on a free cloud platform (`laravel.cloud`), with the victim's email in the URL after `#` to pre-fill a fake login page.
4. The bottom of the email is a **copied real business conversation** (an old RFQ thread) to make it look trustworthy and confuse filters.
5. Urgency: "expires today".

**ATT&CK:** T1566.002 Spearphishing Link · T1656 Impersonation · T1027 Obfuscation (homoglyphs)

---

## Case 3: Fake Docusign "document completed"

- **From:** "Docusign" `noreply@techdevelopments[.]co`
- **Sent through:** SendGrid (`smtp.sendgrid.net`)
- **Auth:** SPF pass · DKIM pass · DMARC pass
- **Link:** `hxxps://u42131177[.]ct[.]sendgrid[.]net/ls/click?...` (click-tracker redirect)

**Red flags**
1. Real Docusign mail comes from `docusign.net`, not `techdevelopments[.]co`.
2. The main button goes through a **SendGrid click-tracker**, which hides the final page from link scanners.
3. Footer links ("Contact Us", "Privacy", "Support") all point to `/`, so they go nowhere. A real company email would link to real pages.
4. The fake attachment name "Legal Contract.kmepv.PDF" in the subject has a random string in it.
5. It uses Docusign's real image server (`docucdn-a.akamaihd.net`) to look genuine.

**ATT&CK:** T1566.002 Spearphishing Link · T1656 Impersonation

---

## Case 4: Fake "Outstanding Invoice" (payment fraud)

- **From:** "Halley Investment" `halley-investment@daywork123[.]co[.]uk`
- **Sent through:** Postmark (`mtasv.net`)
- **Auth:** SPF pass · DKIM pass · DMARC best-guess pass
- **Link:** `hxxps://ankofort[.]com/start[.]php?invoice_number=phnsMjRM3JeF`

**Red flags**
1. The company name in the email ("Halley Investment") has nothing to do with the sending domain (`daywork123[.]co[.]uk`) or the link domain (`ankofort[.]com`). That's **three unrelated names**.
2. The greeting is empty ("Hi ,"): it's a mass mailing pretending to be personal.
3. There's no invoice number, amount or due date in the email itself. You only get them by clicking.
4. The link goes to a `.php` script, which can deliver malware or a fake login page.

**Why it matters for banks:** this is the same pattern used in **business email compromise (BEC)** and invoice fraud. A rushed accounts-payable employee pays or downloads.

**ATT&CK:** T1566.002 Spearphishing Link · T1204.001 User Execution: Malicious Link

---

## Case 5: Fake Netflix "subscription expiring" (German)

- **From:** "NETFLIX." `EGYLV0ZI@MOXANOIYP9RZ9FFDPQI7NFYNSTKH[.]com`
- **Return-Path:** `return@freediving[.]academy`
- **Sending IP:** `20.74.155.156`
- **Auth:** SPF softfail · DKIM none · DMARC none
- **Link:** `hxxps://redirectmetooffer[.]com/...`

**Red flags**
1. The sender domain is random letters, and the Return-Path is a freediving school.
2. "Profil aktualisieren" (update profile) goes to a redirect site to collect **card details**.
3. **21 hidden elements** (`display:none`, size 0) hold filler text to fool spam filters.
4. It also gives a support phone number to call, a common way to move the victim to a phone scam.
5. The subject starts with "FWD:" to look like a forwarded message.

**ATT&CK:** T1566.002 Spearphishing Link · T1656 Impersonation

---

## Indicators of compromise (IOCs)

Full list in [`iocs.csv`](iocs.csv). Summary:

| Type | Value | Case |
|---|---|---|
| Domain | access-accsecurity[.]com | 1 |
| Email | solutionteamrecognizd02@gmail[.]com | 1 |
| IP | 89.144.9.90 | 1 |
| Domain | olloum[.]com | 2 |
| URL | fls-a2a255fc-0469-447c-9b79-015b96ace6b1[.]laravel[.]cloud | 2 |
| IP | 154.194.50.125 | 2 |
| Domain | techdevelopments[.]co | 3 |
| Domain | daywork123[.]co[.]uk | 4 |
| Domain | ankofort[.]com | 4 |
| Domain | redirectmetooffer[.]com | 5 |
| Domain | freediving[.]academy | 5 |
| IP | 20.74.155.156 | 5 |

---

## What I would do as a SOC analyst

1. **Block** the sender domains and link domains above on the email gateway and web proxy.
2. **Search** the mail logs for other employees who got the same emails (same subject, sender or link domain), and pull them from inboxes.
3. **Check** whether anyone clicked (proxy logs) or replied (case 1). If yes, reset their password, end their active sessions and review their recent sign-ins.
4. **Report** brand abuse to Microsoft, Docusign and Netflix, and report the hosting accounts to Laravel Cloud, SendGrid and Postmark.
5. **Teach** staff with a short security awareness tip: *"A green check (SPF/DKIM pass) is not a safe check. Compare the brand to the sending domain."*

---

## How the analyzer works

[`analyze_eml.py`](analyze_eml.py) reads an `.eml` file and prints, without opening any link:

- sender, Reply-To and Return-Path domains (to spot mismatches)
- SPF, DKIM and DMARC results
- the sending IPs from the `Received` headers
- every link, defanged, plus its domain
- links whose shown text doesn't match their real target
- attachment names and SHA-256 hashes

```bash
python3 analyze_eml.py sample.eml
```

---

*Investigation and findings by me. Analyzer code written with an AI assistant. Samples: phishing_pot (public research collection).*
