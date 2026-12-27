# Phishing Email Investigation

An investigation of nine emails: checking who really sent them, where their links go, and which details a security team should block.

> The emails are **real**. They come from [Phishing Pot](https://github.com/rf-peixoto/phishing_pot), a public research collection, which replaces the recipient's address with `phishing@pot`. The analysis, the scripts and this report were made with Claude, an AI assistant.
>
> No phishing link was opened, so what the linked pages did is not known, and neither is whether they still exist. The emails were analysed offline, and two indicators were then looked up on VirusTotal. Dangerous addresses are written in a safe form, such as `hxxps://bad[.]example`, so they can't be clicked.

## Objective

- Analyse sample phishing emails.
- Inspect the sender information and headers.
- Identify suspicious links.
- Record indicators of compromise (IOCs), the details that help find or block the same attack elsewhere.

## Tools used

| Tool | Used for |
|---|---|
| Python | Reading the emails without opening them |
| `tools/analyze_email.py` | Showing senders, headers, links, attachment hashes and warning signs |
| `tools/get_samples.py` | Downloading the same nine emails |
| PowerShell | Running the scripts on Windows |
| VirusTotal | Checking what security vendors say about an indicator |

**Sender checks used**

| Check | Question it answers |
|---|---|
| SPF | Was this server allowed to send for the Return-Path domain? |
| DKIM | Was the email signed by a domain, and is it unchanged since? |
| DMARC | Does the domain that passed match the From address people see? |

## Lab setup

1. Installed Python on a Windows laptop.
2. Downloaded this project and opened PowerShell in its folder.
3. Downloaded nine sample emails from Phishing Pot. The script checks each file's hash, so the samples are always the same:

```
python tools/get_samples.py
```

4. Analysed each email as text, without opening it:

```
python tools/analyze_email.py samples/sample-8777.eml
```

**Safety:** these are real phishing emails. Don't open them in a mail program or browser. They are not included in this repository, and antivirus software may remove them.

## Screenshots

**Downloading the samples** in PowerShell

![PowerShell showing nine saved sample emails](screenshots/my-run-download.png)

**The fake DHL email,** as the reader sees it. The button shows a `dhl.de` address.

![Fake DHL email with a red button showing a dhl.de address](screenshots/sample-4-dhl.png)

**The same email in the script.** The link really goes to `share.google`. The delivery path is cut out to save space.

![Script output for the fake DHL email](screenshots/my-run-dhl.png)

**VirusTotal result for the fake Amazon PDF:** 7 of 58 security vendors flag it

![VirusTotal showing 7 of 58 vendors flagging the PDF](screenshots/my-virustotal-pdf.png)

**VirusTotal result for the fake DHL domain:** none flag it as malicious, but two mark it as spam

![VirusTotal showing 0 of 92 vendors flagging the domain](screenshots/my-virustotal-domain.png)

**A false alarm:** three warnings on a genuine email

![Warnings for the genuine Kroll email](screenshots/my-run-false-alarm.png)

The other fake emails are shown in [analysis.md](analysis.md).

## Investigation steps

**1. Compare the sender's name with the real address**

The fake Microsoft alert came from `78prni3xfg[.]com`, and the fake PayPal notice from a personal Gmail account.

**2. Check SPF, DKIM and DMARC**

The fake Netflix email failed all three. The fake DocuSign email passed SPF and DKIM for Amazon's mail service, but failed DMARC because the From address used `lge.com`.

**3. Follow the delivery path**

The oldest `Received` header shows where an email started. The fake Netflix email came from `evidencehquietlybm[.]com`, not Netflix.

**4. Compare what each link shows with where it goes**

The fake DHL link shows `dhl.de` but goes to `share[.]google`.

**5. Look for hidden tricks**

The fake Microsoft password email uses Cyrillic letters that look like English ones, and 34 invisible hyphens. The fake Amazon email hides its link inside a PDF.

**6. Look up indicators on VirusTotal**

Two were checked: the Amazon PDF, by its hash, and the fake DHL domain.

**7. Rule out false alarms**

The Kroll email raised three warnings, but its domain, sender checks and a [news report](https://coindesk.com/business/2023/07/20/ftx-users-potentially-targeted-in-possible-phishing-attack-as-bankruptcy-claims-deadline-nears/) all support it being genuine.

The full evidence for each email is in [analysis.md](analysis.md).

## Findings

Eight of the nine emails are phishing. One is genuine, and was included to test the method.

| # | Email | Verdict | Deciding evidence |
|---|---|---|---|
| 1 | Microsoft "unusual sign-in" | Phishing | Sent from `78prni3xfg[.]com`; replies go to a Gmail address |
| 2 | Netflix "account blocked" | Phishing | Claims to be `netflix.com`, but SPF, DKIM and DMARC all fail |
| 3 | DocuSign "review and sign" | Phishing | Uses LG's domain without permission; DMARC fails |
| 4 | DHL parcel notice | Phishing | Link shows `dhl.de` but goes somewhere else |
| 5 | Microsoft "password expires" | Phishing | Passes every check, but the sender is an unrelated company |
| 6 | PayPal "$406.65 approved" | Phishing | Sent from a personal Gmail account; gives a phone number to call |
| 7 | Amazon Prime "renewal failed" | Phishing | The link is hidden inside a PDF |
| 8 | Ledger "data breach" | Phishing | Sent through another company's Mailchimp account |
| 9 | FTX claims deadline, from Kroll | Genuine | The domain belongs to Kroll, and the message matches a reported mailing |

**Main lesson:** passing SPF, DKIM and DMARC does not make an email safe. Samples 5, 6 and 8 pass all three. The checks show which domain sent an email, not whether that domain is honest.

### Sender check results

| # | From name | Real sender domain | SPF | DKIM | DMARC |
|---|---|---|---|---|---|
| 1 | Microsoft account team | `78prni3xfg[.]com` | none | none | none |
| 2 | Netflix | `netflix.com` (forged) | fail | fail | fail |
| 3 | DocuSign | `lge.com` (forged) | pass | pass | **fail** |
| 4 | DHL Paket | `dhl.de.securdeutsh[.]com` | pass | none | best guess pass |
| 5 | Microsoft account team | `plugandplay.co[.]id` | pass | pass | pass |
| 6 | PayPal Service | `gmail.com` | pass | pass | pass |
| 7 | Prime Activation | `studiozp.com[.]mx` | none | none | none |
| 8 | Ledger | `canix.com` | pass | pass | pass |
| 9 | FTX Noticing | `noticing.ra.kroll.com` | pass | pass | pass |

"Best guess pass" is Microsoft's wording for a domain that has no DMARC record but would probably have passed.

### Indicators of compromise

All 33 are in [iocs.csv](iocs.csv), each with its source, confidence and suggested action. The most useful are:

| Type | Indicator | Sample |
|---|---|---|
| Domain | `nertynedpoli[.]co` | 1 |
| Domain | `evidencehquietlybm[.]com` | 2 |
| Domain | `securdeutsh[.]com` | 4 |
| Domain | `critical-update[.]com` | 8 |
| Link host | `i-6otvybu4aq-rj[.]a[.]run[.]app` | 2 |
| Link host | `na3-2494816330289057780140[.]netlify[.]app` | 3 |
| Link host | `fls-a29a98c2-ee2b-4bc3-8f93-3b6e5a7c6f8a[.]laravel[.]cloud` | 5 |
| Email | `assistant[.]supp0rt[.]acc0unt[@]gmail[.]com` | 1 |
| Phone | `858-308-4505` | 6 |
| File (SHA-256) | `270d25167b0016f8a2995fe089ba77da6ebe657619db3c80411a470de52bd6b1` | 7 |

**Not everything should be blocked.** Two addresses belong to Amazon and Mailchimp mail servers that many honest companies share. Whole services such as `share.google` and `netlify.app` should not be blocked either, only the exact link or host.

Some of these emails date from 2023, so check that an indicator is still in use before blocking it.

### VirusTotal results

Looked up on 27 December 2026.

| Indicator | Sample | Result |
|---|---|---|
| `Amazon-L6Z18.pdf`, by its SHA-256 hash | 7 | 7 of 58 security vendors call it malicious, and most of them name it as phishing |
| `securdeutsh[.]com` | 4 | 0 of 92 call it malicious, but alphaMountain.ai and Fortinet mark it as spam |

- **The PDF:** VirusTotal agrees with the verdict. Even so, most vendors missed it more than three years after the email was sent.
- **The domain:** a score of 0 does not make it safe. The email uses it to pose as DHL, with a link that hides its real target. VirusTotal also shows the domain was created 11 months earlier, which is around when the email was sent on 29 January 2026. A brand new domain is a common warning sign.

**Lesson:** VirusTotal supports a verdict, but it doesn't replace reading the email.

### Attack techniques

| Technique | MITRE ATT&CK | Samples |
|---|---|---|
| Phishing link | T1566.002 | 2, 3, 4, 5, 8 |
| Phishing attachment | T1566.001 | 7 |
| Phishing by phone call | T1566.004 | 6 |
| Pretending to be a trusted company | T1656 | 1 to 8 |

## Recommendations

**If one of these reached a company**

- Search all mailboxes for the sender, subject and links, and remove every copy.
- Check web logs for anyone who opened a link, and phone records for calls to the number in sample 6.
- Reset the password and end the sessions of anyone who entered their details.
- Block the indicators marked "Block" in `iocs.csv`.

**Prevent it happening again**

- Reject or quarantine email that fails DMARC.
- Flag emails that name a known brand but come from another domain. This catches seven of the eight phishing emails here, and DMARC catches the other.
- Scan links inside PDF attachments.
- Use phishing-resistant sign-in, such as passkeys.
- Teach people to check the real sender, and to contact companies through their official website.

---

Samples: [Phishing Pot](https://github.com/rf-peixoto/phishing_pot) by rf-peixoto, under the [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/) licence, which does not allow commercial use. The emails are not copied into this project. The screenshots show their content with links and remote images removed.
