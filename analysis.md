# Analysis of each email

The evidence behind the verdicts in the [README](README.md). Dangerous addresses are written in a safe form, such as `hxxps://bad[.]example`, so they can't be clicked.

## 1. Fake Microsoft sign-in alert (`sample-2931.eml`)

![Fake Microsoft alert with a Report The User button](screenshots/sample-1-microsoft.png)

- The email has no web links. Its buttons start a new email to `assistant[.]supp0rt[.]acc0unt[@]gmail[.]com`, with zeros in place of the letter "o".
- The attacker probably continues the scam with anyone who writes back.
- A hidden tracking image on `thebandalisty[.]com` can tell the sender that the email was opened.
- The "Russia/Moscow" IP address in the text is part of the story, so it is not recorded as an indicator.

## 2. Fake Netflix block (`sample-7218.eml`)

- The From address is exactly `netflix.com`, so it looks right to the reader.
- The first `Received` header shows it came from `evidencehquietlybm[.]com` at `170[.]187[.]181[.]7`.
- Most links go to the real Netflix. Only the "update your account" button goes to `i-6otvybu4aq-rj[.]a[.]run[.]app`, on Google's cloud hosting.
- Extra spaces inside words, such as "con t a", look like an attempt to get past spam filters.

## 3. Fake DocuSign request (`sample-7247.eml`)

- SPF and DKIM pass, but for `amazonses.com`, the Amazon service used to send it. The From address says `lge.com`. They don't match, so DMARC fails.
- The person named in the From address is probably a victim of forgery, so the name is left out here.
- The button goes to a page on Netlify, a free hosting service. The end of the link holds the recipient's email address in base64, which could be used to fill in a fake login page.

## 4. Fake DHL parcel notice (`sample-8777.eml`)

![Fake DHL email with a red button showing a dhl.de address](screenshots/sample-4-dhl.png)

- The button shows `https://dhl.de/64737874588` but goes to `hxxps://share[.]google/itkvLinEEr91BIf6T`, a Google sharing link that hides the final address.
- In `dhl.de.securdeutsh[.]com`, the real domain is the last part, `securdeutsh[.]com`. The `dhl.de` in front is only decoration.
- The headers show it start at `92[.]113[.]149[.]72`, where SPF gave a soft fail. It then went through a Microsoft 365 tenant, and SPF passed at the next check.
- The images load from DHL's real website, which makes it look more convincing.

## 5. Fake Microsoft password notice (`sample-1602.eml`)

![Fake Microsoft email with a Keep My Same Password button](screenshots/sample-5-password.png)

- It passes SPF, DKIM and DMARC, because it really was sent by `plugandplay.co[.]id`. That domain has nothing to do with Microsoft.
- "Password" is spelled with Cyrillic letters that look like English ones, and 34 invisible hyphens split up other words. Both hide the text from filters.
- An unrelated business conversation is pasted at the bottom, probably to make the email look normal to filters.
- The button goes to a page on `laravel[.]cloud`, with the recipient's address at the end of the link.

The warnings from the script, run on Windows:

![Warnings for the fake password email](screenshots/my-run-password.png)

## 6. Fake PayPal billing notice (`sample-1970.eml`)

![Fake PayPal email with a phone number to call](screenshots/sample-6-paypal.png)

- There are no links and no working attachment, so a link scanner finds nothing.
- The aim is to make the reader call `858-308-4505`. This is called callback phishing.
- The sender is a personal Gmail account, and PayPal does not send bills from Gmail.

## 7. Fake Amazon Prime notice (`sample-11740.eml`)

![PDF with an Update Payment Information button](screenshots/sample-7-amazon-pdf.png)

- The email itself is almost empty. The message is in `Amazon-L6Z18.pdf`.
- The PDF has no JavaScript and nothing that runs on opening. Its danger is a link to a page on `script[.]google[.]com`.
- The link sits in a compressed part of the PDF, so a plain text search of the file misses it.
- Microsoft's filter gave the email a spam score of 1, which means "not spam".

## 8. Fake Ledger breach notice (`sample-4327.eml`)

- It was sent through Mailchimp from the account of a different company, `canix.com`, and passes every check. The account was probably taken over.
- The visible link is a Mailchimp tracking link, which hides the target. The plain text copy of the same email gives it away: `hxxps://ledger[.]critical-update[.]com`.
- It uses fear of losing money to push the reader into installing a fake "upgrade".

## 9. Genuine FTX notice from Kroll (`sample-11706.eml`)

- The script raised three warnings, because the links go through SendGrid, a mail service. Looked at alone, that is suspicious.
- The domain is a real subdomain of `kroll.com`, and all three checks pass for it. The plain text copy shows links only to Kroll and FTX.
- CoinDesk [reported](https://coindesk.com/business/2023/07/20/ftx-users-potentially-targeted-in-possible-phishing-attack-as-bankruptcy-claims-deadline-nears/) that many FTX users got a Kroll email about this deadline that same Monday, 17 July 2023.
- **Verdict:** a false alarm. The collection stores it as phishing, but the evidence says otherwise.
