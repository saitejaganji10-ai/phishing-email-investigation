#!/usr/bin/env python3
"""Static phishing email analyser. Python standard library only.

Reads .eml files and prints sender details, authentication results, the
delivery path, links and attachment hashes. It never opens a link, runs an
attachment or contacts the network. All output is defanged (hxxp, [.]).

Usage:  python analyze_email.py sample.eml [more.eml ...] [--json out.json]
"""
import argparse, base64, hashlib, html, ipaddress, json, os, re, sys, unicodedata, zlib
from email import policy
from email.header import decode_header, make_header
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

URL_RE = re.compile(r"""https?://[^\s<>"'\\)\]]+""", re.I)
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
BRANDS = ["microsoft", "paypal", "docusign", "amazon", "netflix", "dhl", "fedex",
          "ledger", "metamask", "apple", "norton", "coinbase"]


def defang(text):
    """Make addresses unclickable: hxxps://bad[.]example, user[@]bad[.]example"""
    text = re.sub(r"http(s?)://", r"hxxp\1://", str(text), flags=re.I)
    text = re.sub(r"(?<=\w)\.(?=\w)", "[.]", text)
    return text.replace("@", "[@]")


def decode(value):
    if value is None:
        return ""
    try:
        value = str(make_header(decode_header(value)))
    except Exception:
        value = str(value)
    return re.sub(r"\s+", " ", value).strip()


def domain_of(address):
    address = parseaddr(address)[1] or address
    # Use the last @: bounce addresses can hold the recipient's address too.
    m = re.search(r"@([\w.-]+)[^@]*$", address)
    return m.group(1).lower().strip(".") if m else ""


def related(a, b):
    """True when one domain equals, or is a subdomain of, the other."""
    return bool(a and b) and (a == b or a.endswith("." + b) or b.endswith("." + a))


class LinkParser(HTMLParser):
    """Collects links with their visible text, forms, remote images and text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self.images, self.text = [], [], [], []
        self._href, self._label, self._skip = None, [], 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("style", "script"):
            self._skip += 1
        if tag in ("a", "area") and attrs.get("href"):
            self._close()
            self._href = attrs["href"].strip()
        elif tag == "form":
            self.forms.append((attrs.get("action") or "").strip())
        elif tag == "img":
            if (attrs.get("src") or "").lower().startswith("http"):
                self.images.append(attrs["src"].strip())
            if self._href:
                self._label.append("[image]")

    def handle_endtag(self, tag):
        if tag in ("style", "script"):
            self._skip = max(0, self._skip - 1)
        if tag == "a":
            self._close()

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href:
            self._label.append(data)

    def _close(self):
        if self._href:
            label = re.sub(r"\s+", " ", "".join(self._label)).strip()
            self.links.append((self._href, label))
        self._href, self._label = None, []


def body_text(part):
    raw = part.get_payload(decode=True) or b""
    charset = part.get_content_charset() or "utf-8"
    try:
        return raw.decode(charset, "replace")
    except LookupError:
        return raw.decode("utf-8", "replace")


def auth_results(msg):
    """First Authentication-Results header: the one added by the last server."""
    header = decode(msg.get("Authentication-Results"))
    out = {}
    for key in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{key}=(\w+)", header, re.I)
        out[key] = m.group(1).lower() if m else "missing"
    for key, pattern in (("spf_domain", r"smtp\.mailfrom=([^\s;]+)"),
                         ("dkim_domain", r"header\.d=([^\s;]+)"),
                         ("dmarc_domain", r"header\.from=([^\s;]+)")):
        m = re.search(pattern, header, re.I)
        out[key] = m.group(1).lower() if m else ""
    return out


def public_ips(text):
    found = []
    for ip in IP_RE.findall(text):
        try:
            if ipaddress.ip_address(ip).is_global and ip not in found:
                found.append(ip)
        except ValueError:
            pass
    return found


def pdf_links(blob):
    """Link targets in a PDF, including those inside compressed streams."""
    chunks = [blob]
    for stream in re.findall(rb"stream\r?\n(.*?)\r?\nendstream", blob, re.S):
        try:
            # Cap the output so a hostile file cannot fill the memory.
            chunks.append(zlib.decompressobj().decompress(stream, 5_000_000))
        except zlib.error:
            pass
    found = []
    for chunk in chunks:
        for uri in re.findall(rb"/URI\s*\(([^)]*)\)", chunk):
            uri = uri.decode("latin-1")
            if uri not in found:
                found.append(uri)
    return found


def lookalike_words(text):
    """Words that mix Latin letters with Cyrillic or Greek ones."""
    found = []
    for word in re.findall(r"\w+", text.replace("\u00ad", "")):
        scripts = {unicodedata.name(c, "?").split()[0] for c in word if c.isalpha()}
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"} and word not in found:
            found.append(word)
    return found


def hidden_address(url):
    """True when the part after # is an email address in base64."""
    fragment = url.partition("#")[2]
    try:
        return b"@" in base64.b64decode(fragment, validate=True) if len(fragment) > 8 else False
    except ValueError:
        return False


def analyse(path):
    with open(path, "rb") as handle:
        data = handle.read()
    msg = BytesParser(policy=policy.compat32).parsebytes(data)
    sender = decode(msg.get("From"))
    m = re.search(r"<([^<>]*@[^<>]*)>\s*$", sender)
    address = m.group(1).strip() if m else parseaddr(sender)[1]
    name = sender[:m.start()].strip(' "') if m else parseaddr(sender)[0]
    links, forms, images, texts, files = [], [], [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype, fname = part.get_content_type(), part.get_filename()
        if ctype == "text/html" and not fname:
            parser = LinkParser()
            parser.feed(body_text(part))
            parser._close()
            links += parser.links
            forms += parser.forms
            images += parser.images
            texts.append(" ".join(parser.text))
        elif ctype == "text/plain" and not fname:
            text = body_text(part)
            texts.append(text)
            links += [(html.unescape(u), "") for u in URL_RE.findall(text)]
        elif fname or ctype.startswith("application/"):
            blob = part.get_payload(decode=True) or b""
            files.append({"name": decode(fname) or "(no name)", "type": ctype, "size": len(blob),
                          "md5": hashlib.md5(blob).hexdigest(),
                          "sha256": hashlib.sha256(blob).hexdigest(),
                          "links": pdf_links(blob) if blob[:5] == b"%PDF-" else []})
    seen, unique = set(), []
    for url, label in links:
        if url not in seen:
            seen.add(url)
            unique.append({"url": url, "text": label[:120]})
    received = [decode(h) for h in msg.get_all("Received", [])]
    r = {
        "file": os.path.basename(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "subject": decode(msg.get("Subject")), "date": decode(msg.get("Date")),
        "from_name": name, "from_address": address, "from_domain": domain_of(address),
        "reply_to": decode(msg.get("Reply-To")), "return_path": decode(msg.get("Return-Path")),
        "message_id": decode(msg.get("Message-ID")), "mailer": decode(msg.get("X-Mailer")),
        "auth": auth_results(msg),
        "sender_ip": decode(msg.get("X-Sender-IP")),
        "received": received, "received_ips": public_ips(" ".join(received)),
        "links": unique, "forms": forms, "remote_images": sorted(set(images)),
        "attachments": files,
        "text": re.sub(r"\s+", " ", " ".join(texts)).strip(),
    }
    r["flags"] = flags(r)
    return r


def flags(r):
    """Simple checks. A flag is a reason to look closer, not a verdict."""
    out, dom, auth = [], r["from_domain"], r["auth"]
    for brand in BRANDS:
        if re.search(rf"\b{brand}", r["from_name"] + " " + r["subject"], re.I):
            if not re.search(rf"(^|\.){brand}\.[a-z.]{{2,6}}$", dom):
                out.append(f"Names {brand} but the sender domain is {dom or 'missing'}")
    reply = domain_of(r["reply_to"])
    if reply and not related(reply, dom):
        out.append(f"Replies go to a different domain: {reply}")
    bounce = domain_of(r["return_path"])
    if bounce and dom and not related(bounce, dom):
        out.append(f"Return-Path domain differs from From: {bounce}")
    for key in ("spf", "dkim", "dmarc"):
        if auth[key] in ("fail", "softfail", "none", "permerror", "temperror"):
            out.append(f"{key.upper()} result: {auth[key]}")
    for link in r["links"]:
        shown = re.search(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})", link["text"], re.I)
        try:
            host = (urlsplit(link["url"]).hostname or "").lower()
        except ValueError:
            host = ""
        if shown and host and not related(re.sub(r"^www\.", "", shown.group(1).lower()),
                                          re.sub(r"^www\.", "", host)):
            out.append(f"Link shows {shown.group(1)} but goes to {host}")
        if IP_RE.fullmatch(host):
            out.append(f"Link goes to a bare IP address: {host}")
        if hidden_address(link["url"]):
            out.append(f"Link to {host} carries an email address in base64")
    for f in r["attachments"]:
        for uri in f["links"]:
            out.append(f"Attachment {f['name']} contains a link: {uri}")
    words = lookalike_words(r["text"])
    if words:
        out.append("Words mixing Latin with lookalike letters: " + ", ".join(words[:5]))
    if r["text"].count("\u00ad") > 5:
        out.append(f"{r['text'].count(chr(0xAD))} invisible soft hyphens in the text")
    phone = re.search(r"(?<![\w-])(?:\+?1[ -.])?\(?\d{3}\)?[ -.]\d{3}[ -.]\d{4}(?![\w-])", r["text"])
    if phone and not r["links"]:
        out.append(f"No links, but gives a phone number: {phone.group(0)}")
    if r["forms"]:
        out.append("The email contains a form")
    return list(dict.fromkeys(out))


def show(r):
    a = r["auth"]
    print("=" * 78)
    for label, value in (
            ("File", r["file"]), ("Subject", r["subject"]), ("Date", r["date"]),
            ("From name", r["from_name"]), ("From address", r["from_address"]),
            ("Reply-To", r["reply_to"]), ("Return-Path", r["return_path"]),
            ("Message-ID", r["message_id"]), ("Sender IP", r["sender_ip"]),
            ("SPF", f"{a['spf']}  {a['spf_domain']}"), ("DKIM", f"{a['dkim']}  {a['dkim_domain']}"),
            ("DMARC", f"{a['dmarc']}  {a['dmarc_domain']}")):
        print(f"{label:13}: {value if label == 'File' else defang(value)}")
    print(f"\nDelivery path (oldest first), {len(r['received'])} hops:")
    for hop in reversed(r["received"]):
        print("  -", defang(hop.split(";")[0])[:170])
    print(f"\nLinks ({len(r['links'])}):")
    for link in r["links"]:
        print(f"  - {defang(link['url'])[:200]}\n      text: {defang(link['text'])}")
    print(f"Forms: {[defang(f) for f in r['forms']]}   Remote images: {len(r['remote_images'])}")
    for f in r["attachments"]:
        print(f"Attachment: {f['name']} ({f['type']}, {f['size']} bytes)\n  SHA-256 {f['sha256']}")
        for uri in f["links"]:
            print("  link inside:", defang(uri))
    print("\nFlags to check:")
    for f in r["flags"]:
        print("  !", defang(f))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Static, offline phishing email analyser")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--json", help="also save full results (NOT defanged) to this file")
    args = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    results = [analyse(p) for p in args.files]
    for result in results:
        show(result)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2, ensure_ascii=False)
