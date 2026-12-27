#!/usr/bin/env python3
"""Download the nine sample emails from the public Phishing Pot collection.

The version is pinned, and each file is checked against its SHA-256 hash.
These are real phishing emails: do not open them in a mail program or browser,
and do not follow their links. Read them with analyze_email.py or a text editor.

Usage:  python get_samples.py        (saves into the samples folder)
"""
import hashlib, os, urllib.request

COMMIT = "9b76669a065abbc451f938baa56d541e7ff81a08"
BASE = f"https://raw.githubusercontent.com/rf-peixoto/phishing_pot/{COMMIT}/email/"
SAMPLES = {
    "sample-2931.eml": "aa7eea00fa72ced2af5655766ce9a6aca17844a57ead3a9a6721415e587bc7dc",
    "sample-7218.eml": "1bdce57fb900cb59dfafbcf47ce31778d7eb1772a3fdc1868896fc9f48ff2e72",
    "sample-7247.eml": "2382495fdba8dc142d595e6a32a3351c980fc605479d5aef75009e53e468eb7b",
    "sample-8777.eml": "9f6c27901a1de376ec18dcf1a3ede67c043bbf5b957e3d88cb7f0babdb70ca58",
    "sample-1602.eml": "6e1f338ae782980f37c8b34255f4a5935357eb5e0d0c096b8ec181fa1656db95",
    "sample-1970.eml": "8f88403cf0bef76294ba1a8bfe9712e42f4670af3d09f82a33788b2860c0eb52",
    "sample-11740.eml": "1d83a753be6f3e476c64d00f04823d34da1fd36926e17fe954c48f2a68d18887",
    "sample-4327.eml": "5a9ac5189304bf89a76ed69d3c297b9f4b85ce76dff0d0eac07948783d6497d6",
    "sample-11706.eml": "472f35d20b0f76ec445ab0db00a3d68bc478ea006937f2d97eb11a1ee1265343",
}

folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "samples")
os.makedirs(folder, exist_ok=True)
for name, expected in SAMPLES.items():
    with urllib.request.urlopen(BASE + name, timeout=60) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"{name}: the hash does not match, so it was not saved")
    with open(os.path.join(folder, name), "wb") as handle:
        handle.write(data)
    print("saved", name)
