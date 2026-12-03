#!/usr/bin/env python3
"""Seal the published copy of the site: every picture and video becomes <file>.bin, AES-256-GCM.

  python3 tools/site_seal.py _site        (the publish job runs this on the folder it is about to deploy)

A fresh random key is made on every deploy and written into the published assets/app.js, which
decrypts each file in the browser. The published site then serves no plain .webp, .mp4 or .webm:
fetching a picture or video by its address gives only ciphertext, and so does anything that copies
the files without running the page (scrapers, image search, archives). It is a barrier, not secrecy:
the key ships with the page, so someone who runs the page's own script can still decrypt.
The file's path is bound in as associated data, so a file cannot be swapped for another one.
"""
import base64
import os
import secrets
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MEDIA = (".webp", ".mp4", ".webm")
root = sys.argv[1]
key = secrets.token_bytes(32)
box = AESGCM(key)
sealed = 0
for base, _dirs, names in os.walk(os.path.join(root, "assets")):
    for name in names:
        if name.endswith(MEDIA):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            with open(path, "rb") as f:
                data = f.read()
            iv = secrets.token_bytes(12)
            with open(path + ".bin", "wb") as f:
                f.write(iv + box.encrypt(iv, data, rel.encode()))
            os.remove(path)
            sealed += 1

js = os.path.join(root, "assets", "app.js")
with open(js, encoding="utf-8") as f:
    text = f.read()
marker = 'const SITE_KEY = "";'
if text.count(marker) != 1:
    sys.exit("site_seal: the SITE_KEY line is missing from assets/app.js")
with open(js, "w", encoding="utf-8", newline="\n") as f:
    f.write(text.replace(marker, 'const SITE_KEY = "%s";' % base64.b64encode(key).decode()))

left = [n for _b, _d, ns in os.walk(root) for n in ns if n.endswith(MEDIA)]
if left or not sealed:
    sys.exit("site_seal: plain media left in the published folder: %s" % left)
print("site_seal: %d files sealed" % sealed)
