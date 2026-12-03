#!/usr/bin/env python3
"""Seal the published copy of the site: every picture and video becomes <file>.bin, AES-256-GCM.

  MEDIA_KEY=... python3 tools/site_seal.py _site    (the publish job runs this on the folder it deploys)

The key is derived from the MEDIA_KEY secret (HMAC-SHA256, one way, so it reveals nothing about that
secret) and written into the published assets/app.js, which decrypts each file in the browser. It is
the same on every deploy on purpose: a per-deploy key broke every browser that still had the previous
deploy's app.js cached (2026-12-03), since GitHub Pages lets browsers cache files for ten minutes. The published site then serves no plain .webp, .mp4 or .webm:
fetching a picture or video by its address gives only ciphertext, and so does anything that copies
the files without running the page (scrapers, image search, archives). It is a barrier, not secrecy:
the key ships with the page, so someone who runs the page's own script can still decrypt.
The file's path is bound in as associated data, so a file cannot be swapped for another one.
"""
import base64
import json
import hashlib
import hmac
import os
import secrets
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MEDIA = (".webp", ".mp4", ".webm")
root = sys.argv[1]
secret = os.environ.get("MEDIA_KEY", "")
if not secret:
    sys.exit("site_seal: MEDIA_KEY is not set")
key = hmac.new(secret.encode(), b"gopher-site-seal-v1", hashlib.sha256).digest()
box = AESGCM(key)
sealed = 0
versions = {}   # content fingerprint per file: a changed picture gets a new address, so no browser shows a cached old one
for base, _dirs, names in os.walk(os.path.join(root, "assets")):
    for name in names:
        if name.endswith(MEDIA):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            with open(path, "rb") as f:
                data = f.read()
            versions[rel] = hashlib.sha256(data).hexdigest()[:12]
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
text = text.replace(marker, 'const SITE_KEY = "%s";' % base64.b64encode(key).decode())
vmarker = "const MEDIA_V = {};"
if text.count(vmarker) != 1:
    sys.exit("site_seal: the MEDIA_V line is missing from assets/app.js")
text = text.replace(vmarker, "const MEDIA_V = %s;" % json.dumps(versions, sort_keys=True, separators=(",", ":")))
with open(js, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)

left = [n for _b, _d, ns in os.walk(root) for n in ns if n.endswith(MEDIA)]
if left or not sealed:
    sys.exit("site_seal: plain media left in the published folder: %s" % left)
print("site_seal: %d files sealed" % sealed)
