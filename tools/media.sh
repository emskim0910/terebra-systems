#!/bin/sh
# Pictures and video are committed ENCRYPTED, never as plain files (2026-12-03).
#
#   sh tools/media.sh encrypt    assets/**.webp|mp4|webm  ->  media/<same path>.enc   (only files that changed)
#   sh tools/media.sh decrypt    media/**.enc  ->  assets/...   (the publish job does this on GitHub)
#
# The key is read from the MEDIA_KEY environment variable. Locally it lives in the file
# gopher-media-key.txt in your user folder, outside this repository and outside any synced folder:
#   MEDIA_KEY=$(cat ~/gopher-media-key.txt) sh tools/media.sh encrypt
# On GitHub it is the repository secret MEDIA_KEY. Never commit it, paste it, or print it.
#
# AES-256-CBC with a PBKDF2-derived key (openssl enc). The plain files are pinned by SHA-256 in
# tools/check_protected.py, which the publish job runs after decrypting, so a tampered file is refused.
set -eu
[ -n "${MEDIA_KEY:-}" ] || { echo "media.sh: MEDIA_KEY is not set" >&2; exit 1; }
ENC="openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256"
cd "$(dirname "$0")/.."
case "${1:-}" in
  encrypt)
    find assets -type f \( -name '*.webp' -o -name '*.mp4' -o -name '*.webm' \) | sort | while read -r f; do
      out="media/$f.enc"
      if [ -f "$out" ] && $ENC -d -pass env:MEDIA_KEY -in "$out" 2>/dev/null | cmp -s - "$f"; then continue; fi
      mkdir -p "$(dirname "$out")"
      $ENC -salt -pass env:MEDIA_KEY -in "$f" -out "$out"
      echo "encrypted $f"
    done
    # drop encrypted copies whose plain file is gone
    find media -type f -name '*.enc' 2>/dev/null | while read -r e; do
      p="${e#media/}"; p="${p%.enc}"
      [ -f "$p" ] || { rm -f "$e"; echo "removed $e"; }
    done ;;
  decrypt)
    find media -type f -name '*.enc' | sort | while read -r e; do
      p="${e#media/}"; p="${p%.enc}"
      mkdir -p "$(dirname "$p")"
      $ENC -d -pass env:MEDIA_KEY -in "$e" -out "$p"
    done
    echo "decrypted $(find media -type f -name '*.enc' | wc -l) files" ;;
  *) echo "usage: sh tools/media.sh encrypt|decrypt" >&2; exit 2 ;;
esac
