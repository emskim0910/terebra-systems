#!/usr/bin/env python3
"""Refuse to publish anything but the page, its styles, its script and flat pictures.

  python tools/check_protected.py                 what is staged for the next commit (used by the hooks)
  python tools/check_protected.py --tree          every file in the folder, as it is on disk
  python tools/check_protected.py --history       every file in every commit reachable from HEAD
  python tools/check_protected.py --history A..B  every file in the commits of that range (used before a push)

Exit code 1 and a list of problems if anything is found.

How it decides (rewritten 2026-11-24 after an independent review broke the first version):
  1. EXACT PATHS. Only the files named in MANIFEST may exist. Anything else is refused, whatever
     its extension, including names with characters outside A-Z a-z 0-9 . _ / -
  2. STAGED CONTENT. In the default mode the bytes come from the git index, not from the disk,
     so what is checked is exactly what would be committed. Symlinks and submodules are refused.
  3. PICTURES. A .webp must be a complete WebP file and nothing more: the size in its header must
     equal the file size, it may hold only image chunks (no EXIF, XMP, ICC or unknown chunks),
     nothing may follow the image, and its canvas and byte size are capped.
  4. TEXT. Each text file has a small size cap. It must be plain UTF-8, with no embedded vector
     drawing, no data: URI, no long base64 run and no table of decimal numbers, and it must not
     contain a patent application number, a filing reference or a local disk path.
  5. LINKS (added 2026-12-03). A text file may name another web site only if its host is in
     ALLOWED_HOSTS, so the page cannot link to or load a file kept somewhere else (a file share,
     a release, another repository). Frames and embedded objects are refused.
  6. PAGE POLICY (added 2026-12-03). index.html must carry the Content-Security-Policy line in
     PAGE_POLICY word for word. With it a browser will not let the page fetch data or load a
     script, picture or frame from anywhere but this site, so a model can never be streamed in.
     Since 2026-12-03 it allows fetching from this site only (connect-src 'self') and in-memory
     pictures and video (blob:), which the browser-side decryption of rule 10 needs.
  7. VIDEO (added 2026-12-03). One build video, as MP4 and WebM, may be published under
     assets/video/. Each must be a complete container of its kind and nothing more: the top-level
     boxes or elements must add up to the file size exactly (nothing appended), it may hold exactly
     one video track and no sound, and no metadata, tag, attachment, chapter or user-data block.
     Its poster is a WebP picture under the same rules as every other picture.
  8. PINNED MEDIA (added 2026-12-03). Every picture and video is pinned by SHA-256 in PINNED, so a
     swapped or tampered file is refused even if it is a valid picture or video. Replacing one on
     purpose means adding its new hash to PINNED, which is a guard change (GUARD_CHANGE=1).
  9. ENCRYPTED IN GIT (added 2026-12-03). Pictures and video are never committed as plain files.
     Each is committed under media/ with .enc added (tools/media.sh encrypt, key in the MEDIA_KEY secret);
     a plain .webp, .mp4 or .webm in a commit is refused. Plain files are allowed only on disk
     (--tree), where the publish job decrypts them and this check verifies their pins.
 10. SEALED ON THE SITE (added 2026-12-03). The publish job runs tools/site_seal.py, which encrypts
     every picture and video of the published copy with an AES-256-GCM key derived from MEDIA_KEY, writes
     the key into the published app.js, and deletes the plain files, so the site serves only
     ciphertext. index.html must name media only in data- attributes, never in src or poster.
 11. SITE ICON (added 2026-12-14 on Ethan's word). The browser-tab icon is the one kind of picture
     committed and served plain, because a browser fetches it by itself and cannot decrypt it. It
     is the brand mark only (the cutter face of the top bar), never a view of the vehicle. Five PNG
     files under assets/icons/, each pinned by SHA-256, square, at most 192 pixels, and holding
     only the header, image and end chunks (no text, metadata or profile, nothing appended).
"""
import hashlib
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KB = 1024
MAX_TOTAL = 12 * KB * KB         # everything together (on disk the encrypted and plain copies both count)
MAX_CANVAS = 1900                # pixels, either side of any picture

# path pattern -> (kind, max bytes, max decimal literals)
MANIFEST = [
    (r"index\.html",                                   "text", 40 * KB, 30),
    (r"(?:overview|missions|motion|status|contact)/index\.html", "text", 1 * KB, 0),
    (r"404\.html",                                     "text", 1 * KB, 0),
    (r"README\.md",                                    "text", 8 * KB, 30),
    (r"assets/style\.css",                             "text", 28 * KB, 200),
    (r"assets/mobile\.css",                            "text", 12 * KB, 100),
    (r"assets/app\.js",                                "text", 8 * KB, 30),
    (r"assets/side-view\.webp",                        "webp", 60 * KB, 0),
    (r"assets/hero/f[0-3][0-9]\.webp",                 "webp", 120 * KB, 0),
    (r"assets/figures/fig-07-advance-cycle\.webp",     "webp", 200 * KB, 0),
    (r"assets/video/gopher-build-full\.mp4",           "mp4", 1600 * KB, 0),
    (r"assets/video/gopher-build-full\.webm",          "webm", 1400 * KB, 0),
    (r"assets/video/gopher-build-full-poster\.webp",   "webp", 160 * KB, 0),
    (r"assets/video/gopher-cycle\.mp4",                "mp4", 200 * KB, 0),
    (r"assets/video/gopher-cycle\.webm",               "webm", 200 * KB, 0),
    (r"assets/video/gopher-cycle-poster\.webp",        "webp", 60 * KB, 0),
    (r"assets/icons/(?:icon-(?:16|32|48|192)|apple-touch-icon)\.png", "png", 12 * KB, 0),
    (r"tools/check_protected\.py",                     "text", 28 * KB, 30),
    (r"tools/media\.sh",                               "text", 4 * KB, 0),
    (r"tools/site_seal\.py",                           "text", 4 * KB, 0),
    (r"\.githooks/pre-commit",                         "text", 2 * KB, 0),
    (r"\.githooks/pre-merge-commit",                   "text", 2 * KB, 0),
    (r"\.githooks/pre-push",                           "text", 2 * KB, 0),
    (r"\.github/workflows/protect\.yml",               "text", 4 * KB, 0),
    (r"\.gitignore",                                   "text", 2 * KB, 0),
    (r"\.nojekyll",                                    "empty", 0, 0),
]
SAFE_PATH = re.compile(r"[A-Za-z0-9._/-]+")

# the only other sites a text file may name (the two font hosts the page loads its type from)
ALLOWED_HOSTS = {"fonts.googleapis.com", "fonts.gstatic.com"}
HOST = re.compile(r"(?:https?:)?//([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)", re.I)

# index.html must contain this line exactly; change both together, and only on purpose
PAGE_POLICY = ("default-src 'none'; script-src 'self'; style-src 'self' " + "https:" + "//fonts.googleapis.com; "
               "font-src " + "https:" + "//fonts.gstatic.com; img-src 'self' blob:; media-src 'self' blob:; "
               "connect-src 'self'; base-uri 'none'; form-action 'none'")
# rule 8: every picture and video, by SHA-256. A path may list several hashes: keep the old ones so
# past commits still pass the history check, and add the new one when a file is deliberately replaced.
PINNED = {
    "assets/video/gopher-cycle.mp4": ["26ab64084a13566d16385744bce12d7de44768ab0ea101acc6c6139aa60012c1", "f790b74b6fb6213b97f61a5ddc12bfc93799055b5047d3e7e23b385d0610c800"],
    "assets/video/gopher-cycle.webm": ["08102d2aea0e190bf9938cd6412c79b1011c5efa697bf14d0ed8b6de42ea1d13", "fc586899d92aeb55163518f0f8a583262d55fb8903b9c4bb271766bb0316eba9"],
    "assets/video/gopher-cycle-poster.webp": ["fdfbb93a79c99a920b3f85d7cb8d01621022c3b1c08c4535bff60bb09845a263", "87d2634e1ea964115b9aa07f4b6110a1a1ba441cb4bced7dcf18d47f6fd38c2d"],
    "assets/figures/fig-07-advance-cycle.webp": ["2e644b05a4f77fe793cdfb3a9da39934917fe8df19d9e8a973f9ad0bb16767a5", "27e1ab44dad10740d37c3a03c074bc421126305f9c369de64c4efb45611b5b28"],
    "assets/hero/f00.webp": ["270e27408c215af6af3be8ff3c1a41b155cfd61aa06687695abcb9279f9b65f3"],
    "assets/hero/f01.webp": ["c44be425719a476f2a46cf29b94aa8bd0e734b059d895bdc570b80374b5e4446"],
    "assets/hero/f02.webp": ["9de43b993cdb4ad5fe452c964c369bbd804b93be7738b3b24bdf3ba98c7462ca"],
    "assets/hero/f03.webp": ["3e4111da3a839e2e1d8d7c5f9481a0c838c440edfcdcfc3c0cc89da00c2afdaa"],
    "assets/hero/f04.webp": ["973c47491f7585758bd6e3a2375154f8a40ff65cf45e69e4a1a6618998b0f8ca"],
    "assets/hero/f05.webp": ["9b0fcc4457a556cbd4d51391ac31a6aaf85a7aa49cc3c32adaffce3e3cf93d39"],
    "assets/hero/f06.webp": ["750d8639cfd8c44f66b271e5171ba9f006996ea7a36e244ca7071fc70f692f08"],
    "assets/hero/f07.webp": ["a6472d65214ca74f454b382625a48dbc41abd1eddfdef1c23fda7a1de0e78583"],
    "assets/hero/f08.webp": ["059b67eb5afeaf5d1015194497f19ec0a528458d6e03edec2b16b9f8840fdea5"],
    "assets/hero/f09.webp": ["943909cc169ffeb4d36bb20c32830e2d1eedeab3104a0010547510dd09570f8f"],
    "assets/hero/f10.webp": ["66c32d6bfcdfd00f53d881a5a91c29d4766980b8ec70dba192068a992ac337d9"],
    "assets/hero/f11.webp": ["fa6644f0a43428a36daf09305a5809e5ffd1947ac2b09232102474625c02c1ef"],
    "assets/hero/f12.webp": ["1c9dae8150dba96b6ec0df6affa7aace4d4bb0aa76738398a749bbdcc3077aa2"],
    "assets/hero/f13.webp": ["05ce60d3d7d7f65ecc0317cbf16e39a6bf0c3dc0ba83b6dcfe0541770eaafe4a"],
    "assets/hero/f14.webp": ["c69489f4f0f3e7f7bbfc5c028a8ffe4add8d92525b24da9ca4f1359d04fe54e7"],
    "assets/hero/f15.webp": ["47e3cabbe2902a0f9fd989dd2d3a8ec1f787522cc1cb295fcd3cddaeb893a66d"],
    "assets/hero/f16.webp": ["589e8def3881ae73f841129b8f5a73c700551a497c1c28df67c6642e455c2a7e"],
    "assets/hero/f17.webp": ["7fa71878b4fde35849197a16297b6d099182db220c05010fa30b26a3173a53ae"],
    "assets/hero/f18.webp": ["557bc7db325c959dee5d91325cfc019cff7a30587afaf3d913dd76c6b0cb9deb"],
    "assets/hero/f19.webp": ["cbafc081a394305e95103c4dc0b37ee61bc4626e820f09a73df560669882fa88"],
    "assets/hero/f20.webp": ["a0358eb60e35eed81e8e264c28ee1de29d47ff2211a0f3e575a6bc01db9077c2"],
    "assets/hero/f21.webp": ["894e19cd5b32d76daaf41560fa3b8a086ac1e6b2174ea847c9b10ed091962d34"],
    "assets/hero/f22.webp": ["57c5d2c41fd9bde2bd0632a0bd63dc761f2959e608f681337d5208c557cc4fbf"],
    "assets/hero/f23.webp": ["fef4d2b1651f40ee97017eecc01bba228aac8b0ebf524261c50691d910e294fb"],
    "assets/hero/f24.webp": ["8de27a3ccf1acab0c0684e024673c430cfcf7888b2ebe814ba12d38b0bd9b34b"],
    "assets/hero/f25.webp": ["b720850b97b6d745683bccc1a619a32de47732b33628242f650a79d8dddea018"],
    "assets/hero/f26.webp": ["ba5fc2c85faea6553e0d48e57f40a5b7cfea92ab7bc512869c3796b426befe09"],
    "assets/hero/f27.webp": ["05e3619f575163820000f1a2561ebbba51a3e110958ef4117937602b8280c2f4"],
    "assets/side-view.webp": ["0f8e2bb5d0ff8723c488f87c164dc01e7a183beda1c335ca547fb97d8256325d"],
    "assets/video/gopher-build-full-poster.webp": ["a71367a246e520ad961003dbf88cff430d977d6b9ba6f6fbdbc92d418f5ca535", "4a859e9e1cd65776cabc425932f2c857106db50868742b3b98794f8c02fed18c", "32c1ae7cf752216ca7eb067e8bc84aeadc4c8189c26bfbccee6eeadeacc19811"],
    "assets/video/gopher-build-full.mp4": ["7d79c5f814ad2e671d233a8157f66eda7fac4992e19720c345a981f9cd0f1857", "49e9e69704f71978b49f734b153296f83fc833841ff10346f72333f0798c3a14", "ec182c9326a3b7b22ff7fade8eba57ec089dd35aa80daca72917aaeff78bc1b3"],
    "assets/video/gopher-build-full.webm": ["d06e8a4cd221c661e0cfa7621e7504a4d553e74b8263cfac2853f40944656015", "e1966a9ff318293f480e1143f0ed03d50d2cda939f3b69031cfe65ce329019bf", "4a3570e5090ff123f5cbe7646a96d944d4634c71852605d8b6572216d7e76c63"],
}
# rule 11: the site icon, the only plain pictures in git
PINNED.update({
    "assets/icons/apple-touch-icon.png": ["78e01902883d62a723023164f2387a4aeebb5093047a3bfc49bb4a2c7b5809b0"],
    "assets/icons/icon-16.png": ["e39a4a875c23d719182821a083e7868a213deff2e07a659f685a17cee53dee40"],
    "assets/icons/icon-192.png": ["f87942100c95dc4589b7c5aec0ce6ebf805616dc2656534a67c625af2f787ef4"],
    "assets/icons/icon-32.png": ["9bb811747ba2fd5c00e163e9e669c2e38c689b374d4ea036aea78a805a8c5ebe"],
    "assets/icons/icon-48.png": ["ded73cc61ebe48ad4e02b4d41111ab473892d92666f4f41930982af11b312c1a"],
})
PNG_CHUNKS = {b"IHDR", b"IDAT", b"IEND"}
MAX_ICON = 192                   # pixels, either side of a site icon
WEBP_CHUNKS = {b"VP8X", b"ALPH", b"VP8 ", b"VP8L"}


def _rx(*pieces, flags=0):
    # patterns are assembled from pieces so that this file does not match its own rules
    return re.compile("".join(pieces), flags)


TEXT_RULES = [
    (_rx(r"\b(?:63|1[5-9])\s?", r"/\s?\d{3}[,\s]?\d{3}\b"), "looks like a patent application number"),
    (_rx(r"\b63", r"\d{6}\b"), "looks like a patent application number"),
    (_rx("PCT", "/US"), "looks like an international application number"),
    (_rx(r"&#0*47;|&#x0*2f;", flags=re.I), "encoded slash (hides a number or path)"),
    # the next three need a digit after the words, so prose that merely names the idea is allowed
    (_rx(r"\bconf(?:irmation)?\.?\s*", r"(?:no\b\.?|number|#)\s*[:#]?\s*\d", flags=re.I), "filing confirmation reference"),
    (_rx(r"\bEF", r"S\b"), "filing system reference"),
    (_rx("dock", r"et\s*(?:no\b\.?|number|#)?\s*[:#]?\s*[A-Z0-9-]*\d", flags=re.I), "docket reference"),
    (_rx(r"application\s+", r"(?:no\b\.?|number|serial)\D{0,12}\d", flags=re.I), "application number reference"),
    (_rx(r"(?<![A-Za-z])[A-Za-z]:", r"[\\/](?!/)"), "local disk path"),
    (_rx("/Us", "ers/"), "local disk path"),
    (_rx("/ho", "me/"), "local disk path"),
    (_rx("One", "Drive", flags=re.I), "local sync folder"),
    (_rx("ems", r"ki(?!m0910)", flags=re.I), "local user name"),
    (_rx("Claude", r"\s+Context", flags=re.I), "local folder name"),
    (_rx("Micro", "-TBM", flags=re.I), "local folder name"),
    (_rx("%", r"(?:USERPROFILE|APPDATA|LOCALAPPDATA|HOMEPATH)", "%", flags=re.I), "local disk path"),
    (_rx("<", r"(?:svg|path|polyline|polygon)\b", flags=re.I), "embedded vector drawing"),
    (_rx("data", r":[a-z]+/", flags=re.I), "embedded data: URI"),
    (_rx(r"[A-Za-z0-9+/=]{200,}"), "long encoded run (possible embedded file)"),
    (_rx("<", r"(?:iframe|frame|object|embed|applet)\b", flags=re.I), "embedded frame or object"),
]
DECIMAL = re.compile(r"\d+\.\d+")


MEDIA_KINDS = ("webp", "mp4", "webm")
PLAIN_MEDIA_OK = [False]          # True only for --tree (the folder on disk, or the publish job after decrypting)


def rule_for(path):
    if path.startswith("media/") and path.endswith(".enc"):
        inner = rule_for(path[len("media/"):-len(".enc")])
        if inner and inner[0] in MEDIA_KINDS:
            return "enc", inner[1] + 64, 0
        return None
    for pattern, kind, max_bytes, max_dec in MANIFEST:
        if re.fullmatch(pattern, path):
            return kind, max_bytes, max_dec
    return None


def check_png(data):
    if len(data) < 45 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return ["not a PNG image"]
    problems, pos, seen = [], 8, []
    while pos + 12 <= len(data):
        size = int.from_bytes(data[pos:pos + 4], "big")
        tag = data[pos + 4:pos + 8]
        if pos + 12 + size > len(data):
            problems.append("PNG chunk runs past the end of the file")
            break
        seen.append(tag)
        if tag not in PNG_CHUNKS:
            problems.append("PNG holds a non-image chunk %r" % tag)
        if tag == b"IHDR" and size == 13:
            w = int.from_bytes(data[pos + 8:pos + 12], "big")
            h = int.from_bytes(data[pos + 12:pos + 16], "big")
            if w != h or w > MAX_ICON:
                problems.append("icon is %d x %d; it must be square and at most %d pixels" % (w, h, MAX_ICON))
        pos += 12 + size
        if tag == b"IEND":
            break
    if pos != len(data):
        problems.append("bytes left over after the PNG end chunk")
    if seen[:1] != [b"IHDR"] or seen[-1:] != [b"IEND"] or seen.count(b"IHDR") != 1:
        problems.append("PNG is not one complete image")
    return problems


def check_webp(data):
    problems = []
    if len(data) < 30 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return ["not a WebP image"]
    if int.from_bytes(data[4:8], "little") + 8 != len(data):
        problems.append("WebP header size does not match the file (data appended or cut)")
    pos, seen = 12, []
    while pos + 8 <= len(data):
        tag = data[pos:pos + 4]
        size = int.from_bytes(data[pos + 4:pos + 8], "little")
        body = data[pos + 8:pos + 8 + size]
        seen.append(tag)
        if tag not in WEBP_CHUNKS:
            problems.append("WebP holds a non-image chunk %r" % tag)
        if tag == b"VP8X" and size >= 10:
            if body[0] & 0b00101110:
                problems.append("WebP declares metadata, color profile or animation")
            w = int.from_bytes(body[4:7], "little") + 1
            h = int.from_bytes(body[7:10], "little") + 1
            if w > MAX_CANVAS or h > MAX_CANVAS:
                problems.append("picture is %d x %d, over the %d pixel cap" % (w, h, MAX_CANVAS))
        pos += 8 + size + (size & 1)
    if pos != len(data):
        problems.append("bytes left over after the last WebP chunk")
    if not seen or seen[0] != b"VP8X":
        problems.append("WebP has no canvas header")
    return problems


MP4_TOP = {b"ftyp", b"moov", b"mdat", b"free"}
MP4_CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf"}
MP4_BANNED = {b"udta", b"meta", b"uuid", b"ilst"}


def _mp4_boxes(data, start, end):
    pos, out = start, []
    while pos + 8 <= end:
        size = int.from_bytes(data[pos:pos + 4], "big"); tag = data[pos + 4:pos + 8]; head = 8
        if size == 1 and pos + 16 <= end:
            size = int.from_bytes(data[pos + 8:pos + 16], "big"); head = 16
        if size < head or pos + size > end:
            return out, False
        out.append((tag, pos + head, pos + size)); pos += size
    return out, pos == end


def check_mp4(data):
    top, exact = _mp4_boxes(data, 0, len(data))
    if not top or top[0][0] != b"ftyp":
        return ["not an MP4 video"]
    problems = [] if exact else ["MP4 boxes do not add up to the file size (data appended or cut)"]
    for tag, _, _ in top:
        if tag not in MP4_TOP:
            problems.append("MP4 holds a top-level %r block" % tag)
    tracks, video = 0, 0
    stack = [(t, a, b) for t, a, b in top if t == b"moov"]
    while stack:
        tag, a, b = stack.pop()
        kids, ok = _mp4_boxes(data, a, b)
        if not ok:
            problems.append("MP4 %r block is malformed" % tag)
        for k, ka, kb in kids:
            if k in MP4_BANNED:
                problems.append("MP4 holds a metadata block %r" % k)
            if k == b"trak":
                tracks += 1
            if k == b"hdlr" and data[ka + 8:ka + 12] == b"vide":
                video += 1
            if k in MP4_CONTAINERS:
                stack.append((k, ka, kb))
    if tracks != 1 or video != 1:
        problems.append("MP4 must hold exactly one video track and nothing else (%d tracks)" % tracks)
    return problems


def _ebml_num(data, pos, strip):
    b0 = data[pos]; n = 1
    while n <= 8 and not b0 & (0x80 >> (n - 1)):
        n += 1
    if n > 8 or pos + n > len(data):
        return None, pos
    v = int.from_bytes(data[pos:pos + n], "big")
    if strip:
        v &= (1 << (7 * n)) - 1
        if v == (1 << (7 * n)) - 1:
            v = -1                                  # unknown size
    return v, pos + n


def _ebml_elems(data, start, end):
    pos, out = start, []
    while pos < end:
        eid, p = _ebml_num(data, pos, False)
        size, p = _ebml_num(data, p, True) if eid is not None and p < end else (None, p)
        if eid is None or size is None or size < 0 or p + size > end:
            return out, False
        out.append((eid, p, p + size)); pos = p + size
    return out, pos == end


WEBM_SEGMENT_OK = {0x114D9B74, 0x1549A966, 0x1654AE6B, 0x1C53BB6B, 0x1F43B675, 0xEC}   # seek head, info, tracks, cues, cluster, void


def check_webm(data):
    top, exact = _ebml_elems(data, 0, len(data))
    if len(top) != 2 or top[0][0] != 0x1A45DFA3 or top[1][0] != 0x18538067:
        return ["not a WebM video (or data appended)"]
    if b"webm" not in data[top[0][1]:top[0][2]]:
        return ["not a WebM video"]
    problems = [] if exact else ["WebM elements do not add up to the file size (data appended or cut)"]
    kids, ok = _ebml_elems(data, top[1][1], top[1][2])
    if not ok:
        problems.append("WebM segment is malformed")
    for eid, a, b in kids:
        if eid not in WEBM_SEGMENT_OK:
            problems.append("WebM holds a 0x%X block (tags, attachments or chapters are refused)" % eid)
        if eid == 0x1654AE6B:
            entries, _ = _ebml_elems(data, a, b)
            if len(entries) != 1:
                problems.append("WebM must hold exactly one track (%d)" % len(entries))
            for _, ea, eb in entries:
                for tid, ta, tb in _ebml_elems(data, ea, eb)[0]:
                    if tid == 0x83 and data[ta:tb] != b"\x01":
                        problems.append("WebM track is not video")
    return problems


def check_text(path, data, max_dec):
    if b"\x00" in data:
        return ["contains NUL bytes (not plain text)"]
    if data[:3] == b"\xef\xbb\xbf":
        return ["starts with a byte-order mark"]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ["is not valid UTF-8 text"]
    problems = []
    for rx, what in TEXT_RULES:
        m = rx.search(text)
        if m:
            problems.append("%s: %r" % (what, m.group(0)[:40]))
    for host in sorted({h.lower() for h in HOST.findall(text)} - ALLOWED_HOSTS):
        problems.append("names another web site: %r (only the font hosts are allowed)" % host)
    if path == "index.html" and ('content="%s"' % PAGE_POLICY) not in text:
        problems.append("the Content-Security-Policy line is missing or changed")
    if path == "index.html" and re.search(r'(?<![-\w])(?:src|poster)\s*=\s*"[^"]*\.(?:webp|mp4|webm)', text):
        problems.append("names a picture or video in src or poster; use data-src (rule 10)")
    n = len(DECIMAL.findall(text))
    if n > max_dec:
        problems.append("%d decimal numbers, over the limit of %d (looks like a data table)" % (n, max_dec))
    return problems


def check(path, mode, data):
    """Problems for one file. data is None if the content could not be read."""
    if not SAFE_PATH.fullmatch(path):
        return ["file name has characters outside A-Z a-z 0-9 . _ / -"]
    if mode not in ("100644", "100755"):
        return ["not a regular file (mode %s)" % mode]
    rule = rule_for(path)
    if rule is None:
        return ["not on the list of files this site may contain"]
    if data is None:
        return ["content could not be read"]
    kind, max_bytes, max_dec = rule
    problems = []
    if kind == "enc":
        if data[:8] != b"Salted__" or len(data) < 32 or len(data) % 16:
            problems.append("not an encrypted file from tools/media.sh")
        return problems
    if kind in MEDIA_KINDS and not PLAIN_MEDIA_OK[0]:
        return problems + ["a plain picture or video in a commit; commit it encrypted (sh tools/media.sh encrypt), see rule 9"]
    if kind in MEDIA_KINDS + ("png",) and hashlib.sha256(data).hexdigest() not in PINNED.get(path, []):
        problems.append("not the pinned file (SHA-256 differs); replacing media is a guard change, see rule 8")
    if len(data) > max_bytes:
        problems.append("%d bytes, over its limit of %d" % (len(data), max_bytes))
    if kind == "empty":
        return problems
    if kind == "png":
        return problems + check_png(data)
    if kind == "webp":
        return problems + check_webp(data)
    if kind == "mp4":
        return problems + check_mp4(data)
    if kind == "webm":
        return problems + check_webm(data)
    return problems + check_text(path, data, max_dec)


# ---- where the files come from ------------------------------------------------------------
def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True)


def staged():
    out = git("ls-files", "-s", "-z")
    if out.returncode != 0:
        sys.exit("check_protected: git is not available here; use --tree")
    for rec in out.stdout.split(b"\0"):
        if not rec:
            continue
        meta, _, raw = rec.partition(b"\t")
        mode, sha, _stage = meta.decode().split()
        blob = git("cat-file", "blob", sha)
        yield raw.decode("utf-8", "replace"), mode, (blob.stdout if blob.returncode == 0 else None), "staged"


def tree():
    for base, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d != ".git"]
        for n in names:
            full = os.path.join(base, n)
            rel = os.path.relpath(full, ROOT).replace("\\", "/")
            if os.path.islink(full):
                yield rel, "120000", None, "on disk"
                continue
            with open(full, "rb") as f:
                yield rel, "100644", f.read(), "on disk"


def history(rev):
    revs = git("rev-list", rev)
    if revs.returncode != 0:
        sys.exit("check_protected: cannot list commits for %s" % rev)
    seen = set()
    for commit in revs.stdout.decode().split():
        out = git("ls-tree", "-r", "-z", commit)
        for rec in out.stdout.split(b"\0"):
            if not rec:
                continue
            meta, _, raw = rec.partition(b"\t")
            mode, kind, sha = meta.decode().split()
            path = raw.decode("utf-8", "replace")
            if (path, sha) in seen:
                continue
            seen.add((path, sha))
            blob = git("cat-file", "blob", sha) if kind == "blob" else None
            data = blob.stdout if blob is not None and blob.returncode == 0 else None
            yield path, mode, data, "commit " + commit[:8]


def main():
    args = sys.argv[1:]
    if "--tree" in args:
        files, label = tree(), "folder"
        PLAIN_MEDIA_OK[0] = True
    elif "--history" in args:
        i = args.index("--history")
        rev = args[i + 1] if len(args) > i + 1 else "HEAD"
        files, label = history(rev), "history " + rev
    else:
        files, label = staged(), "staged files"
    bad = count = total = 0
    for path, mode, data, where in files:
        count += 1
        total += len(data or b"")
        for p in check(path, mode, data):
            print("BLOCKED  %s (%s): %s" % (path.encode("ascii", "backslashreplace").decode(), where, p))
            bad += 1
    if label != "history" and not label.startswith("history") and total > MAX_TOTAL:
        print("BLOCKED  the site is %d bytes in all, over the limit of %d" % (total, MAX_TOTAL))
        bad += 1
    if bad:
        print("\n%d problem(s) in %s. Nothing with design data may be published from this folder." % (bad, label))
        return 1
    print("check_protected: %d files in %s, all display-only." % (count, label))
    return 0


if __name__ == "__main__":
    sys.exit(main())
