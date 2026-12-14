# GOPHER

Source for the GOPHER project site: a self-propelled, tethered unmanned underground vehicle by
Ethan M. Kim. Patent pending.

All rights reserved. The text, images and drawings here are published for viewing only. Nothing
in this repository is licensed for reuse.

## What ships

| Path | Contents |
| --- | --- |
| `index.html` | The whole page: overview, motion, missions, status, contact. Plain text, edit by hand. |
| `assets/style.css` | Colors, type, and layout: the desktop version, and what both versions share. |
| `assets/mobile.css` | The phone version: applies only at 860 px wide or less, and holds every phone-only rule. |
| `assets/app.js` | The hero: draws a sequence of flat images as the page scrolls. |
| `assets/hero/f00.webp` to `f27.webp` | The vehicle exploded, then assembling, as 28 pre-rendered pictures from one fixed view. Exterior only, hidden lines removed, no perspective. |
| `assets/side-view.webp` | Side view of the assembled vehicle in true proportion, exterior only. |
| `assets/video/gopher-cycle.*` | How It Moves: a plain 2D side-view animation of the five-step advance cycle (8 s loop, no sound), made by a renderer kept outside this repository. It replaced the FIG. 7 sheet on 2026-12-03; no patent drawing sheet is published now. |
| `assets/video/gopher-build-full.*` | The build video in the Missions section: the vehicle in half section, assembled step by step from cutterhead to tail, 14 s, no sound. MP4 and WebM copies of the same render, and a WebP poster (its last frame). |
| `assets/icons/*.png` | The browser-tab and home-screen icon: the brand mark only (the cutter face from the top bar), in site blue. The only pictures committed plain, since a browser fetches the icon by itself and cannot decrypt it. |
| `media/**.enc` | The pictures and video above, ENCRYPTED. Git holds only these; the plain files exist only on your disk and on the published site. |
| `tools/check_protected.py`, `tools/media.sh`, `.githooks/*`, `.github/workflows/protect.yml` | The file-protection check and the media encryption (below). |

No build step and no bundler. To preview:

```bash
python -m http.server 8140
```

then open http://localhost:8140/.

## File protection

This repository is public, and so is every past version of it. The rule is simple: **pictures and
page text only, never design data.**

- No CAD, mesh, STEP, drawing-exchange, PDF, spreadsheet or archive file is here, and none may be added.
- The hero is not a 3D model. It is 28 flat images from one fixed view, with no scale and no
  coordinates, so there is no model file to download. Only outside surfaces are drawn; nothing
  inside the vehicle is shown. Like any picture, it still shows exterior proportions. The pictures
  are rendered offline; the model and the renderer are kept outside this repository.
- The two figures are raster copies of schematic drawings in the filed patent application. The
  detailed section and component drawings are not published.
- The build video (added 2026-12-03 on Ethan's word) is the one exception to "outside surfaces
  only": it shows the vehicle in half section. It is a flat render from one fixed view with no
  scale and no coordinates. It has no sound, no metadata, and nothing appended, and the check
  verifies each container block by block.
- Every picture, and every frame of the video, carries the mark "© Ethan M. Kim · Patent Pending".
- **Pictures and video are encrypted in git (2026-12-03).** The repository holds only
  `media/...enc` copies (AES-256, `tools/media.sh`); cloning or browsing the repository gives
  no viewable picture or video. The publish job decrypts them with the repository secret
  `MEDIA_KEY`, checks every plain file against its SHA-256 pin, and only then publishes. The
  key is kept in `gopher-media-key.txt` in the user folder, never in this repository. The live
  site still serves the plain files, as any site must in order to show them.
- After changing a picture or the video: add its new hash to `PINNED` in the check
  (`GUARD_CHANGE=1`), run `MEDIA_KEY=$(cat ~/gopher-media-key.txt) sh tools/media.sh encrypt`,
  and commit `media/`. A plain picture or video in a commit is refused.
- The site icon (added 2026-12-14) is the one plain picture kind: five small PNG files of the brand
  mark, each pinned by SHA-256 and checked to hold image data only.
- `.gitignore` denies everything except the files listed in it.
- `tools/check_protected.py` allows only the exact files named in it. Each picture must be a plain
  WebP image with no metadata and nothing appended. Each text file is checked for patent application
  numbers, local disk paths, embedded drawings or data, frames, and links to any other web site
  (only the two font hosts are allowed). It runs before every commit and every push, and again on
  GitHub for every branch and tag; the site is published only from `main` and only if it passes.
- `index.html` carries a Content-Security-Policy line that the check requires word for word. With
  it a browser loads only this site's own script, styles, and pictures, and fetches no data, so no
  model can be streamed into the page.

After cloning, turn the commit hook on once:

```bash
git config core.hooksPath .githooks
```

## Editing the text

Open `index.html`, change the words, save. Keep every statement to what the filed patent
specification and drawings say.
