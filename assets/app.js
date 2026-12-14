// GOPHER hero: an exploded exterior view that assembles as the page scrolls through the hero.
//
// Unlike the MOSAIC site, no model data is sent to the browser. The hero is a sequence of flat
// pre-rendered images (assets/hero/f00.webp = exploded ... last = assembled) drawn on a 2D canvas.
// To change the number of frames, re-render them and edit FRAMES below.

// The published site serves every picture and the video only encrypted (<file>.bin, AES-256-GCM,
// made by tools/site_seal.py at each deploy; the key written into the line below is the same every deploy).
// Here they are fetched, decrypted, and shown from in-memory copies. In a local preview the key
// is empty and the plain files are used as they are.
const SITE_KEY = "";
// content fingerprint of each file, also written in at deploy: a changed picture gets a new address, so no browser shows a cached old one
const MEDIA_V = {};
const MIME = { webp: "image/webp", mp4: "video/mp4", webm: "video/webm" };
let siteKey = null;
function unb64(s) { return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); }
async function plainUrl(path) {
  if (!SITE_KEY) return path;
  siteKey = siteKey || crypto.subtle.importKey("raw", unb64(SITE_KEY), "AES-GCM", false, ["decrypt"]);
  const res = await fetch(path + ".bin" + (MEDIA_V[path] ? "?h=" + MEDIA_V[path] : ""));
  if (!res.ok) throw new Error(path);
  const buf = await res.arrayBuffer();
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12), additionalData: new TextEncoder().encode(path) },
                                            await siteKey, buf.slice(12));
  return URL.createObjectURL(new Blob([plain], { type: MIME[path.split(".").pop()] }));
}

const FRAMES = 28;
const canvas = document.getElementById("wire");
const ctx = canvas.getContext("2d");
const stage = canvas.parentElement;
const hero = document.getElementById("hero");

const frames = new Array(FRAMES).fill(null);   // loaded Image objects
let target = 0;      // frame the scroll position asks for (fractional)
let current = 0;     // frame being shown, eased toward target
let shown = -1;      // index last drawn, so we only redraw on change

function frameUrl(i) { return "assets/hero/f" + String(i).padStart(2, "0") + ".webp"; }

function loadFrame(i) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => { frames[i] = img; resolve(); };
    img.onerror = () => reject(new Error("frame " + i));
    plainUrl(frameUrl(i)).then((u) => { img.src = u; }, reject);
  });
}

// nearest frame that has finished loading, searching outward from i
function nearestLoaded(i) {
  for (let d = 0; d < FRAMES; d++) {
    if (frames[i - d]) return i - d;
    if (frames[i + d]) return i + d;
  }
  return -1;
}

function draw(force) {
  const i = nearestLoaded(Math.round(current));
  if (i < 0 || (i === shown && !force)) return;
  shown = i;
  const w = canvas.width, h = canvas.height, img = frames[i];
  const s = Math.min(w / img.width, h / img.height);     // fit inside, keep proportions
  const dw = img.width * s, dh = img.height * s;
  ctx.clearRect(0, 0, w, h);
  ctx.drawImage(img, (w - dw) / 2, (h - dh) / 2, dw, dh);
}

function resize() {
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const w = Math.round(stage.clientWidth * dpr), h = Math.round(stage.clientHeight * dpr);
  if (!w || !h || (w === canvas.width && h === canvas.height)) return;   // not laid out yet, or unchanged
  canvas.width = w;
  canvas.height = h;
  draw(true);
}
window.addEventListener("resize", resize);
// A phone can change the drawing's box with no resize event the page can trust (address bar sliding
// away, rotation, a tab opened in the background); a stale canvas then shows squashed. Watch the box.
if (window.ResizeObserver) new ResizeObserver(resize).observe(stage);

// scroll in the hero drives assembly: top = exploded, end of hero = assembled
function smoothstep(t, a, b) { t = Math.min(1, Math.max(0, (t - a) / (b - a))); return t * t * (3 - 2 * t); }
function onScroll() {
  const stageBox = hero.querySelector(".hero-stage");
  const pinned = hero.offsetHeight - stageBox.offsetHeight;                 // how far the stage stays pinned (phones)
  const range = pinned > 40 ? pinned : stageBox.offsetHeight * 0.45;       // not pinned (desktop): first part of the scroll
  const t = range > 0 ? Math.min(1, Math.max(0, window.scrollY / range)) : 0;
  target = smoothstep(t, 0.05, 0.85) * (FRAMES - 1);
}
window.addEventListener("scroll", onScroll, { passive: true });
onScroll();
current = target;                    // start at the state the page was opened in

let last = performance.now();
function animate(now = performance.now()) {
  requestAnimationFrame(animate);
  const dt = Math.min(0.05, (now - last) / 1000);
  last = now;
  current += (target - current) * Math.min(1, dt * 7);
  draw(false);
}

// show the frame the page opened on first, then fetch the rest in the background
const first = Math.round(target);
loadFrame(first)
  .then(() => {
    stage.classList.add("ready");
    document.getElementById("model-status").hidden = true;   // do not rely on the CSS fade alone
    resize();
    animate();
    for (let i = 0; i < FRAMES; i++) if (i !== first) loadFrame(i).then(() => draw(true)).catch(() => {});
  })
  .catch((err) => {
    document.getElementById("model-status").textContent = "Image failed to load: " + err.message;
  });

// Figures: decrypt and show
for (const im of document.querySelectorAll("img[data-src]")) plainUrl(im.dataset.src).then((u) => { im.src = u; }, () => {});

// Build video (Missions): poster now, the video itself once it is near the screen
for (const v of document.querySelectorAll("video[data-mp4]")) {
  if (v.dataset.poster) plainUrl(v.dataset.poster).then((u) => { v.poster = u; }, () => {});
  const file = v.canPlayType("video/webm") ? v.dataset.webm : v.dataset.mp4;
  const io = new IntersectionObserver((seen) => {
    if (!seen.some((e) => e.isIntersecting)) return;
    io.disconnect();
    plainUrl(file).then((u) => { v.src = u; v.play().catch(() => {}); }, () => {});
  }, { rootMargin: "600px" });
  io.observe(v);
}

// Build video (Missions): no context menu or drag, so there is no one-click "Save video as".
// A deterrent only; anything a browser plays can still be recorded.
for (const v of document.querySelectorAll("video")) {
  v.addEventListener("contextmenu", (e) => e.preventDefault());
  v.addEventListener("dragstart", (e) => e.preventDefault());
}

// In-page links (nav, hero buttons, brand): scroll to the section without putting "#section" in the
// address bar. The href stays, so the links still work if scripts are off. A link that arrives with a
// "#section" still scrolls there; the "#..." is then dropped from the address.
for (const a of document.querySelectorAll('a[href^="#"]')) {
  a.addEventListener("click", (e) => {
    const id = a.getAttribute("href").slice(1);
    const target = id === "top" ? null : document.getElementById(id);
    if (id !== "top" && !target) return;
    e.preventDefault();
    if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
    else window.scrollTo({ top: 0, behavior: "smooth" });
  });
}
if (location.hash) {
  const arrive = document.getElementById(location.hash.slice(1));
  history.replaceState(null, "", location.pathname + location.search);
  if (arrive) {                                        // again once fonts and the page are in, since they move the text
    const go = () => arrive.scrollIntoView({ behavior: "instant", block: "start" });
    requestAnimationFrame(go);
    Promise.all([document.fonts.ready, new Promise((r) => (document.readyState === "complete" ? r() : addEventListener("load", r)))]).then(go);
  }
}
