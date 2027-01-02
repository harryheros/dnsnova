// DNSNova admin interface. Plain JavaScript, no framework and no build step:
// every screen is drawn from the admin API (docs/api.md), and the interface
// holds no privileges of its own. Text from the server is always inserted as
// text, never as HTML.

import { guides, tabs, filtered } from "./guides.js";

// ---------- small helpers ----------

const SVGNS = "http://www.w3.org/2000/svg";

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  setAttrs(el, attrs);
  add(el, kids);
  return el;
}

function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  setAttrs(el, attrs);
  add(el, kids);
  return el;
}

function setAttrs(el, attrs) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "style") Object.assign(el.style, v);
    else if (k === "class") el.setAttribute("class", v);
    else if (k === "value") el.value = v;
    else if (k === "checked") el.checked = !!v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
}

function add(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
}

function put(el, ...kids) { add(el, kids); return el; }
function fill(el, ...kids) { el.replaceChildren(); add(el, kids); return el; }

// Line icons in the style of Lucide (https://lucide.dev), drawn on a 24px
// grid with a 2px stroke. Lucide is ISC licensed:
//   Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as
//   part of Feather (MIT). All other copyright (c) for Lucide are held by
//   Lucide Contributors 2022. Permission to use, copy, modify, and/or
//   distribute this software for any purpose with or without fee is hereby
//   granted, provided that the above copyright notice and this permission
//   notice appear in all copies.
const LINE = {
  overview: [["rect", { x: 3, y: 3, width: 7, height: 9, rx: 1 }], ["rect", { x: 14, y: 3, width: 7, height: 5, rx: 1 }], ["rect", { x: 14, y: 12, width: 7, height: 9, rx: 1 }], ["rect", { x: 3, y: 16, width: 7, height: 5, rx: 1 }]],
  upstreams: [["rect", { x: 2, y: 2, width: 20, height: 8, rx: 2 }], ["rect", { x: 2, y: 14, width: 20, height: 8, rx: 2 }], ["path", { d: "M6 6h.01M6 18h.01" }]],
  querylog: [["path", { d: "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01" }]],
  sparkle: [["path", { d: "M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z" }], ["path", { d: "M19 15v4M17 17h4" }]],
  dns: [["circle", { cx: 12, cy: 12, r: 10 }], ["path", { d: "M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20M2 12h20" }]],
  lock: [["rect", { x: 3, y: 11, width: 18, height: 11, rx: 2 }], ["path", { d: "M7 11V7a5 5 0 0 1 10 0v4" }]],
  shield: [["path", { d: "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" }]],
  bell: [["path", { d: "M10.268 21a2 2 0 0 0 3.464 0" }], ["path", { d: "M3.262 15.326A1 1 0 0 0 4 17h16a1 1 0 0 0 .74-1.673C19.41 13.956 18 12.499 18 8A6 6 0 0 0 6 8c0 4.499-1.411 5.956-2.738 7.326" }]],
  user: [["path", { d: "M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2" }], ["circle", { cx: 12, cy: 7, r: 4 }]],
  monitor: [["rect", { x: 2, y: 4, width: 20, height: 13, rx: 2 }], ["path", { d: "M8 21h8M12 17v4" }]],
  compare: [["path", { d: "M8 3 4 7l4 4M4 7h16M16 21l4-4-4-4M20 17H4" }]],
  filter: [["path", { d: "M10 20a1 1 0 0 0 .553.895l2 1A1 1 0 0 0 14 21v-7a2 2 0 0 1 .517-1.341L21.74 4.67A1 1 0 0 0 21 3H3a1 1 0 0 0-.742 1.67l7.225 7.989A2 2 0 0 1 10 14z" }]],
  sliders: [["path", { d: "M20 7h-9M14 17H5" }], ["circle", { cx: 17, cy: 17, r: 3 }], ["circle", { cx: 7, cy: 7, r: 3 }]],
  power: [["path", { d: "M12 2v10M18.4 6.6a9 9 0 1 1-12.77.04" }]],
  alert: [["path", { d: "m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3M12 9v4M12 17h.01" }]],
  info: [["circle", { cx: 12, cy: 12, r: 10 }], ["path", { d: "M12 16v-4M12 8h.01" }]],
  phone: [["rect", { x: 5, y: 2, width: 14, height: 20, rx: 2 }], ["path", { d: "M12 18h.01" }]],
  home: [["path", { d: "M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z" }]],
  bolt: [["path", { d: "M13 2 4 14h7l-1 8 9-12h-7z" }]],
  shieldcheck: [["path", { d: "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" }], ["path", { d: "m9 12 2 2 4-4" }]],
  layers: [["path", { d: "m12 2 10 5-10 5L2 7z" }], ["path", { d: "m2 12 10 5 10-5M2 17l10 5 10-5" }]],
  bars: [["path", { d: "M5 21V14M10 21V9M15 21V12M20 21V4" }]],
  trophy: [["path", { d: "M8 21h8M12 17v4M7 4h10v5a5 5 0 0 1-10 0z" }], ["path", { d: "M7 6H4a3 3 0 0 0 3 4M17 6h3a3 3 0 0 1-3 4" }]],
  file: [["path", { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" }], ["path", { d: "M14 2v6h6M8 13h8M8 17h6" }]],
  network: [["circle", { cx: 12, cy: 5, r: 2.5 }], ["circle", { cx: 5, cy: 19, r: 2.5 }], ["circle", { cx: 19, cy: 19, r: 2.5 }], ["path", { d: "M12 7.5v4M12 11.5 6.5 17M12 11.5l5.5 5.5" }]],
  chevron: [["path", { d: "m6 9 6 6 6-6" }]],
  arrow: [["path", { d: "M5 12h14M13 6l6 6-6 6" }]],
  logout: [["path", { d: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9" }]],
  book: [["path", { d: "M4 19.5V5a2 2 0 0 1 2-2h14v16H6.5A2.5 2.5 0 0 0 4 21.5zM4 19.5A2.5 2.5 0 0 1 6.5 17H20" }]],
  pin: [["path", { d: "M20 10c0 4.993-5.539 10.193-7.399 11.799a1 1 0 0 1-1.202 0C9.539 20.193 4 14.993 4 10a8 8 0 0 1 16 0" }], ["circle", { cx: 12, cy: 10, r: 3 }]],
};

// The DNSNova mark (docs/design.md, Brand): the metal-and-light drawing.
// mark.svg, with its halo, only where it is shown large (sign-in);
// everywhere else mark-crisp.svg, without the halo that blurs it when small.
// The browser tab icon is a solid silhouette instead (logo.svg).
let markSeq = 0;
function stops(prefix, offsets) {
  return offsets.map((o, i) => s("stop", { offset: o, class: prefix + i }));
}
function brandMark(size = 28, halo = false) {
  return h("img", { src: halo ? "/assets/mark.svg" : "/assets/mark-crisp.svg", width: size, height: size, alt: "", "aria-hidden": "true", class: "mark", decoding: "async" });
}

// The wordmark: "DNSN" and small capitals "OVA" set in Exo 2 ExtraBold
// (SIL Open Font License 1.1, github.com/google/fonts) with its own kerning,
// stored as outlines so no font is loaded. Cap height 100, baseline 100.
const WORDMARK_PATH = "M49.9 -1.4Q62.2 -1.4 70.8 1Q79.4 3.5 84.7 9.3Q90 15.1 92.4 25Q94.8 34.9 94.8 50Q94.8 65.1 92.4 75Q90 84.9 84.7 90.7Q79.4 96.5 70.8 99Q62.2 101.4 49.9 101.4Q37.8 101.4 27.8 101Q17.7 100.6 8.7 100L19.9 80.4Q25.1 80.9 32.8 81.1Q40.4 81.3 49.9 81.3Q56.1 81.3 59.6 78.7Q63.2 76.1 64.6 69.3Q66.1 62.5 66.1 50Q66.1 37.5 64.6 30.7Q63.2 23.9 59.6 21.3Q56.1 18.7 49.9 18.7Q41 18.7 34.1 18.7Q27.2 18.7 20.9 18.7L8.7 0Q17.8 -0.6 27.8 -1Q37.7 -1.4 49.9 -1.4ZM35.9 0V100H8.7V0Z M203.7 0V90.4Q203.7 100 194.3 100H182.1Q177.7 100 175.6 98Q173.5 95.9 171.4 92L146.9 49.4Q145.1 45.8 143.4 41.6Q141.7 37.4 140.5 33.2H139.2Q139.8 37.4 140.1 41.8Q140.5 46.2 140.5 50.3V100H115.1V9.6Q115.1 0 124.7 0H136.7Q141.1 0 143.1 2Q145.1 4.1 147.4 8L170.9 49Q173 52.5 174.8 56.7Q176.7 60.9 178.5 65.5H179.8Q179.3 61 179 56.7Q178.8 52.3 178.8 48L178.6 0Z M262.7 -2Q270.4 -1.9 279.7 -1Q289 -0.1 297.7 2.6L295.9 20.3Q289.5 20.1 280.3 20Q271.1 19.9 262.3 19.9Q259 19.9 256.7 20.1Q254.5 20.3 253.1 20.9Q251.7 21.6 251.1 22.8Q250.6 24.1 250.6 26.2Q250.6 29.7 252.7 31.5Q254.8 33.3 260.1 35.2L278.8 42.2Q291 47 295.8 54Q300.7 61 300.7 72.2Q300.7 80.6 298.7 86.4Q296.6 92.2 292.1 95.5Q287.5 98.8 280 100.4Q272.6 102 261.6 102Q256.5 102 246.7 101.3Q236.9 100.6 224.6 97.5L226.2 78.4Q234.9 78.6 241.6 78.8Q248.4 79 253.4 79.1Q258.4 79.1 261.3 79.1Q266.2 79.1 268.8 78.6Q271.4 78.1 272.4 76.7Q273.4 75.4 273.4 72.8Q273.4 70.3 272.7 68.8Q272 67.4 270.2 66.4Q268.4 65.4 265.3 64.3L245.3 56.4Q233.4 51.4 228.5 44.6Q223.6 37.8 223.6 26.8Q223.6 18.1 225.8 12.6Q227.9 7.1 232.5 3.9Q237.1 0.7 244.6 -0.7Q252.1 -2 262.7 -2Z M408.4 0V90.4Q408.4 100 399 100H386.8Q382.5 100 380.4 98Q378.3 95.9 376.1 92L351.6 49.4Q349.9 45.8 348.1 41.6Q346.4 37.4 345.2 33.2H343.9Q344.5 37.4 344.9 41.8Q345.2 46.2 345.2 50.3V100H319.9V9.6Q319.9 0 329.4 0H341.5Q345.8 0 347.9 2Q349.9 4.1 352.2 8L375.7 49Q377.7 52.5 379.6 56.7Q381.5 60.9 383.2 65.5H384.5Q384.1 61 383.8 56.7Q383.5 52.3 383.5 48L383.4 0Z M462 22.5Q471.8 22.5 478.6 24.3Q485.4 26.1 489.5 30.5Q493.7 34.9 495.6 42.6Q497.5 50.2 497.5 62Q497.5 73.7 495.6 81.4Q493.7 89.1 489.5 93.5Q485.4 97.9 478.6 99.7Q471.8 101.5 462 101.5Q452.3 101.5 445.5 99.7Q438.8 97.9 434.6 93.5Q430.4 89.1 428.5 81.4Q426.7 73.7 426.7 62Q426.7 50.2 428.5 42.6Q430.4 34.9 434.6 30.5Q438.8 26.1 445.5 24.3Q452.3 22.5 462 22.5ZM462 40.2Q457.9 40.2 455.7 42Q453.5 43.7 452.6 48.5Q451.8 53.2 451.8 62Q451.8 70.8 452.6 75.5Q453.5 80.3 455.7 82Q457.9 83.8 462 83.8Q466.1 83.8 468.3 82Q470.5 80.3 471.4 75.5Q472.3 70.8 472.3 62Q472.3 53.2 471.4 48.5Q470.5 43.7 468.3 42Q466.1 40.2 462 40.2Z M578.5 24 560 93.6Q559.3 96.5 557.1 98.2Q554.9 100 551.8 100H530.9Q527.8 100 525.6 98.2Q523.4 96.5 522.7 93.6L504.2 24H528.8L538.6 73.5Q539 75.5 539.4 77.8Q539.7 80.1 540 82.2H542.7Q542.9 80.1 543.3 77.8Q543.7 75.5 544.1 73.5L553.9 24Z M627.1 24Q630 24 632.2 25.7Q634.4 27.3 635.1 30.2L654.9 100H630.5L619.1 50.5Q618.6 48.5 618.3 46.2Q618 43.9 617.7 41.8H614.8Q614.5 43.9 614.2 46.2Q613.9 48.5 613.4 50.5L602 100H577.6L597.4 30.2Q598.1 27.3 600.3 25.7Q602.5 24 605.4 24ZM636.5 66.8V83.6H596V66.8Z";
const WORDMARK_WIDTH = 653.9;
function wordmark(cls = "") {
  const id = "dnw" + ++markSeq;
  return s("svg", { class: "wordmark " + cls, viewBox: `-4 -4 ${WORDMARK_WIDTH + 8} 108`, role: "img", "aria-label": "DNSNova" },
    s("defs", null, s("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 100, gradientUnits: "userSpaceOnUse" }, stops("w", [0, 0.44, 0.5, 0.56, 1]))),
    s("path", { d: WORDMARK_PATH, fill: `url(#${id})`, class: "wm-edge" }));
}
const TAGLINE = "Rule the Domain Ocean";

function line(name, size = 16) {
  return s("svg", { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", class: "ic" },
    (LINE[name] || LINE.info).map(([tag, a]) => s(tag, a)));
}

const icon = {
  logo: (size = 24) => brandMark(size),
  sun: () => s("svg", { width: 14, height: 14, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linecap": "round", "aria-hidden": "true" },
    s("circle", { cx: 12, cy: 12, r: 4 }), s("path", { d: "M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" })),
  moon: () => s("svg", { width: 14, height: 14, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linejoin": "round", "aria-hidden": "true" },
    s("path", { d: "M20.5 14.5A8.5 8.5 0 1 1 9.5 3.5a7 7 0 0 0 11 11z" })),
  auto: () => s("svg", { width: 14, height: 14, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "aria-hidden": "true" },
    s("circle", { cx: 12, cy: 12, r: 8.5 }), s("path", { d: "M12 3.5a8.5 8.5 0 0 1 0 17z", fill: "currentColor", stroke: "none" })),
  search: () => s("svg", { width: 14, height: 14, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linecap": "round", "aria-hidden": "true" },
    s("circle", { cx: 11, cy: 11, r: 7 }), s("path", { d: "M20 20l-3.5-3.5" })),
};

const fmt = {
  int: (n) => (n ?? 0).toLocaleString("en-US"),
  short(n) {
    n = n ?? 0;
    // thresholds at what rounds up to the next unit: 999,960 is 1.00M, not 1000.0k
    if (n >= 999.995e6) return (n / 1e9).toFixed(2) + "B";
    if (n >= 999.95e3) return (n / 1e6).toFixed(2) + "M";
    if (n >= 1e4) return (n / 1e3).toFixed(1) + "k";
    return fmt.int(n);
  },
  ms(v) {
    if (!v) return "–";
    if (v < 0.1) return "<0.1";
    if (v < 10) return v.toFixed(1);
    return Math.round(v).toString();
  },
  rate(n) {
    n = n ?? 0;
    if (n >= 999.5e3) return (n / 1e6).toFixed(n >= 9.95e6 ? 0 : 1) + "M";
    if (n >= 999.5) return (n / 1e3).toFixed(n >= 9950 ? 0 : 1) + "K";
    if (n >= 10) return Math.round(n).toString();
    return n ? n.toFixed(1) : "0";
  },
  // never rounded to 100% or 0% unless it is: 99.6% next to 0.4% must not
  // read as 100% + 0.4%
  pct: (r) => (r <= 0 || r >= 1 ? Math.round(r * 100) : Math.min(99.9, Math.max(0.1, r * 100)).toFixed(1)) + "%",
  ago(t) {
    if (!t) return "never";
    const d = (Date.now() - new Date(t).getTime()) / 1000;
    if (d < 60) return "just now";
    if (d < 3600) return Math.floor(d / 60) + " min ago";
    if (d < 86400) return Math.floor(d / 3600) + " h ago";
    return Math.floor(d / 86400) + " days ago";
  },
  time(t, withDate) {
    const d = new Date(t);
    const hm = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
    if (!withDate) return hm;
    return d.toLocaleDateString([], { month: "short", day: "numeric" }) + (withDate === "full" ? " " + hm : "");
  },
  uptime(sec) {
    const d = Math.floor(sec / 86400), hr = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
    return d ? `${d}d ${hr}h` : hr ? `${hr}h ${m}m` : `${m}m`;
  },
  value(v) {
    if (Array.isArray(v)) return v.length ? v.join(", ") : "(none)";
    if (v === true) return "on";
    if (v === false) return "off";
    if (v === "") return "(empty)";
    return String(v);
  },
};

function toast(msg, kind) {
  const t = h("div", { class: "toast" + (kind === "err" ? " err" : "") }, msg);
  document.getElementById("toasts").append(t);
  setTimeout(() => t.remove(), kind === "err" ? 7000 : 3500);
}

// ---------- API ----------

const state = { session: null, status: null, timer: null, config: null };

class APIError extends Error {
  constructor(status, data) {
    super((data && data.error) || `request failed (${status})`);
    this.status = status;
    this.data = data || {};
  }
}

async function api(method, path, body) {
  const owner = state.session;
  const opt = { method, credentials: "same-origin", headers: {} };
  if (body !== undefined) {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  if (method !== "GET" && state.session) opt.headers["X-CSRF-Token"] = state.session.csrf;
  let r;
  try {
    r = await fetch("/api/v1" + path, opt);
  } catch (e) {
    throw new APIError(0, { error: "DNSNova is not reachable. Is it running?" });
  }
  let data = null;
  if (r.status !== 204) {
    try { data = await r.json(); } catch (e) { data = null; }
  }
  if (r.status === 401 && owner && state.session === owner && !path.startsWith("/login")) {
    endSession("Your session ended. Sign in again.");
    throw new APIError(401, data);
  }
  if (!r.ok) throw new APIError(r.status, data);
  return data;
}

// copy puts text on the clipboard. The Clipboard API exists only on HTTPS
// and on the server itself; over plain HTTP on a home network (the usual
// way in there) a hidden text area is copied instead.
function copy(text, what) {
  const done = () => toast(what ? `Copied ${what}` : "Copied");
  const fallback = () => {
    const ta = h("textarea", { readonly: "", style: { position: "fixed", top: "0", left: "-9999px", opacity: "0" } });
    ta.value = text;
    document.body.append(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    ta.remove();
    if (ok) done(); else toast("Could not copy: select the text and press Ctrl+C (⌘C)", "err");
  };
  if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, fallback);
  else fallback();
}

// saveFile offers text as a file to download.
function saveFile(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type: type || "text/plain" }));
  const a = h("a", { href: url, download: name, style: { display: "none" } });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---------- boot ----------

const app = document.getElementById("app");

function mount(...nodes) {
  stopTimer();
  fill(app, ...nodes);
}

function stopTimer() {
  if (state.timer) clearInterval(state.timer);
  state.timer = null;
}

// pageTimer polls fn every ms while the page it belongs to (nav: its
// visit, see go) is open: a page left before its data came back starts
// nothing, and a timer stops by itself once its page is gone.
function pageTimer(fn, ms, nav = state.nav) {
  if (nav !== state.nav) return;
  stopTimer();
  const id = setInterval(() => {
    if (nav !== state.nav) { clearInterval(id); return; }
    if (document.visibilityState === "visible") fn();
  }, ms);
  state.timer = id;
}

async function boot() {
  try {
    const st = await api("GET", "/setup");
    if (st.needed) return showWizard(setupCodeFromURL(), st.code_required);
    try {
      state.session = await api("GET", "/session");
    } catch (e) {
      return showLogin();
    }
    if (st.pending) return resumeWizard();
    showApp();
  } catch (e) {
    mount(h("div", { class: "signpage" }, h("div", { class: "center" }, h("div", { class: "signin plain" }, brandBig(), h("p", { class: "notice err" }, e.message)))));
  }
}

function setupCodeFromURL() {
  const m = /setup=([A-Za-z0-9-]{8,40})/.exec(location.hash + location.search);
  if (m) history.replaceState(null, "", location.pathname); // keep the code out of history
  return m ? m[1] : "";
}

function brandBig() {
  return h("div", { class: "signhero" }, brandMark(104, true), wordmark(), h("div", { class: "tagline" }, TAGLINE));
}

function appearance() {
  const pref = window.dnsnovaTheme.get();
  const btn = (id, label, ic) => h("button", {
    type: "button", "aria-pressed": String(pref === id), title: label + " appearance",
    onclick: () => { window.dnsnovaTheme.set(id); wrap.replaceWith(appearance()); },
  }, ic(), label);
  const wrap = h("div", { class: "seg appearance", role: "group", "aria-label": "Appearance" },
    btn("light", "Light", icon.sun), btn("dark", "Dark", icon.moon), btn("auto", "Auto", icon.auto));
  return wrap;
}

// ---------- sign in ----------

function showLogin(note) {
  let needCode = false;
  const err = h("p", { class: "err small", role: "alert" });
  const user = h("input", { type: "text", name: "username", autocomplete: "username", placeholder: "Enter your username", required: true });
  const pass = h("input", { type: "password", name: "password", autocomplete: "current-password", placeholder: "Enter password", required: true });
  const code = h("input", { type: "text", name: "totp", inputmode: "numeric", autocomplete: "one-time-code", pattern: "[0-9 ]*" });
  const codeRow = h("label", { hidden: true }, "Code from your authenticator app", code);
  const submit = h("button", { type: "submit", class: "btn primary" }, "Sign in");
  const form = h("form", {
    onsubmit: async (ev) => {
      ev.preventDefault();
      err.textContent = "";
      submit.disabled = true;
      try {
        state.session = await api("POST", "/login", { username: user.value, password: pass.value, totp: needCode ? code.value : "" });
        afterSignIn();
      } catch (e) {
        if (e.data.totp_required) {
          needCode = true;
          codeRow.hidden = false;
          code.focus();
          if (code.value) err.textContent = e.message;
        } else {
          err.textContent = e.message;
        }
      } finally {
        submit.disabled = false;
      }
    },
  },
    h("label", null, "Username", user),
    h("label", null, "Password", pass),
    codeRow, err, submit);
  const insecure = location.protocol !== "https:" && !/^(localhost|127\.|\[::1\])/.test(location.host);
  const help = h("p", { class: "notice small", hidden: true },
    "On the server, as root, run ", h("code", null, "dnsnova -reset-admin"),
    ". DNSNova restarts and this page offers to create the administrator again. Your settings are kept.");
  mount(h("div", { class: "signpage" },
    h("main", { class: "center" }, h("div", { class: "signin plain" },
      brandBig(),
      h("div", { class: "card" }, note ? h("p", { class: "small muted", style: { margin: 0, textAlign: "center" } }, note) : null, form),
      h("div", { class: "forgot" }, h("button", { type: "button", onclick: () => { help.hidden = !help.hidden; } }, "Forgot password?")),
      help,
      insecure ? h("p", { class: "foot" }, "Not encrypted until a domain is set up.") : null)),
    signFooter()));
  autofocus(user);
}

// autofocus puts the cursor in the first field on a computer; on a touch
// screen it would open the keyboard (and zoom) before anything is tapped.
function autofocus(el) {
  if (!matchMedia("(pointer: coarse)").matches) el.focus();
}

const PROJECT = "https://github.com/harryheros/dnsnova";

// signFooter: links, and the appearance as three icons.
// themeIcons: the appearance as three small icon buttons.
function themeIcons() {
  const seg = h("div", { class: "iconseg", role: "group", "aria-label": "Appearance" });
  const draw = () => fill(seg, ...[["auto", "Follow the system", icon.auto], ["dark", "Dark", icon.moon], ["light", "Light", icon.sun]].map(([id, label, ic]) =>
    h("button", { type: "button", title: label, "aria-label": label, "aria-pressed": String(window.dnsnovaTheme.get() === id), onclick: () => { window.dnsnovaTheme.set(id); draw(); } }, ic())));
  draw();
  return seg;
}

function signFooter() {
  const seg = themeIcons();
  return h("footer", { class: "signfoot" }, h("div", { class: "inner" },
    h("nav", { class: "links", "aria-label": "About DNSNova" },
      h("a", { href: PROJECT, rel: "noopener noreferrer", target: "_blank" }, "Homepage"),
      h("a", { href: PROJECT + "/blob/main/PRIVACY.md", rel: "noopener noreferrer", target: "_blank" }, "Privacy"),
      h("a", { class: "outline", href: PROJECT + "/issues", rel: "noopener noreferrer", target: "_blank" }, "Report an issue")),
    seg));
}

// ---------- setup wizard ----------

const WIZ_STEPS = ["Administrator", "Access", "Resolution", "Encrypted DNS", "Filtering", "Review"];

async function showWizard(code, codeRequired) {
  wizRun({ step: 0, code, codeRequired, cfg: null, hash: "", values: {}, addrs: [], clientIP: "" });
}

// afterSignIn opens the dashboard, or the setup wizard where it was left.
async function afterSignIn() {
  try {
    if ((await api("GET", "/setup")).pending) return resumeWizard();
  } catch (e) { /* the dashboard says what is wrong */ }
  showApp();
}

// resumeWizard continues setup after the account step: the account exists,
// but the rest was never applied (a reload, a closed tab, a failed apply).
async function resumeWizard() {
  const w = { step: 1, resumed: true, code: "", codeRequired: false, cfg: null, hash: "", values: {}, addrs: [], clientIP: state.session?.client_ip || "" };
  try {
    await wizLoad(w);
  } catch (e) {
    return showApp();
  }
  wizRun(w);
}

function wizRun(w) {
  const skip = async () => {
    try { await api("POST", "/setup/done"); } catch (e) { toast(e.message, "err"); return; }
    location.hash = "#/overview";
    showApp();
  };
  const render = () => {
    const body = h("section", { class: "card wizbody", "aria-labelledby": "step-h" });
    const steps = h("ol", { class: "steps", "aria-label": "Steps" }, WIZ_STEPS.map((t, i) =>
      h("li", { class: i < w.step ? "done" : "", "aria-current": i === w.step ? "step" : null },
        h("span", { class: "n" }, i < w.step ? "✓" : String(i + 1)), h("span", { class: "t" }, t))));
    mount(h("main", { class: "wizard" }, h("div", { class: "inner" },
      h("div", { class: "wizhead" }, h("div", { class: "brand" }, brandMark(40), wordmark(), h("span", { class: "sub" }, "Setup")),
        h("div", { class: "row", style: { gap: "8px" } }, w.step > 0 ? h("button", { type: "button", class: "btn small", title: "Open the dashboard and configure DNSNova in Settings instead", onclick: skip }, "Skip setup") : null, themeIcons())),
      w.resumed && w.step === 1 ? h("p", { class: "notice small", style: { margin: 0 } }, "Setup was not finished. Your administrator account is ready; continue with the DNS settings.") : null,
      h("div", { class: "row" }, steps, body))));
    WIZ_VIEWS[w.step](w, body, render);
  };
  render();
}

function wizHead(w, title, desc) {
  return h("div", null,
    h("div", { class: "small muted mono" }, `Step ${w.step + 1} of ${WIZ_STEPS.length}`),
    h("h1", { id: "step-h", style: { margin: "4px 0 2px" } }, title),
    desc ? h("p", { class: "muted", style: { margin: 0 } }, desc) : null);
}

function wizNav(w, render, next, nextLabel = "Next") {
  const err = h("p", { class: "err small", role: "alert" });
  const nb = h("button", { type: "button", class: "btn primary" }, nextLabel);
  nb.addEventListener("click", async () => {
    err.textContent = "";
    nb.disabled = true;
    try {
      if ((await next()) !== false) { w.step++; render(); }
    } catch (e) {
      err.textContent = e.message;
    } finally {
      nb.disabled = false;
    }
  });
  return [err, h("div", { class: "wiznav" },
    w.step > 1 ? h("button", { type: "button", class: "btn", onclick: () => { w.step--; render(); } }, "Back") : h("span"),
    nb)];
}

async function wizLoad(w) {
  const [cfg, addrs] = await Promise.all([api("GET", "/config"), api("GET", "/system/addresses")]);
  w.hash = cfg.hash;
  w.cfg = Object.fromEntries(cfg.settings.map((x) => [x.key, x.value]));
  w.values = { ...w.cfg };
  w.addrs = addrs.addresses;
}

const hostOf = (a) => { const i = a.lastIndexOf(":"); return a.slice(0, i).replace(/^\[|\]$/g, ""); };
const withPort = (ip, port) => (ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`);
// the networks a home or office server answers in private mode
const PRIVATE_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"];
const isAllAddr = (a) => /^(:|0\.0\.0\.0:|\[::\]:)/.test(a);
const isLocalAddr = (a) => /^(127\.|\[::1\]:|localhost:)/.test(a);
// encryptedListen puts DoT, DoQ and DoH on the plain DNS addresses; when
// plain DNS stays on this machine (or listens everywhere), on all addresses.
const encryptedListen = (plain) => {
  let hosts = (plain || []).filter((a) => !isLocalAddr(a)).map(hostOf);
  if (!hosts.length) hosts = [""];
  return {
    "dot.listen": hosts.map((x) => withPort(x, 853)), "doq.listen": hosts.map((x) => withPort(x, 853)),
    "doh.https_listen": hosts.map((x) => withPort(x, 443)),
  };
};

const WIZ_VIEWS = [
  // 0: administrator
  (w, body, render) => {
    const codeIn = h("input", { type: "text", class: "mono", value: w.code, autocomplete: "off", spellcheck: "false" });
    const user = h("input", { type: "text", value: "admin", autocomplete: "username" });
    const pass = h("input", { type: "password", autocomplete: "new-password" });
    const pass2 = h("input", { type: "password", autocomplete: "new-password" });
    const port = h("input", { type: "number", min: 1, max: 65535, value: location.port || (location.protocol === "https:" ? 443 : 80), inputmode: "numeric" });
    port.style.maxWidth = "140px";
    port.addEventListener("input", () => { w.adminTouched = true; });
    const portRow = h("label", { class: "block" }, "Port", port);
    const access = h("div", { class: "choices", role: "radiogroup", "aria-label": "Who can open this web interface" });
    const drawAccess = () => fill(access, ...[
      [false, "From the network", "Open it from other computers and phones with your password: directly on your home or office network, or over HTTPS for a server on the internet, once a domain's certificate is ready."],
      [true, "Only through an SSH tunnel", "More secure on a server on the internet. You will need: ssh -L port:127.0.0.1:port user@server"],
    ].map(([local, t, d]) => h("button", {
      type: "button", class: "choice", role: "radio", "aria-checked": String(!!w.adminLocal === local),
      onclick: () => { w.adminLocal = local; w.adminTouched = true; drawAccess(); },
    }, h("strong", null, t), h("span", null, d))));
    w.adminLocal = /^(127\.|\[::1\]|localhost)/.test(location.hostname);
    drawAccess();
    put(body, wizHead(w, "Create an administrator account", "Only this account can sign in to DNSNova."),
      w.code || !w.codeRequired ? null : h("label", { class: "block" }, ["Setup code: the installer printed it, or run ", h("code", null, "cat /var/lib/dnsnova/secrets/setup-code"), " on the server. It is asked unless this page is opened on the server itself, through an SSH tunnel, or from your own network on a home or office server."], codeIn),
      h("label", { class: "block" }, "Username", user),
      h("label", { class: "block" }, "Password (at least 10 characters)", pass),
      h("label", { class: "block" }, "Password again", pass2),
      h("h2", { style: { margin: "8px 0 0", fontSize: "15px" } }, "This web interface"),
      access, portRow,
      h("p", { class: "small muted", style: { margin: 0 } }, "Left unchanged, the address the installer set is kept, also behind a reverse proxy or a forwarded port."),
      wizNav(w, render, async () => {
        if (pass.value !== pass2.value) throw new Error("The passwords do not match.");
        const p = Number(port.value);
        if (!Number.isInteger(p) || p < 1 || p > 65535) throw new Error("The port must be a number from 1 to 65535.");
        state.session = await api("POST", "/setup", { code: (w.code || codeIn.value).trim(), username: user.value.trim(), password: pass.value });
        w.clientIP = state.session.client_ip;
        await wizLoad(w);
        // the browser's address can be a reverse proxy's or a forwarded
        // port: the installer's binding stays unless changed here
        if (w.adminTouched) w.values["admin.listen"] = (w.adminLocal ? "127.0.0.1:" : ":") + p;
      }));
    autofocus(user);
  },
  // 1: addresses
  (w, body, render) => {
    const cur = w.values["server.listen"];
    const allNow = cur.length > 0 && cur.every(isAllAddr);
    const localNow = cur.length > 0 && cur.every(isLocalAddr);
    const current = new Set(allNow || localNow ? [] : cur.map(hostOf));
    const virtual = /^(docker|veth|br-|virbr|cni|flannel|lxc|lxd|vmnet|vboxnet|zt)/;
    const usable = w.addrs.filter((a) => !a.loopback && !/^fe80/i.test(a.address));
    // this machine's own address too: programs on it (its own resolver,
    // proxies) ask 127.0.0.1 and would otherwise get no answer
    const list = [...new Set([...usable.map((a) => a.address), "127.0.0.1", ...current])];
    const curPort = cur.length ? cur[0].slice(cur[0].lastIndexOf(":") + 1) : "53";
    // who it is for: the one installing chooses. Public by default, never
    // guessed: home networks use every kind of address, cloud servers often
    // see only a private one, and taking a server for a home network would
    // shut the internet out
    let audience = w.audience || (w.values["server.mode"] === "private" ? "net" : "internet");
    // Plain HTTP from another machine works only for a home or office
    // server: choosing the internet closes this page to this browser.
    const plainRemote = location.protocol !== "https:" && !/^(127\.|\[::1\]|localhost)/.test(location.hostname);
    const lockNote = h("p", { class: "notice warn small", style: { margin: 0 } },
      "On an internet server, plain HTTP is served only to the server itself. After setup, this page will not open from here: use an SSH tunnel (ssh -L port:127.0.0.1:port user@server), or HTTPS once the certificate is ready.");
    // the networks answered in private mode: what is set (an installer's
    // VLAN or VPN), else the private ranges; shown, so nothing is replaced
    // unseen
    const nets = h("textarea", { class: "mono", rows: 5, spellcheck: "false", "aria-label": "Allowed client networks" });
    nets.value = ((w.values["access.allow"] || []).length ? w.values["access.allow"] : PRIVATE_NETS).join("\n");
    const netsBox = h("label", { class: "block", style: { marginLeft: "28px" } }, "Allowed client networks, one per line (CIDR); this machine is always allowed", nets);
    const lockSync = () => { lockNote.hidden = !(plainRemote && audience === "internet"); netsBox.hidden = audience !== "net"; };
    const who = (value, title, help) => {
      const r = h("input", { type: "radio", name: "audience", value, checked: audience === value });
      r.addEventListener("change", () => { audience = value; lockSync(); });
      return h("label", { class: "check" }, r, h("span", null, h("strong", null, title), h("span", { class: "small muted", style: { display: "block" } }, help)));
    };
    const audienceBox = h("div", { role: "radiogroup", "aria-label": "Who can use this resolver?", style: { display: "flex", flexDirection: "column", gap: "8px" } },
      who("internet", "Anyone on the internet (public DNS)", "Answers everyone, with limits against abuse."),
      who("net", "My network (home or office)", "Answers the client networks listed below and this machine, no one else. The web interface opens directly from those networks."), netsBox);
    lockSync();
    const port = h("input", { type: "number", min: 1, max: 65535, value: curPort, inputmode: "numeric", "aria-label": "Port" });
    port.style.maxWidth = "120px";
    // any port but 53 is unusable for most things: say so while it is typed
    const portNote = h("p", { class: "notice warn small", style: { margin: 0 } },
      "Devices, routers (DHCP) and /etc/resolv.conf can only use port 53. Choose another port only if another DNS server here answers on 53 and forwards to DNSNova.");
    const portSync = () => { portNote.hidden = String(port.value).trim() === "53"; };
    port.addEventListener("input", portSync);
    portSync();
    const boxes = list.map((ip) => {
      const info = w.addrs.find((a) => a.address === ip);
      const pre = current.size ? current.has(ip) : ip === "127.0.0.1" || (info && !virtual.test(info.interface));
      const cb = h("input", { type: "checkbox", value: ip, checked: pre });
      return h("label", { class: "check" }, cb, h("span", { class: "mono" }, ip),
        h("span", { class: "small muted", style: { marginLeft: "auto" } }, ip === "127.0.0.1" ? "this machine" : info ? `${info.public ? "public" : "private"} · ${info.interface}` : "configured"));
    });
    const listBox = h("fieldset", { style: { border: 0, margin: "0 0 0 28px", padding: 0, display: "flex", flexDirection: "column", gap: "8px" } },
      h("legend", { class: "sr-only" }, "Addresses"), boxes);
    // who may use plain DNS: everyone, chosen addresses, or only this server
    let mode = localNow ? "local" : allNow || !list.length ? "all" : "some";
    const option = (value, title, help) => {
      const r = h("input", { type: "radio", name: "plain-who", value, checked: mode === value });
      r.addEventListener("change", () => { mode = value; sync(); });
      return h("label", { class: "check" }, r, h("span", null, h("strong", null, title), h("span", { class: "small muted", style: { display: "block" } }, help)));
    };
    const sync = () => { listBox.hidden = mode !== "some"; };
    const choices = h("div", { role: "radiogroup", "aria-label": "Unencrypted DNS listeners", style: { display: "flex", flexDirection: "column", gap: "8px" } },
      option("all", "All addresses", "Listen on all local IP addresses, including addresses added later. For a public resolver, or when the address can change."),
      boxes.length ? [option("some", "Chosen addresses", "Only the addresses selected below, for a server with several. Keep 127.0.0.1 selected so programs on this machine can use it too."), listBox] : null,
      option("local", "Only this server (encrypted DNS only)", "Unencrypted DNS stays on 127.0.0.1; clients connect over DoH, DoT, or DoQ. The most secure choice for a public resolver."));
    sync();
    put(body, wizHead(w, "Access", "Who can use this resolver, and where it listens for unencrypted DNS (UDP and TCP, used by routers and most devices)."),
      h("h3", { class: "small", style: { margin: "4px 0 0" } }, "Who can use this resolver?"),
      audienceBox, lockNote,
      h("h3", { class: "small", style: { margin: "8px 0 0" } }, "Listen for unencrypted DNS on"),
      choices,
      h("label", { class: "block" }, "Port (53 is the standard DNS port; devices and routers expect it)", port),
      portNote,
      h("p", { class: "small muted", style: { margin: 0 } }, "If another DNS server already uses this port, stop it first or choose another port."),
      wizNav(w, render, () => {
        const p = Number(port.value);
        if (!Number.isInteger(p) || p < 1 || p > 65535) throw new Error("The port must be a number from 1 to 65535.");
        if (audience === "net" && mode === "local") throw new Error("With unencrypted DNS only on this server, your network cannot use it, and private mode refuses all other clients. For an encrypted-only resolver, choose Anyone on the internet; otherwise listen on an address in your network.");
        w.audience = audience;
        if (audience === "net") {
          const allow = lines(nets.value);
          if (!allow.length) throw new Error("List at least one client network, such as 192.168.1.0/24.");
          Object.assign(w.values, { "server.mode": "private", "access.allow": allow });
        }
        else w.values["server.mode"] = "public";
        if (mode === "all") { w.values["server.listen"] = [":" + p]; return; }
        if (mode === "local") { w.values["server.listen"] = [withPort("127.0.0.1", p)]; return; }
        const ips = boxes.map((b) => b.querySelector("input")).filter((c) => c.checked).map((c) => c.value);
        if (!ips.length) throw new Error("Select at least one address, or choose All addresses.");
        w.values["server.listen"] = ips.map((ip) => withPort(ip, p));
      }));
  },
  // 2: upstreams
  (w, body, render) => {
    // forwarding starts from two encrypted public resolvers; recursion from
    // none, so no other resolver sees a query unless one is added
    const PRESET = ["https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"];
    const prim = h("textarea", { "aria-label": "Upstream resolvers" });
    prim.value = (w.values["upstream.primary"].length ? w.values["upstream.primary"] : w.values["recursion.enabled"] ? [] : PRESET).join("\n");
    const fb = h("textarea", { "aria-label": "Fallback upstreams" });
    fb.value = w.values["upstream.fallback"].join("\n");
    const presets = [
      ["Cloudflare", ["https://cloudflare-dns.com/dns-query", "tls://one.one.one.one"]],
      ["Google", ["https://dns.google/dns-query", "tls://dns.google"]],
      ["Quad9", ["https://dns.quad9.net/dns-query", "tls://dns.quad9.net"]],
    ];
    const rec = h("input", { type: "checkbox", checked: !!w.values["recursion.enabled"] });
    const primLabel = h("span");
    const sync = () => {
      primLabel.textContent = rec.checked
        ? "Fallback upstream resolvers (optional): asked only when a domain\u2019s authoritative name servers cannot be reached. Leave empty so that no other resolver receives queries, apart from forward zones you set up."
        : "Primary upstream resolvers, one per line: https://…/dns-query, h3://…/dns-query, tls://host, quic://host, or an IP address";
      fbLabel.hidden = rec.checked;
    };
    const fbLabel = h("label", { class: "block" }, "Secondary upstream resolvers (optional): used only if every primary fails", fb);
    rec.addEventListener("change", () => {
      const now = lines(prim.value);
      if (rec.checked && now.join() === PRESET.join()) prim.value = ""; // the presets were never chosen
      else if (!rec.checked && !now.length) prim.value = PRESET.join("\n");
      sync();
    });
    put(body, wizHead(w, "Resolution", "Where responses come from when they are not cached."),
      h("label", { class: "check" }, rec, h("span", null, h("strong", null, "Recursive resolution"),
        h("span", { class: "small muted", style: { display: "block" } }, "Resolve queries directly from the root and authoritative name servers, with DNSSEC validation. Without it, queries are forwarded to the upstream resolvers below (two encrypted public resolvers are preset)."))),
      h("div", { class: "chips" }, h("span", { class: "small muted" }, "Add:"), presets.map(([n, list]) =>
        h("button", { type: "button", class: "btn small", onclick: () => { prim.value = [...new Set([...lines(prim.value), list[0]])].join("\n"); } }, n))),
      h("label", { class: "block" }, primLabel, prim),
      fbLabel,
      wizNav(w, render, () => {
        w.values["recursion.enabled"] = rec.checked;
        w.values["upstream.primary"] = lines(prim.value);
        w.values["upstream.fallback"] = rec.checked ? [] : lines(fb.value);
        if (!rec.checked && !w.values["upstream.primary"].length) throw new Error("Add at least one primary upstream resolver, or turn on recursive resolution.");
      }));
    sync();
  },
  // 3: encrypted DNS
  (w, body, render) => {
    const dom = h("input", { type: "text", class: "mono", value: w.values["tls.domains"][0] || "", placeholder: "dns.example.com", spellcheck: "false" });
    const mail = h("input", { type: "email", value: w.values["tls.email"] || "", placeholder: "optional" });
    // what the configuration has: kept as it is unless the domain changes
    const had = w.cfg["tls.domains"] || [], hadMode = w.cfg["tls.certificate"] || "off";
    const existing = had.length && hadMode !== "off"
      ? h("p", { class: "notice small", style: { margin: 0 } }, "Already set up: ", hadMode === "files" ? "certificate files" : "an ACME certificate", " for ", h("code", null, had.join(", ")),
        ". Leave the domain as it is, or empty, to keep this setup as it is (listeners included); enter another domain to replace it.")
      : null;
    put(body, wizHead(w, "Encrypted DNS", "With a domain pointing to this server, phones and browsers can use DNS over TLS, QUIC and HTTPS. A Let's Encrypt certificate is requested and renewed automatically."),
      existing,
      h("label", { class: "block" }, "Domain (leave empty to skip; you can add it later)", dom),
      h("label", { class: "block" }, "ACME account email (optional)", mail),
      h("div", { class: "chips" }, ["DoT · TCP 853", "DoQ · UDP 853", "DoH · TCP 443", "HTTP/3 · UDP 443"].map((c) => h("span", { class: "chip" }, c))),
      h("p", { class: "muted small", style: { margin: 0 } }, "Ports 443 (or 80) must be reachable from the internet while the certificate is issued."),
      wizNav(w, render, () => {
        const d = dom.value.trim().toLowerCase().replace(/\.$/, "");
        const keys = ["tls.certificate", "tls.domains", "tls.email", "dot.listen", "doq.listen", "doh.https_listen"];
        // empty (skipped, or cleared after entering one), or the domain the
        // configuration has: its own setup, as it is
        if (!d || (had.length && hadMode !== "off" && d === had[0].toLowerCase())) {
          for (const k of keys) w.values[k] = w.cfg[k];
          if (d && mail.value.trim()) w.values["tls.email"] = mail.value.trim();
          return;
        }
        Object.assign(w.values, { "tls.certificate": "acme", "tls.domains": [d], "tls.email": mail.value.trim() }, encryptedListen(w.values["server.listen"]));
      }));
  },
  // 4: filtering. With a domain the filtered address is simply offered: it
  // changes nothing for the usual addresses. The real choice is whether
  // everyone should be filtered (a home or office server).
  (w, body, render) => {
    const domain = (w.values["tls.domains"] || [])[0] || "";
    const encrypted = domain && (w.values["doh.https_listen"] || []).length > 0;
    const path = w.values["filter.doh_path"] || "/filtered";
    const touched = w.filterSeen;
    const door = h("input", { type: "checkbox", checked: touched ? !!w.values["filter.enabled"] && !w.values["filter.all"] : true });
    const all = h("input", { type: "checkbox", checked: !!w.values["filter.all"] });
    const doorBox = encrypted ? h("label", { class: "check" }, door, h("span", null,
      h("strong", null, "Offer a filtered address"),
      h("span", { class: "small muted", style: { display: "block" } }, "For people who want ads, trackers and malicious sites blocked. The usual address answers as always."),
      h("code", { class: "small", style: { display: "block", marginTop: "6px" } }, `https://${domain}${path}`))) : null;
    const sync = () => { if (doorBox) doorBox.hidden = all.checked; };
    all.addEventListener("change", sync);
    put(body, wizHead(w, "Filtering", "Blocking of ads, trackers and malicious sites. It can be changed any time in Settings › Filtering."),
      doorBox,
      h("label", { class: "check" }, all, h("span", null, h("strong", null, "Filter everyone"),
        h("span", { class: "small muted", style: { display: "block" } }, "Every address blocks, with no unfiltered way in. For a home or office server."))),
      h("p", { class: "small muted", style: { margin: 0 } }, "Blocking uses the ShieldNova list: few false positives, free to use in DNSNova, commercially too. A wrongly blocked site is allowed again with one click in the query log."),
      wizNav(w, render, () => {
        w.filterSeen = true;
        const on = all.checked || (!!doorBox && door.checked);
        Object.assign(w.values, { "filter.enabled": on, "filter.all": all.checked });
      }));
    sync();
  },
  // 5: review
  async (w, body, render) => {
    put(body, wizHead(w, "Review your settings", "Check the changes before they are applied. Everything can be changed later in Settings."));
    const set = changedValues(w.cfg, w.values);
    const box = h("div", null, h("p", { class: "muted" }, "Checking…"));
    put(body, box);
    let ok = true;
    if (!Object.keys(set).length) {
      fill(box, h("p", null, "The installer's settings are kept as they are."));
    } else {
      try {
        const p = await api("POST", "/config/preview", { hash: w.hash, set });
        fill(box, changeList(p.changes, labelFor), p.warnings.length ? h("ul", { class: "small warn" }, p.warnings.map((x) => h("li", null, x))) : null);
      } catch (e) {
        ok = false;
        fill(box, problemsBox(e));
      }
    }
    put(body, wizNav(w, render, async () => {
      if (!ok) return false;
      if (Object.keys(set).length) {
        try {
          await api("PATCH", "/config", { hash: w.hash, set });
        } catch (e) {
          fill(box, problemsBox(e, labelFor));
          return false;
        }
      }
      wizDone(w, await wizVerify(w));
      return false;
    }, "Apply initial setup"));
  },
];

// wizVerify reads back what is running once setup is applied: whether DNS
// is served and on which protocols, and the certificate. When the admin
// interface moved, this page cannot ask (null).
async function wizVerify(w) {
  try {
    const st = await api("GET", "/status");
    // the addresses for devices, as the server works them out (ports,
    // a reverse proxy): the same as the setup guide shows
    st.guide = await api("GET", "/guide").catch(() => null);
    api("POST", "/setup/done").catch(() => {}); // serving DNS ends setup anyway
    return st;
  } catch (e) {
    return null;
  }
}

// wizDone tells the user what to do next: point devices at DNSNova, and
// open the dashboard (on its new address if setup moved it). st is what
// is running, read back after applying (null when it cannot be read here).
function wizDone(w, st) {
  const plain = w.values["server.listen"] || [];
  const localOnly = plain.length > 0 && plain.every(isLocalAddr);
  let ips = plain.map(hostOf).filter((x) => x && x !== "0.0.0.0" && x !== "::" && !/^(127\.|::1$)/.test(x));
  if (!ips.length && !localOnly) ips = w.addrs.filter((a) => !a.loopback && !/^fe80/i.test(a.address)).map((a) => a.address);
  if (localOnly) ips = [];
  const domain = (w.values["tls.domains"] || [])[0] || "";
  // the addresses as the server reports them: none are guessed from the
  // settings when it cannot be asked
  const g = (st && st.guide) || {};
  const dohURL = g.doh || "", dotAddr = g.dot || "", doqAddr = g.doq || "";
  const filteredURL = (g.filtered && !g.filtered.all && g.filtered.doh) || "";
  const l0 = (w.values["server.listen"] || [""])[0] || ":53";
  const dnsPort = l0.slice(l0.lastIndexOf(":") + 1);
  const adminL = w.values["admin.listen"] || "";
  const port = adminL.slice(adminL.lastIndexOf(":") + 1);
  const local = adminL.startsWith("127.") || adminL.startsWith("[::1]");
  const herePort = location.port || (location.protocol === "https:" ? "443" : "80");
  const hereLocal = /^(127\.|\[::1\]|localhost)/.test(location.hostname);
  const stays = !adminL || (port === herePort && local === hereLocal);
  const url = local ? `http://127.0.0.1:${port}/` : `${location.protocol}//${location.hostname}:${port}/`;
  const open = h("button", {
    type: "button", class: "btn primary", onclick: () => {
      if (stays) { location.hash = "#/overview"; showApp(); } else location.href = url;
    },
  }, "Open the dashboard");
  const ssh = local && !hereLocal ? `ssh -L ${port}:127.0.0.1:${port} user@${location.hostname}` : "";
  mount(h("main", { class: "wizard" }, h("div", { class: "inner" },
    h("div", { class: "wizhead" }, h("div", { class: "brand" }, brandMark(40), wordmark())),
    h("section", { class: "card wizbody done" },
      h("div", { class: "result " + (st && !st.serves_dns ? "warn" : "ok") }, h("span", { class: "badge" }, s("svg", { width: 22, height: 22, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" }, s("path", { d: "M20 6 9 17l-5-5" }))),
        h("div", null, h("h1", { style: { margin: 0 } }, !st ? "Setup applied" : st.serves_dns ? "Setup complete" : "DNS is not serving queries"),
          h("div", { class: "muted" }, st && !st.serves_dns ? "Set a listen address in Settings \u203a Addresses & encryption." : "Now point your devices at DNSNova."))),
      wizChecks(st, !stays),
      ips.length ? [
        h("p", { style: { margin: 0 } }, "Use this as the DNS server:"),
        dnsPort !== "53" ? h("p", { class: "notice warn small", style: { margin: 0 } }, `On port ${dnsPort}. Most devices and routers can only use port 53.`) : null,
        ips.map((ip) => h("div", { class: "copyrow" }, h("span", { class: "k" }, "DNS server"), h("code", null, ip), h("button", { type: "button", class: "btn small", onclick: () => copy(ip) }, "Copy"))),
        h("ul", { class: "small", style: { margin: 0, paddingLeft: "18px", display: "flex", flexDirection: "column", gap: "6px" } },
          h("li", null, h("strong", null, "Every device at once: "), "in your router's settings, set this address as the DNS server it hands out (often under DHCP or LAN)."),
          h("li", null, h("strong", null, "One device: "), "in its network or Wi-Fi settings, change DNS from automatic to manual and enter this address."),
          (w.values["tls.domains"] || []).length ? h("li", null, h("strong", null, "Encrypted DNS: "), "once the certificate is issued, Settings › Addresses & encryption lists the addresses for phones and browsers.") : null),
      ] : null,
      localOnly ? [
        h("p", { style: { margin: 0 } }, "Unencrypted DNS is available only on this server. Devices use encrypted DNS:"),
        domain ? [
          dohURL ? h("div", { class: "copyrow" }, h("span", { class: "k" }, "DNS over HTTPS"), h("code", null, dohURL), h("button", { type: "button", class: "btn small", onclick: () => copy(dohURL) }, "Copy")) : null,
          dotAddr ? h("div", { class: "copyrow" }, h("span", { class: "k" }, "DNS over TLS"), h("code", null, dotAddr), h("button", { type: "button", class: "btn small", onclick: () => copy(dotAddr) }, "Copy")) : null,
          doqAddr ? h("div", { class: "copyrow" }, h("span", { class: "k" }, "DNS over QUIC"), h("code", null, doqAddr), h("button", { type: "button", class: "btn small", onclick: () => copy(doqAddr) }, "Copy")) : null,
          !st || !st.guide ? h("p", { class: "small muted", style: { margin: 0 } }, "The addresses for devices are listed in Settings › Addresses & encryption once the dashboard opens.") : null,
          filteredURL ? h("div", { class: "copyrow" }, h("span", { class: "k" }, "With filtering"), h("code", null, filteredURL), h("button", { type: "button", class: "btn small", onclick: () => copy(filteredURL) }, "Copy")) : null,
          h("p", { class: "small muted", style: { margin: 0 } }, "They work once the certificate is issued, usually within a minute. The setup guide in the dashboard has steps for each kind of device."),
        ] : h("p", { class: "notice warn small", style: { margin: 0 } }, "No domain is set yet, so devices cannot connect. Add one in Settings › Addresses & encryption."),
      ] : null,
      stays ? null : h("p", { class: "notice" }, local
        ? ["The web interface now listens only on this server. ", ssh ? ["Open a tunnel first: ", h("code", null, ssh), ", then "] : "", "open ", h("code", null, url), "."]
        : ["The web interface moved to ", h("code", null, url), "."]),
      h("div", { class: "wiznav" }, h("span"), open)))));
}

// wizChecks lists what the server reports once setup is applied.
function wizChecks(st, moved) {
  if (!st) {
    return h("p", { class: moved ? "small muted" : "notice warn small", style: { margin: 0 } }, moved
      ? "The admin interface moved, so the result is checked once you open it there."
      : "Could not verify the applied settings: open the dashboard to check what is running.");
  }
  const l = st.listeners || {};
  const proto = [["udp", "DNS over UDP"], ["tcp", "DNS over TCP"], ["dot", "DoT"], ["doq", "DoQ"], ["doh", "DoH"], ["doh3", "DoH3"], ["doh_proxy", "DoH behind a reverse proxy"]]
    .filter(([k]) => (l[k] || []).length).map(([, n]) => n);
  const cert = st.certificate || {};
  const rows = [
    [st.serves_dns && proto.length ? "ok" : "err", "DNS service", st.serves_dns && proto.length ? "Listening: " + proto.join(", ") : "Not serving queries: no listen address is open"],
    ["ok", "Resolution", st.recursion && st.recursion.enabled ? "Recursive resolution" + (st.features && st.features.fallback && st.features.upstreams ? ", with fallback upstream resolvers" : "") : "Forwarding to upstream resolvers"],
    cert.mode && cert.mode !== "off" ? [cert.ready ? "ok" : "warn", "Certificate", cert.ready ? "Ready" : cert.last_error ? "Issuance failed: " + cert.last_error : "Pending issuance"] : null,
  ].filter(Boolean);
  return h("ul", { class: "checks" }, rows.map(([cls, k, v]) => h("li", null, h("span", { class: "dot lit " + cls }), h("strong", null, k), h("span", { class: "muted" }, v))));
}

const lines = (t) => t.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

function changedValues(before, after) {
  const out = {};
  for (const [k, v] of Object.entries(after)) {
    if (k.startsWith("@")) continue; // the page's own state, such as "@where"
    if (JSON.stringify(v) !== JSON.stringify(before[k])) out[k] = v;
  }
  return out;
}

// ---------- the app shell ----------

const NAV = [
  // every page is in the menu, also of a feature that is off: its page says
  // what it does and how to turn it on
  ["Status", [["Overview", "overview", "home"], ["Upstreams", "upstreams", "upstreams"], ["Query log", "querylog", "querylog"], ["Clients", "clients", "monitor"], ["DNSSEC", "dnssec", "shieldcheck"], ["Newly observed domains", "newdomains", "sparkle"], ["Private locality", "locality", "pin"], ["Nodes", "nodes", "network"]]],
  ["Settings", [["DNS & upstreams", "settings/dns", "dns"], ["Filtering", "settings/filter", "filter"], ["Addresses & encryption", "settings/encryption", "lock"], ["Access & limits", "settings/access", "shield"], ["Alerts", "settings/alerts", "bell"], ["Logs & statistics", "settings/logs", "file"], ["Admin", "settings/admin", "user"]]],
  ["Tools", [["Setup guide", "tools/guide", "phone"], ["Compare upstreams", "tools/lookup", "compare"], ["Trace a lookup", "tools/trace", "arrow"]]],
];

// pageTitle is the browser tab title of a page: its name in the menu.
function pageTitle(r) {
  const item = NAV.flatMap(([, items]) => items).find(([, path]) => path === r);
  return (item ? item[0] : "Overview") + " · DNSNova";
}

// encryptedOn: some encrypted protocol is served (settings values).
function encryptedOn(v) {
  return v["dot.listen"].length > 0 || v["doq.listen"].length > 0 || v["doh.https_listen"].length > 0 || !!v["doh.listen"];
}

function route() {
  return (location.hash.replace(/^#\/?/, "") || "overview").split("?")[0];
}

// clockText says how far off the server's clock is: "3 days behind".
function clockText(sec) {
  const way = sec > 0 ? "behind" : "ahead", s = Math.abs(sec);
  if (s >= 2 * 86400) return `${Math.floor(s / 86400)} days ${way}`;
  if (s >= 2 * 3600) return `${Math.floor(s / 3600)} hours ${way}`;
  return `${Math.floor(s / 60)} min ${way}`;
}

// health sums up the server in one line, for the top bar and the overview:
// resolution from the root servers, or the state of the upstreams.
function health(st, ups) {
  const rec = st && st.recursion && st.recursion.enabled ? st.recursion : null;
  if (st && st.serves_dns === false) return ["warn", "DNS is not serving queries"];
  if (rec && rec.intercepted) return ["err", "DNS intercepted by the network"];
  if (rec && rec.clock_off_seconds) return ["err", "Server clock is wrong"];
  // nothing asked yet: not known to work, so not said to (nor to fail)
  if (rec) return !rec.queries ? ["idle", "Waiting for the first query"] : rec.healthy ? ["ok", "Resolver healthy"] : rec.fallback ? ["warn", "Running on fallback"] : ["err", "Name servers unreachable"];
  const primaries = ups.filter((u) => u.role !== "fallback");
  if (primaries.length && !primaries.some(upAsked)) return ["idle", "Waiting for the first query"];
  const states = ups.map((u) => upState(u, ups).cls);
  const failing = states.filter((x) => x === "err").length, slow = states.filter((x) => x === "warn").length;
  if (ups.length && failing === ups.length) return ["err", "All upstreams failing"];
  if (failing) return ["warn", `${failing} of ${ups.length} upstreams failing`];
  if (slow) return ["warn", `${slow} upstream${slow === 1 ? "" : "s"} slow`];
  return ["ok", "Resolver healthy"];
}

// fleetState sums up a cluster for the top bar (docs/design.md, Toward
// clusters), or null on a server alone.
function fleetState(cl) {
  if (!cl || !cl.role) return null;
  if (cl.role === "follower") return cl.sync_error ? ["warn", "Sync failed"] : null;
  const nodes = cl.nodes || [];
  const online = nodes.filter((n) => n.online).length;
  const behind = nodes.filter((n) => n.online && !n.in_sync).length;
  const sick = nodes.filter((n) => n.online && n.status === "unhealthy").length;
  if (online < nodes.length) return ["warn", `${online} of ${nodes.length} nodes online`];
  if (sick) return ["warn", `${sick} of ${nodes.length} nodes unhealthy`];
  if (behind) return ["warn", `${behind} node${behind === 1 ? "" : "s"} behind on settings`];
  return ["ok", `${online} of ${nodes.length} nodes online`];
}

async function showApp() {
  const main = h("main", { class: "main", id: "main", tabindex: "-1" });
  const nav = h("nav", { class: "nav", "aria-label": "Main" });
  const ver = h("div", { class: "ver" }, "DNSNova");
  const menu = h("button", { type: "button", class: "btn small menu", "aria-expanded": "false", "aria-controls": "sidebody" }, "Menu");
  // the brand goes home, as on routers and firewalls; on the overview it
  // shows the overview afresh rather than doing nothing
  const home = (e) => { if (route() === "overview") { e.preventDefault(); window.onhashchange(); } };
  const side = h("aside", { class: "side" },
    h("a", { class: "railbrand", href: "#/overview", title: "Overview", "aria-label": "DNSNova: go to the overview", onclick: home, style: { textDecoration: "none" } }, brandMark(96), wordmark("rail"), h("div", { class: "tagline" }, TAGLINE)),
    h("div", { class: "railtop" },
      h("a", { class: "railhome", href: "#/overview", title: "Overview", "aria-label": "DNSNova: go to the overview", onclick: home }, brandMark(34), wordmark("rail")),
      menu),
    h("div", { class: "sidebody", id: "sidebody" }, nav, h("div", { class: "sidefoot" }, ver)));
  const setMenu = (open) => { side.classList.toggle("open", open); menu.setAttribute("aria-expanded", String(open)); menu.textContent = open ? "Close" : "Menu"; };
  menu.addEventListener("click", () => setMenu(!side.classList.contains("open")));
  const top = topBar();
  mount(h("div", { class: "shell" }, side, main));
  const drawNav = () => fill(nav, ...NAV.map(([title, items]) => h("div", { class: "navgroup" },
    h("div", { class: "navtitle" }, title),
    items.map(([label, r, ic]) => h("a", { href: "#/" + r, "aria-current": route() === r ? "page" : null }, line(ic, 19), h("span", null, label))))));
  try { state.cluster = await api("GET", "/cluster"); } catch (e) { state.cluster = null; }
  try { state.locality = await api("GET", "/locality"); } catch (e) { state.locality = null; }
  const go = () => {
    // a settings page: a link or a search result for a field of the same
    // page goes there without rebuilding it (unsaved changes stay); leaving
    // with unsaved changes asks first
    const view = state.settingsView, r = route();
    if (view && view.route === r) {
      const f = focusParam(location.hash) || state.focusKey;
      if (f) {
        state.focusKey = null;
        history.replaceState(null, "", "#/" + r);
        view.focus(f);
        return;
      }
      if (view.dirty()) return;
    }
    if (view && view.dirty() && !confirm(`Discard ${view.dirty()} unsaved change${view.dirty() === 1 ? "" : "s"} on ${view.title}?`)) {
      history.replaceState(null, "", "#/" + view.route);
      return;
    }
    state.settingsView = null;
    state.nav = (state.nav || 0) + 1; // what a page still loading checks before it draws or registers
    setMenu(false);
    top.closeMenu();
    drawNav();
    stopTimer();
    main.classList.remove("narrow"); // only settings and the guide use the narrow layout
    fill(main, top.el);
    const page = PAGES_BY_ROUTE[route()] || PAGES_BY_ROUTE.overview;
    document.title = pageTitle(route());
    page(main);
    main.focus({ preventScroll: true });
  };
  window.onhashchange = go;
  // reload a settings page (after Apply, or Reload on a conflict)
  // nav: the visit asking; nothing happens once the user has moved on
  state.reloadPage = (nav) => { if (nav !== undefined && nav !== state.nav) return; state.settingsView = null; go(); };
  window.addEventListener("beforeunload", (e) => { if (state.settingsView && state.settingsView.dirty()) e.preventDefault(); });
  go();
  // the top bar and the rail keep their own, slower refresh
  const refresh = async () => {
    try {
      const [st, ups] = await Promise.all([api("GET", "/status"), api("GET", "/upstreams")]);
      state.status = st;
      if (state.cluster && state.cluster.role) {
        try { state.cluster = await api("GET", "/cluster"); } catch (e) { /* keep the last */ }
      }
      top.update(st, ups.upstreams);
      ver.textContent = `DNSNova ${st.version}`;
    } catch (e) { if (e.status !== 401) top.unavailable(e.message); }
  };
  refresh();
  if (state.shellTimer) clearInterval(state.shellTimer);
  state.shellTimer = setInterval(() => { if (document.visibilityState === "visible" && state.session) refresh(); }, 30000);
}

// topBar: search, the system state and the account menu.
function topBar() {
  const stDot = h("span", { class: "dot idle" });
  const stTxt = h("span", { class: "txt" }, "Checking…");
  const sys = h("a", { class: "sysstate", href: "#/upstreams", title: "Server state", style: { color: "inherit", textDecoration: "none" } }, stDot, stTxt);
  const pop = h("div", { class: "menu-pop", role: "menu", hidden: true });
  const name = (state.session && state.session.username) || "admin";
  const btn = h("button", { type: "button", class: "userbtn", "aria-haspopup": "menu", "aria-expanded": "false" },
    h("span", { class: "avatar" }, line("user", 18)), h("span", null, name), line("chevron", 15));
  const who = h("div", { class: "who" }, h("strong", null, name), h("span", null, "Administrator"));
  const draw = () => fill(pop, who,
    h("div", { class: "lab" }, "Appearance"), appearance(),
    h("a", { class: "item", href: "#/settings/admin?focus=account", role: "menuitem" }, line("user", 16), "Account & security"),
    h("a", { class: "item", href: PROJECT + "/blob/main/docs/api.md", target: "_blank", rel: "noopener noreferrer", role: "menuitem" }, line("book", 16), "API documentation"),
    h("button", { type: "button", class: "item", role: "menuitem", onclick: logout }, line("logout", 16), "Sign out"));
  const setOpen = (open) => {
    if (open) draw();
    pop.hidden = !open;
    btn.setAttribute("aria-expanded", String(open));
  };
  btn.addEventListener("click", (ev) => { ev.stopPropagation(); setOpen(pop.hidden); });
  pop.addEventListener("click", (ev) => ev.stopPropagation());
  // one pair of document listeners, however often the shell is drawn
  if (state.topOff) state.topOff();
  const onDoc = () => setOpen(false);
  const onKey = (ev) => { if (ev.key === "Escape" && !pop.hidden) { setOpen(false); btn.focus(); } };
  document.addEventListener("click", onDoc);
  document.addEventListener("keydown", onKey);
  state.topOff = () => { document.removeEventListener("click", onDoc); document.removeEventListener("keydown", onKey); };
  const el = h("header", { class: "topbar" }, searchBox(), h("span", { class: "grow" }), sys, h("span", { class: "vsep", "aria-hidden": "true" }),
    h("div", { class: "usermenu" }, btn, pop));
  return {
    el,
    closeMenu: () => setOpen(false),
    // unavailable: the status could not be read, so no state is claimed
    unavailable(msg) {
      stDot.className = "dot idle";
      stTxt.textContent = "Health status unavailable";
      sys.title = msg;
    },
    update(st, ups) {
      // this server's own trouble first, then the fleet's
      let [cls, text] = health(st, ups);
      const fleet = fleetState(state.cluster);
      if (fleet && cls !== "err" && (fleet[0] !== "ok" || cls === "ok")) [cls, text] = fleet;
      sys.setAttribute("href", fleet ? "#/nodes" : "#/upstreams");
      stDot.className = "dot lit " + cls;
      stTxt.textContent = text;
      sys.title = "Checked " + new Date().toLocaleTimeString();
      fill(who, h("strong", null, name), h("span", null, (st.domains[0] || location.hostname)), h("span", { class: "mono" }, `${st.version} · up ${fmt.uptime(st.uptime_seconds)}`));
    },
  };
}

function endSession(note) {
  stopTimer();
  if (state.shellTimer) clearInterval(state.shellTimer);
  state.shellTimer = null;
  state.nav = (state.nav || 0) + 1;
  state.settingsView = null;
  window.onhashchange = null;
  state.session = null;
  showLogin(note);
}

async function logout() {
  const owner = state.session;
  if (!owner || state.signingOut === owner) return;
  state.signingOut = owner;
  try {
    await api("POST", "/logout");
    if (state.session === owner) endSession("You are signed out.");
  } catch (e) {
    if (state.session === owner) toast("Sign-out unconfirmed. Retry before leaving this device. " + e.message, "err");
  } finally {
    if (state.signingOut === owner) state.signingOut = null;
  }
}

// "/" jumps to any page or setting.
function searchBox() {
  const input = h("input", { type: "search", placeholder: matchMedia("(max-width: 640px)").matches ? "Search" : "Search settings", "aria-label": "Search settings and tools", autocomplete: "off", role: "combobox", "aria-expanded": "false", "aria-controls": "search-results" });
  const list = h("div", { class: "results", id: "search-results", role: "listbox", hidden: true });
  let items = [], sel = 0;
  const index = () => {
    const out = [];
    for (const [g, its] of NAV) for (const [label, r] of its) out.push({ label, where: g, r });
    for (const [r, page] of Object.entries(SETTINGS)) {
      for (const sec of page.sections) for (const f of sec.fields || []) {
        out.push({ label: f.label, where: page.title + " › " + sec.title, r: "settings/" + r, key: f.key, words: (f.key || "") + " " + (f.help || "") });
      }
      for (const x of page.extra || []) out.push({ label: x, where: page.title, r: "settings/" + r });
    }
    return out;
  };
  const show = () => {
    const q = input.value.trim().toLowerCase();
    if (!q) { list.hidden = true; input.setAttribute("aria-expanded", "false"); return; }
    items = index().filter((x) => (x.label + " " + (x.words || "")).toLowerCase().includes(q)).slice(0, 12);
    sel = 0;
    fill(list, ...(items.length ? items.map((x, i) => h("button", {
      type: "button", role: "option", "aria-selected": String(i === sel), onmousedown: (ev) => { ev.preventDefault(); pick(x); },
    }, x.label, h("span", { class: "where" }, x.where))) : [h("div", { class: "empty small", style: { padding: "6px 8px" } }, "Nothing found")]));
    list.hidden = false;
    input.setAttribute("aria-expanded", "true");
  };
  const pick = (x) => {
    input.value = "";
    show();
    input.blur();
    state.focusKey = x.key;
    if (route() === x.r) window.onhashchange(); else location.hash = "#/" + x.r;
  };
  input.addEventListener("input", show);
  input.addEventListener("blur", () => setTimeout(() => { list.hidden = true; }, 100));
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      if (!items.length) return;
      sel = (sel + (ev.key === "ArrowDown" ? 1 : items.length - 1)) % items.length;
      [...list.children].forEach((c, i) => c.setAttribute("aria-selected", String(i === sel)));
    } else if (ev.key === "Enter" && items[sel]) {
      ev.preventDefault();
      pick(items[sel]);
    } else if (ev.key === "Escape") {
      input.value = "";
      show();
      input.blur();
    }
  });
  return h("div", { class: "search" }, h("label", null, icon.search(), input, h("kbd", { "aria-hidden": "true" }, "/")), list);
}

document.addEventListener("keydown", (ev) => {
  if (ev.key !== "/" || ev.ctrlKey || ev.metaKey || ev.altKey) return;
  const t = ev.target;
  if (t instanceof HTMLInputElement || t instanceof HTMLTextAreaElement || t instanceof HTMLSelectElement || t.isContentEditable) return;
  const s = document.querySelector(".search input");
  if (s) { ev.preventDefault(); s.focus(); }
});

function pageHead(title, crumb, right) {
  return h("header", { class: "pagehead" }, h("div", null, crumb ? h("div", { class: "crumb" }, crumb) : null, h("h1", null, title)), right || null);
}

function errorBox(e) {
  return h("p", { class: "notice err", role: "alert" }, e.message);
}

// ---------- overview ----------

const PROTOS = [["udp", "UDP", "53"], ["tcp", "TCP", "53"], ["dot", "DoT", "TCP 853"], ["doh", "DoH", "HTTP/2"], ["doh3", "DoH", "HTTP/3"], ["doq", "DoQ", "UDP 853"]];
const REJECT_NAMES = {
  acl: "Access list", client_limit: "Per-client limit", network_limit: "Per-network limit", global_limit: "Server limit",
  rrl_drop: "Rate limiting, dropped", rrl_slip: "Rate limiting, truncated", overload: "Overload",
  upstream_busy: "Upstreams busy", zone_busy: "One domain too busy", malformed: "Malformed",
};

// The overview follows the reference layout: brand head, four key figures,
// traffic with the flow of queries through this node, then the three lists
// people look at most, then the details.
const RANGE_LABEL = { "1h": "last hour", "24h": "last 24 hours", "7d": "last 7 days", "30d": "last 30 days" };
const RANGE_SECONDS = { "1h": 3600, "24h": 86400, "7d": 604800, "30d": 2592000 };
// the previous period of a range is read from the next longer range
const LONGER = { "1h": "24h", "24h": "7d", "7d": "30d" };

function overview(main) {
  let range = sessionStorage.getItem("dnsnova-range") || "24h";
  let metric = sessionStorage.getItem("dnsnova-metric") || "traffic";
  const ident = h("div", { class: "ident" });
  const head = h("header", { class: "hero-head" }, h("h1", { class: "sr-only" }, "Overview"), wordmark(), h("span", { class: "divider", "aria-hidden": "true" }), h("span", { class: "tagline" }, TAGLINE), ident);
  const body = h("div", null, h("p", { class: "muted" }, "Loading…"));
  const seg = h("div", { class: "seg", role: "group", "aria-label": "Time range" });
  const mseg = h("div", { class: "seg", role: "group", "aria-label": "Chart" });
  const ranges = () => ({ "24h": ["1h", "24h"], "30d": ["1h", "24h", "7d", "30d"] })[state.status?.retention] || ["1h", "24h", "7d"];
  const drawSeg = () => fill(seg, ...ranges().map((r) => h("button", {
    type: "button", "aria-pressed": String(r === range),
    onclick: () => { range = r; sessionStorage.setItem("dnsnova-range", r); drawSeg(); load(); },
  }, r)));
  const drawMseg = () => fill(mseg, ...[["traffic", "Traffic"], ["latency", "Latency"]].map(([m, t]) => h("button", {
    type: "button", "aria-pressed": String(m === metric),
    onclick: () => { metric = m; sessionStorage.setItem("dnsnova-metric", m); drawMseg(); if (last) draw(); },
  }, t)));
  drawSeg();
  drawMseg();
  main.append(head, body);
  let last = null, seq = 0;
  const draw = () => fill(body, ...drawOverview(last, { range, metric, seg, mseg }));
  // load: only the newest request draws, so a quick change of range is not
  // overwritten by an older answer; a range the server no longer keeps
  // (a remembered one) becomes the longest it keeps
  const load = async () => {
    const my = ++seq;
    try {
      const st = await api("GET", "/status");
      if (my !== seq) return;
      state.status = st;
      if (!ranges().includes(range)) { range = ranges().at(-1); sessionStorage.setItem("dnsnova-range", range); }
      const [stats, ups, ev, prev] = await Promise.all([api("GET", "/stats?range=" + range), api("GET", "/upstreams"), api("GET", "/events?limit=40"), previous(range)]);
      if (my !== seq) return;
      drawSeg();
      noteLatency(ups.upstreams);
      fill(ident,
        h("span", { class: "idchip" }, h("span", { class: "dot lit " + health(st, ups.upstreams)[0] }), h("strong", { class: "mono" }, st.domains[0] || location.hostname)),
        h("span", { class: "idchip" }, st.mode === "private" ? "Private resolver" : "Public resolver"),
        h("span", { class: "idchip mono" }, `${st.version} · up ${fmt.uptime(st.uptime_seconds)}`));
      last = { st, stats, ups: ups.upstreams, events: ev.events, prev, at: Date.now() };
      draw();
    } catch (e) {
      if (my !== seq || e.status === 401) return;
      // a refresh that fails keeps the last figures, marked as old, rather
      // than a green state that is no longer known
      if (last) { last.stale = e.message; draw(); } else fill(body, errorBox(e));
    }
  };
  load();
  pageTimer(load, 15000);
}

// previous loads the longer range once every five minutes, to compare the
// chosen range with the one before it. Statistics live in memory, so there
// is nothing to compare until the server has run for two ranges.
async function previous(range) {
  const longer = LONGER[range];
  const ret = state.status?.retention || "7d";
  if (!longer || RANGE_SECONDS[longer] > RANGE_SECONDS[ret]) return null;
  if ((state.status?.uptime_seconds || 0) < RANGE_SECONDS[range] * 1.8) return null;
  const c = state.prev;
  if (c && c.range === range && Date.now() - c.at < 300e3) return c.data;
  try {
    const data = await api("GET", "/stats?range=" + longer);
    state.prev = { range, at: Date.now(), data };
    return data;
  } catch (e) { return null; }
}

// Upstream latency samples taken while the overview is open, for the small
// trend lines. Kept for this browser tab only.
function noteLatency(ups) {
  if (!state.upHist) {
    try { state.upHist = JSON.parse(sessionStorage.getItem("dnsnova-uphist") || "{}"); } catch (e) { state.upHist = {}; }
  }
  for (const u of ups) {
    if (!u.latency_ms) continue;
    const l = (state.upHist[u.address] ||= []);
    l.push(Math.round(u.latency_ms * 10) / 10);
    if (l.length > 40) l.splice(0, l.length - 40);
  }
  try { sessionStorage.setItem("dnsnova-uphist", JSON.stringify(state.upHist)); } catch (e) { /* private window */ }
}

// upState describes an upstream: healthy, slow (three times slower than
// the median of the healthy primaries and over 50 ms, or over 500 ms),
// failing, idle (failed last, but nothing asked since, long ago), or standing
// by (a healthy fallback).
// upAsked: the upstream has been asked something since the start, so its
// state is measured rather than assumed.
const upAsked = (u) => !!(u.queries || u.last_ok || u.last_error);

function upState(u, ups) {
  if (!u.healthy && u.idle) return { cls: "idle", label: "Idle" };
  if (!u.healthy) return { cls: "err", label: "Failing" };
  if (u.role === "fallback") return { cls: "idle", label: "Standby" };
  if (!upAsked(u)) return { cls: "idle", label: "Not asked yet" };
  const lat = ups.filter((x) => x.healthy && x.role === "primary" && x.latency_ms > 0).map((x) => x.latency_ms).sort((a, b) => a - b);
  const med = lat.length ? lat[Math.floor(lat.length / 2)] : 0;
  if (u.latency_ms > 500 || (lat.length > 1 && u.latency_ms > 3 * med && u.latency_ms > 50)) return { cls: "warn", label: "Slow" };
  return { cls: "ok", label: "Healthy" };
}

function successRate(u) {
  if (!u.queries) return "–";
  // 100% only without errors: 3 errors in 10,000 queries is 99.9%
  return u.errors ? fmt.pct(1 - u.errors / u.queries) : "100%";
}

// mergeEvents folds consecutive identical events into one with a count.
function mergeEvents(events) {
  const out = [];
  for (const e of events) {
    const last = out[out.length - 1];
    if (last && last.message === e.message && last.level === e.level) last.count++;
    else out.push({ ...e, count: 1 });
  }
  return out;
}

// eventWords says an event in words: the log message as a sentence and its
// attributes (who, from where, which mode) as details, instead of the
// service log's key=value line, which the tooltip still shows.
const EVENT_TEXT = {
  "dnsnova started": "DNSNova started",
  "shutting down": "DNSNova stopped",
  "configuration applied": "Settings applied",
  "admin: login": "Signed in",
  "admin: failed login": "Failed sign-in",
  "admin: failed login (two-step code)": "Failed sign-in: wrong two-step code",
  "admin: administrator created": "Administrator account created",
  "admin: password changed": "Password changed",
  "admin: two-step verification turned on": "Two-step verification turned on",
  "admin: two-step verification turned off": "Two-step verification turned off",
  "admin: statistics cleared": "Statistics cleared",
  "admin: cache cleared": "Cache cleared",
  "admin: query log started": "Live capture started",
  "admin: query log stopped and cleared": "Live capture stopped and deleted",
  "admin: query archive downloaded": "Query archive downloaded",
  "admin: configuration history deleted": "Settings history deleted",
  "admin: filter lists updated by hand": "Filter lists updated",
  "control: filter lists updated via local socket": "Filter lists updated through the control socket",
};
const ATTR_WORDS = {
  user: (v) => v,
  from: (v) => "from " + v,
  mode: (v) => v + " mode",
  recursion: (v) => v === "true" ? "recursive resolution" : null,
  upstreams: (v) => v === "1" ? "1 upstream" : v + " upstreams",
  fallbacks: (v) => v === "0" ? null : v === "1" ? "1 fallback" : v + " fallbacks",
  minutes: (v) => v + " min",
  full_ip: (v) => v === "true" ? "full client addresses" : null,
};
function eventWords(e) {
  const raw = e.text || e.message;
  let text = EVENT_TEXT[raw];
  if (!text) {
    text = raw.replace(/^(admin|control): /, "").replace(/^tls: /, "TLS: ");
    text = text.charAt(0).toUpperCase() + text.slice(1);
  }
  const detail = (e.attrs || []).map(({ key, value }) => key in ATTR_WORDS ? ATTR_WORDS[key](value) : `${key.replace(/_/g, " ")} ${value}`).filter(Boolean).join(" \u00b7 ");
  return { text, detail };
}

function eventIcon(e) {
  if (e.level === "error" || e.level === "warn") return "alert";
  const m = e.message;
  if (/certificate|acme|tls/i.test(m)) return "lock";
  if (/^admin: (login|logout|administrator|password|two-step)/.test(m)) return "user";
  if (/query log/.test(m)) return "querylog";
  if (/settings|configuration|cache/.test(m)) return "sliders";
  if (/started|stopping|shutting/.test(m)) return "power";
  return "info";
}

// Every card in a row has the same height and every list a fixed number of
// rows, so the page looks the same with little data as with a lot. Missing
// rows are drawn as faint placeholders.
const SLOTS = 5;

function slots(items, n, row, cls) {
  const out = items.slice(0, n).map(row);
  while (out.length < n) {
    const sk = h("span", { class: "skel" });
    sk.style.width = [46, 62, 38, 54, 70, 42][out.length % 6] + "%";
    out.push(h("li", { class: "slot ph", "aria-hidden": "true" }, sk));
  }
  return h("ul", { class: "slots" + (cls ? " " + cls : "") }, out);
}

function card(span, title, ic, right, ...body) {
  return h("section", { class: "card dcard " + span, "aria-label": title },
    h("header", { class: "dhead" }, line(ic, 20), h("h2", null, title), right ? h("div", { class: "dright" }, right) : null),
    ...body);
}

function more(href, text = "More") {
  return h("a", { class: "more", href }, text, line("arrow", 15));
}

function meter(frac) {
  const bar = h("div");
  bar.style.width = Math.max(0, Math.min(1, frac)) * 100 + "%";
  return h("div", { class: "meter" }, bar);
}

// series helpers
const stepSeconds = (ser) => (ser.length > 1 ? (new Date(ser[1].t) - new Date(ser[0].t)) / 1000 : 60);
// timed gives each point the seconds it covers, from the point before it (the
// first from the start of the report). The newest point is still filling: it
// covers only the time since the last sample, and divided by a full step it
// drew a drop at the end of every chart. A newest point under half a step
// is left out: its few seconds make a noisy rate (its queries stay in totals).
function timed(ser, from) {
  const out = ser.map((p, i) => ({ ...p, secs: Math.max(1, (new Date(p.t) - new Date(i ? ser[i - 1].t : from)) / 1000) }));
  if (out.length > 2 && out[out.length - 1].secs < out[out.length - 2].secs / 2) out.pop();
  return out;
}
const sum = (a) => a.reduce((x, y) => x + y, 0);
function weightedP50(ser) {
  const q = sum(ser.map((p) => p.queries));
  return q ? sum(ser.map((p) => p.latency.p50_ms * p.queries)) / q : 0;
}
// windowBefore: the points of a longer series in the period just before the
// current one, when they cover at least 80% of it.
function windowBefore(prev, ser, range) {
  if (!prev || !prev.series || !prev.series.length || !ser.length) return null;
  const from = new Date(ser[0].t).getTime(), span = RANGE_SECONDS[range] * 1000;
  const pts = prev.series.filter((p) => { const t = new Date(p.t).getTime(); return t >= from - span && t < from; });
  if (pts.length < 2 || pts.length * stepSeconds(prev.series) < 0.8 * span / 1000 || !sum(pts.map((p) => p.queries))) return null;
  return pts;
}
// bucket merges points so a line has at most max of them
function bucket(ser, max) {
  if (ser.length <= max) return ser;
  const k = Math.ceil(ser.length / max), out = [];
  for (let i = 0; i < ser.length; i += k) {
    const g = ser.slice(i, i + k), q = sum(g.map((p) => p.queries));
    out.push({ t: g[0].t, n: g.length, queries: q, secs: sum(g.map((p) => p.secs || 0)), latency: {
      p50_ms: q ? sum(g.map((p) => p.latency.p50_ms * p.queries)) / q : sum(g.map((p) => p.latency.p50_ms)) / g.length,
      p95_ms: Math.max(...g.map((p) => p.latency.p95_ms)),
    } });
  }
  return out;
}
// smooth draws a line through points (x increasing) as gentle curves that
// never swing past them: between two points the curve stays between their
// values (monotone cubic, Steffen), so it shows no peak, dip or value below
// zero that was not measured.
function smooth(pts) {
  const n = pts.length, f = (v) => v.toFixed(1);
  if (n < 3) return "M" + pts.map((p) => p.map(f).join(",")).join("L");
  const hs = [], ss = [];
  for (let i = 0; i < n - 1; i++) {
    hs.push(pts[i + 1][0] - pts[i][0]);
    ss.push(hs[i] ? (pts[i + 1][1] - pts[i][1]) / hs[i] : 0);
  }
  const m = new Array(n);
  for (let i = 1; i < n - 1; i++) {
    const p = (ss[i - 1] * hs[i] + ss[i] * hs[i - 1]) / (hs[i - 1] + hs[i]);
    m[i] = (Math.sign(ss[i - 1]) + Math.sign(ss[i])) * Math.min(Math.abs(ss[i - 1]), Math.abs(ss[i]), 0.5 * Math.abs(p)) || 0;
  }
  // the ends: the slope the curve would have there, held to the first and last segment
  m[0] = (3 * ss[0] - m[1]) / 2;
  m[n - 1] = (3 * ss[n - 2] - m[n - 2]) / 2;
  if (Math.sign(m[0]) !== Math.sign(ss[0])) m[0] = 0;
  if (Math.sign(m[n - 1]) !== Math.sign(ss[n - 2])) m[n - 1] = 0;
  let d = `M${f(pts[0][0])},${f(pts[0][1])}`;
  for (let i = 0; i < n - 1; i++) {
    const [x0, y0] = pts[i], [x1, y1] = pts[i + 1], k = hs[i] / 3;
    d += `C${f(x0 + k)},${f(y0 + m[i] * k)} ${f(x1 - k)},${f(y1 - m[i + 1] * k)} ${f(x1)},${f(y1)}`;
  }
  return d;
}
let gradSeq = 0;
function vgrad(top, bottom) {
  const id = "vg" + ++gradSeq;
  const a = s("stop", { offset: 0 }), b = s("stop", { offset: 1 });
  a.style.stopColor = top;
  b.style.stopColor = bottom;
  return [id, s("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 }, a, b)];
}

// sparkline: a small area under a line, filling the bottom of a key figure.
function sparkline(values) {
  const W = 300, H = 52, top = 6;
  if (values.length < 2 || !values.some((v) => v > 0)) return s("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true", class: "spark" });
  const max = Math.max(...values) * 1.08 || 1, min = Math.min(...values) * 0.85;
  const pts = values.map((v, i) => [(i * W) / (values.length - 1), H - ((v - min) / (max - min || 1)) * (H - top)]);
  const [id, grad] = vgrad("color-mix(in srgb, var(--kc, var(--accent)) 45%, transparent)", "color-mix(in srgb, var(--kc, var(--accent)) 0%, transparent)");
  const d = smooth(pts);
  return s("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true", class: "spark" },
    s("defs", null, grad), s("path", { class: "a", d: `${d}L${W},${H}L0,${H}Z`, fill: `url(#${id})` }),
    s("path", { class: "l", d, "vector-effect": "non-scaling-stroke" }));
}

// delta: the change against the previous period. good says which way is
// good: "up", "down", or "" when the direction is neither (traffic).
function delta(cur, prev, good, range) {
  if (!prev || !cur) return null;
  const d = ((cur - prev) / prev) * 100;
  const flat = Math.abs(d) < 0.05;
  const cls = flat ? "flat" : !good ? "neutral" : (d > 0) === (good === "up") ? "good" : "bad";
  return h("span", { class: "delta " + cls, title: `Compared with the ${RANGE_LABEL[range].replace("last", "previous")}` },
    flat ? "±" : d > 0 ? "↑" : "↓", " ", Math.abs(d) >= 100 ? Math.round(Math.abs(d)) + "%" : Math.abs(d).toFixed(1) + "%");
}

function kpiCard(color, ic, label, value, unit, dl, note, vis, visPad) {
  const c = h("section", { class: "card kcard s3", "aria-label": label },
    h("div", { class: "ktop" }, h("span", { class: "kicon" }, line(ic, 46)),
      h("div", { style: { minWidth: 0 } }, h("div", { class: "klabel" }, label),
        h("div", { class: "kval" }, h("span", { class: "big" }, value, unit ? h("span", { class: "unit" }, unit) : null), dl),
        h("div", { class: "knote" }, note))),
    h("div", { class: "kvis" + (visPad ? " pad" : "") }, vis));
  c.style.setProperty("--kc", color);
  return c;
}

function drawOverview(d, { range, metric, seg, mseg }) {
  const { st, stats, ups, events, prev } = d;
  const label = RANGE_LABEL[range];
  const total = sum(Object.values(stats.queries));
  const rejected = sum(Object.values(stats.rejected));
  const answered = sum(Object.values(stats.answers));
  const ser = timed(stats.series || [], stats.from);
  const rates = ser.map((p) => p.queries / p.secs);
  const before = windowBefore(prev, ser, range);
  const rec = st.recursion && st.recursion.enabled ? st.recursion : null;
  const open = PROTOS.map(([k]) => k).filter((k) => (st.listeners || {})[k] || (k === "doh" && (st.listeners || {}).doh_proxy));

  // ---- key figures ----
  // the newest point is still filling, so "now" is the one before it
  const nowRate = rates.length > 1 ? rates[rates.length - 2] : rates[0] || 0;
  const span = (new Date(stats.to) - new Date(stats.from)) / 1000;
  const avgRate = span > 0 ? total / span : 0;
  const prevRate = before ? sum(before.map((p) => p.queries)) / (before.length * stepSeconds(prev.series)) : 0;
  const peak = Math.max(0, ...rates);
  const sparkRates = bucket(ser, 48).map((p) => p.queries / p.secs);
  const k1 = kpiCard("var(--c1)", "bolt", "Queries / sec", total ? fmt.rate(nowRate) : "–", null, delta(avgRate, prevRate, "", range),
    total ? `avg ${fmt.rate(avgRate)} · peak ${fmt.rate(peak)}` : "Waiting for the first queries", sparkline(sparkRates));

  const p50 = stats.latency.all.p50_ms;
  const k2 = kpiCard("var(--c3)", "shieldcheck", "Response time", total ? fmt.ms(p50) : "–", total ? "ms" : null,
    before ? delta(weightedP50(ser), weightedP50(before), "down", range) : null,
    total ? `median · 95th percentile ${fmt.ms(stats.latency.all.p95_ms)} ms` : "median, all answers", sparkline(bucket(ser, 48).map((p) => p.latency.p50_ms)));

  const parts = [["cache", (stats.answers.cache || 0) + (stats.answers.stale || 0), "var(--c1)", "cache"], ["upstream", stats.answers.upstream || 0, "var(--c2)", rec ? "resolved" : "upstream"],
    ["local", stats.answers.local || 0, "var(--c4)", "local records"], ["blocked", stats.answers.blocked || 0, "var(--warn)", "blocked"]].filter(([, v]) => v > 0);
  const mix = h("div", null,
    h("div", { class: "mixbar", role: "img", "aria-label": parts.map(([, v, , n]) => `${n} ${fmt.pct(v / answered)}`).join(", ") },
      parts.map(([, v, c]) => { const e = h("span"); e.style.flex = String(v); e.style.background = c; return e; })),
    h("div", { class: "mixleg" }, parts.map(([, v, c, n]) => { const i = h("i"); i.style.background = c; return h("span", null, i, n, " ", fmt.pct(v / answered)); })));
  const k3 = kpiCard("var(--c2)", "layers", "Cache hit rate", answered ? fmt.pct(stats.cache_ratio).replace("%", "") : "–", answered ? "%" : null, null,
    answered ? `${fmt.short(answered)} answers · ${label}` : "share answered from the cache", answered ? mix : h("div", { class: "mixbar" }), true);

  const since = new Date(st.started);
  const k4 = kpiCard("var(--c1)", "bars", "Uptime", fmt.uptime(st.uptime_seconds), null, null,
    `since ${since.toLocaleDateString([], { month: "short", day: "numeric" })} · ${st.version}`,
    h("div", { class: "protos", "aria-label": "Protocols" }, PROTOS.map(([k, n]) => h("span", { class: open.includes(k) ? "on" : "", title: open.includes(k) ? "listening" : "off" }, k === "doh3" ? "DoH3" : n))), true);

  // ---- traffic ----
  const chart = card("s8", "DNS Traffic", "bars", [mseg, seg],
    h("div", { class: "sub", style: { marginTop: "-8px" } }, total ? `${fmt.int(total)} queries · ${label}` + (rejected ? ` · ${fmt.short(rejected)} rejected` : "") : label),
    trafficChart(ser, total, range, label, metric));

  // ---- flow through this node ----
  const flow = flowCard(st, stats, ups, total, open, rec, nowRate);

  // ---- the three lists ----
  const most = Math.max(1, ...(stats.top_domains || []).map((x) => x.count));
  const rule = domainListRule(stats);
  const listsOff = () => h("p", { class: "empty small muted" }, "Domain lists are off, so no domains are counted. ", h("a", { href: DOMAIN_LISTS_LINK }, "Turn on"));
  const emptyList = (note) => h("p", { class: "empty small muted" }, note, rule.note ? " " + rule.note : "");
  const top = rule.off ? card("s4", "Top Domains", "trophy", null, listsOff())
    : (stats.top_domains || []).length
      ? card("s4", "Top Domains", "trophy", rule.short ? h("span", { class: "small muted", title: rule.note }, "queried by " + rule.short) : null,
        slots(stats.top_domains, SLOTS, (x, i) => h("li", { class: "slot" }, h("span", { class: "rank" }, i + 1), h("span", { class: "nm mono ellipsis", title: x.name }, x.name),
          meter(x.count / most), h("span", { class: "num" }, fmt.short(x.count)), h("span", { class: "share" }, total ? fmt.pct(x.count / total) : "")), "toprows"))
      : card("s4", "Top Domains", "trophy", null, emptyList("No domains yet."));

  const upCard = rec ? recCard(rec) : !ups.length ? card("s4", "Upstream Resolvers", "shield", more("#/upstreams", "View upstreams"),
    h("p", { class: "empty small muted" }, "No upstream resolver is configured, so queries cannot be resolved. ", h("a", { href: "#/settings/dns?focus=recursion.enabled" }, "Enable recursion"), " or ", h("a", { href: "#/settings/dns?focus=upstream.primary" }, "add upstream resolvers"), "."))
    : card("s4", "Upstream Resolvers", "shield", more("#/upstreams", "View upstreams"),
    slots(ups, SLOTS, (u) => {
      const us = upState(u, ups);
      return h("li", { class: "slot", title: `${u.address} · ${us.label}` }, h("span", { class: "dot lit " + us.cls }),
        h("span", { class: "nm" }, h("span", { class: "ellipsis", style: { display: "block" } }, upName(u.address)), h("span", { class: "role" }, `${us.label} · ${u.role}`)),
        h("span", { class: "rate" }, successRate(u)), miniTrend((state.upHist || {})[u.address] || []),
        h("span", { class: "lat" }, u.latency_ms ? fmt.ms(u.latency_ms) + " ms" : "–"));
    }, "uprows"));

  const merged = mergeEvents(events);
  const evCard = card("s4 last", "Recent Activity", "file", null,
    slots(merged, SLOTS, (e) => h("li", { class: "slot" },
      h("span", { class: "dot lit " + (e.level === "error" ? "err" : e.level === "warn" ? "warn" : eventIcon(e) === "sliders" || eventIcon(e) === "user" ? "cyan" : "ok") }),
      ((w) => h("span", { class: "nm ellipsis" + (e.level === "error" ? " err" : ""), title: e.message }, w.text, w.detail ? h("span", { class: "muted" }, " \u00b7 " + w.detail) : null))(eventWords(e)),
      e.count > 1 ? h("span", { class: "count", title: `${e.count} times in a row` }, "×" + e.count) : h("span"),
      h("span", { class: "when", title: new Date(e.time).toString() }, fmt.ago(e.time)))
    , "actrows"),
    h("footer", { class: "dfoot" }, h("span", null, "Service starts, errors, sign-ins, and configuration changes; never queries")));

  // ---- details ----
  const topCard = (title, ic, list, emptyNote) => {
    if (rule.off) return card("s3", title, ic, null, listsOff());
    const m = Math.max(1, ...list.map((x) => x.count));
    if (!list.length) return card("s3", title, ic, null, emptyList(emptyNote));
    return card("s3", title, ic, null,
      slots(list, SLOTS, (x, i) => h("li", { class: "slot" }, h("span", { class: "rank" }, i + 1), h("span", { class: "nm mono ellipsis", title: x.name }, x.name),
        meter(x.count / m), h("span", { class: "num" }, fmt.short(x.count)))),
      h("footer", { class: "dfoot" }, h("span", null, `Top ${Math.min(list.length, SLOTS)} of ${list.length}`), rule.short ? h("span", { class: "muted", title: rule.note }, rule.short) : h("span")));
  };
  const rej = Object.entries(stats.rejected).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
  const rejMax = Math.max(1, ...rej.map(([, v]) => v));
  const limited = stats.top_limited_networks || [];
  const rejCard = !rej.length ? card("s3", "Rejected", "shield", null, h("p", { class: "empty small muted" }, "No rejected queries. Queries over the rate limits or from denied clients are counted here.")) : card("s3", "Rejected", "shield", null,
    slots(rej, SLOTS, ([k, v]) => h("li", { class: "slot" }, h("span", { class: "nm ellipsis" }, REJECT_NAMES[k] || k), meter(v / rejMax), h("span", { class: "num" }, fmt.short(v)))),
    h("footer", { class: "dfoot" }, limited.length
      ? [h("span", null, "Busiest network"), h("span", { class: "mono" }, limited[0].name)]
      : [h("span", null, "No network over the limits"), h("span")]));

  const c = st.certificate;
  const days = c.not_after ? Math.floor((new Date(c.not_after) - Date.now()) / 86400e3) : null;
  const certRows = [
    ["Status", c.ready ? (days >= 0 ? "Valid" : "Expired") : c.mode === "off" || !c.mode ? "None" : c.last_error ? "Issuance failed" : "Pending issuance", c.ready && days >= 0 ? "ok" : c.mode === "off" || !c.mode ? "" : "warn"],
    ["Name", (c.names || [])[0] || "–"],
    [c.mode === "acme" ? "Renews in" : "Expires in", c.ready ? (c.mode === "acme" ? Math.max(0, days - 30) : days) + " days" : "–"],
    ["Issuer", c.issuer || (c.mode === "acme" ? "Let's Encrypt" : "–")],
    ["Encrypted DNS", ["dot", "doq", "doh", "doh3"].filter((k) => open.includes(k)).map((k) => ({ dot: "DoT", doq: "DoQ", doh: "DoH", doh3: "DoH3" })[k]).join(" · ") || "off"],
  ];
  const certCard = card("s3", "Certificate", "lock", null,
    h("dl", { class: "kvs" }, certRows.map(([k, v, cls]) => h("div", null, h("dt", null, k), h("dd", { class: (cls || "") + " ellipsis", title: v }, v)))),
    h("footer", { class: "dfoot" }, c.last_error ? h("span", { class: "err ellipsis", title: c.last_error }, c.last_error) : h("span", null, c.mode === "acme" ? "Renewed automatically" : ""),
      h("a", { href: "#/settings/encryption?focus=tls.domains" }, c.ready ? "Settings" : "Set it up")));
  const pv = st.privacy;
  const privRows = [
    ["Query logging", pv.query_log ? (pv.query_log_full_ip ? "On, full IP" : "On, masked IP") : "Off", pv.query_log ? "warn" : "ok"],
    ["Archived queries", pv.query_log_days ? `${pv.query_log_days} days` : "Never", pv.query_log_days ? "warn" : "ok"],
    ["Source IP on disk", pv.query_log_days ? (pv.archive_full_ip_check === "checking" ? "Checking archived records" : pv.archive_full_ip_check === "failed" ? "Status unavailable" : pv.archive_full_ip_until ? `Masked; full in earlier files until ${pv.archive_full_ip_until}` : pv.archive_full_ip ? "Full" : "Masked") : "Never", pv.query_log_days ? "warn" : "ok"],
    ["dnstap export", pv.query_export ? "On" : "Off", pv.query_export ? "warn" : "ok"],
    ["Source IP forwarded", ...sourceForwarded(pv)],
    ["Telemetry", "None", "ok"],
  ];
  const privCard = card("s3", "Privacy", "shieldcheck", null,
    h("dl", { class: "kvs" }, privRows.map(([k, v, cls]) => h("div", null, h("dt", null, k), h("dd", { class: cls }, v)))),
    h("footer", { class: "dfoot" }, h("span", null, pv.query_log_days ? "Queries kept on disk" : "In memory only"), h("a", { href: "#/querylog" }, "Query log")));

  const notServing = st.serves_dns === false ? h("p", { class: "notice warn s12" }, "DNS is not served yet: no address is set. Set the ", h("a", { href: "#/settings/encryption?focus=server.listen" }, "addresses to answer on"), ", and ", h("a", { href: "#/settings/dns" }, "where answers come from"), ".") : null;
  const staleNote = d.stale ? h("p", { class: "notice warn s12", role: "status" }, `Could not refresh (${d.stale}). The figures below are from ${fmt.time(new Date(d.at).toISOString(), "full")}.`) : null;
  return [h("div", { class: "dash" }, staleNote, notServing, k1, k2, k3, k4, chart, flow, top, upCard, evCard,
    topCard("Not Found", "alert", stats.top_nxdomains || [], "Names that do not exist (NXDOMAIN) will appear here; names blocked by filtering are not counted."),
    rejCard, certCard, privCard, capabilitiesCard(st, open))];
}

// sourceForwarded: what of a client's address the overview's Privacy card
// says goes to upstreams or name servers: never the address; with EDNS
// Client Subnet set to each client's own network, that network
// (privacy.client_networks, bits of IPv4 and IPv6).
function sourceForwarded(pv) {
  const n = pv.client_networks || [];
  return n.length ? [`Network only (/${n[0]}, /${n[1]})`, "warn"] : ["Never", "ok"];
}

// DOMAIN_LISTS_LINK opens Settings › Logs & statistics at the domain lists.
const DOMAIN_LISTS_LINK = "#/settings/logs?focus=stats.domain_lists";

// domainListRule: what the overview's Top Domains and Not Found show (see
// PRIVACY.md). A public server lists a domain once enough networks have
// asked for it, so no individual's browsing is shown; a private one lists
// every domain; with stats.domain_lists off nothing is counted. note
// explains the rule, short names it beside a list; both empty without one.
function domainListRule(stats) {
  if (stats.domain_lists === false) return { off: true, note: "", short: "" };
  const need = stats.list_min || 0;
  if (!need) return { off: false, note: "", short: "" };
  return { off: false, note: `Only names queried from at least ${need} different networks are listed, so no individual's browsing is shown.`, short: `${need}+ networks` };
}

// capabilitiesCard: what this server runs, grouped, each with its actual
// state and a link to its page or setting (docs/design.md, Overview).
function capabilitiesCard(st, open) {
  const f = st.features || {};
  const plural = (n, one) => `${n} ${one}${n === 1 ? "" : "s"}`;
  const enc = ["dot", "doq", "doh", "doh3"].filter((k) => open.includes(k)).map((k) => ({ dot: "DoT", doq: "DoQ", doh: "DoH", doh3: "DoH3" })[k]);
  const cache = [f.prefetch && "Prefetch", f.persist && "persistent", f.serve_stale && "serve stale"].filter(Boolean);
  const cl = state.cluster || {};
  const hostsProblems = (st.hosts_files && st.hosts_files.problems) || [];
  // [icon, name, state class, state text, link, tooltip]
  const groups = [
    ["Resolution & routing", [
      ["network", "Recursive resolution", f.recursion ? "ok" : "idle", f.recursion ? (f.fallback && f.upstreams ? "On \u00b7 upstream fallback" : "On") : "Off \u00b7 forwarding", "#/settings/dns?focus=recursion.enabled"],
      ["shieldcheck", "DNSSEC validation", f.dnssec ? "ok" : f.recursion ? "warn" : "idle", f.dnssec ? "Validating" : f.recursion ? "Off" : "Upstream resolvers", "#/dnssec"],
      ["pin", "Answer location", f.locality || f.ecs || f.ecs_clients ? "ok" : "idle", f.locality ? "Private locality \u00b7 " + plural(f.locality_exits, "exit") : f.ecs_clients ? "ECS \u00b7 each client\u2019s network" : f.ecs ? "ECS \u00b7 " + f.ecs : "This server", "#/locality"],
      ["layers", "Cache", cache.length ? "ok" : "idle", cache.length ? cache.join(" \u00b7 ") : "Standard", "#/settings/dns?focus=cache.prefetch"],
      ["home", "Local zones", hostsProblems.length ? "warn" : f.local_records + f.local_hosts + f.local_forward ? "ok" : "idle", hostsProblems.length ? plural(hostsProblems.length, "hosts file problem") : f.local_records + f.local_hosts + f.local_forward ? [f.local_records && plural(f.local_records, "record"), f.local_hosts && plural(f.local_hosts, "hosts file name"), f.local_forward && plural(f.local_forward, "forward zone")].filter(Boolean).join(" \u00b7 ") : "None", "#/settings/dns?focus=local.records", hostsProblems.join("\n")],
    ]],
    ["Network & reliability", [
      ["lock", "Encrypted DNS", enc.length ? "ok" : "idle", enc.length ? enc.join(" \u00b7 ") : "Off", "#/settings/encryption"],
      ["network", "Cluster", cl.role ? "ok" : "idle", cl.role === "primary" ? `Primary \u00b7 ${plural((cl.nodes || []).length, "node")}` : cl.role === "follower" ? "Follower" : "Standalone", "#/nodes"],
      ["network", "Anycast", f.anycast === "announced" ? (f.anycast_degraded ? "warn" : "ok") : f.anycast === "withdrawn" ? "warn" : "idle",
        f.anycast === "announced" ? (f.anycast_degraded ? "Announced, degraded" : "Announced") : f.anycast === "withdrawn" ? "Withdrawn" : "Off", "#/nodes"],
      ["shield", "Abuse protection", f.rrl || f.cookies ? "ok" : "warn", [f.rrl && "RRL", f.cookies && "DNS Cookies"].filter(Boolean).join(" \u00b7 ") || "Off", "#/settings/access"],
      ["info", "Public status page", f.status_page ? "ok" : "idle", f.status_page ? "On" : "Off", "#/settings/encryption?focus=status.enabled"],
    ]],
    ["Security & governance", [
      ["filter", "Filtering", f.filter ? "ok" : "idle", f.filter ? (f.groups ? "On \u00b7 " + plural(f.groups, "client group") : "On") : "Off", "#/settings/filter"],
      ["sparkle", "Newly observed domains", f.nod ? "ok" : "idle", f.nod ? "Monitoring" : "Off", "#/newdomains"],
      ["shield", "DNS rebinding protection", f.rebinding ? "ok" : "warn", f.rebinding ? "On" : "Off", "#/settings/dns?focus=local.rebinding_protection"],
      ["bell", "Alerts", f.alerts ? "ok" : "idle", f.alerts ? "On" : "Off", "#/settings/alerts"],
      ["file", "Query archive", f.query_days ? "warn" : "idle", f.query_days ? `${f.query_days} days on disk` : "Off", "#/settings/logs?focus=log.query_days"],
      ["file", "dnstap export", f.dnstap ? "ok" : "idle", f.dnstap ? "On" : "Off", "#/settings/logs?focus=dnstap.target"],
    ]],
  ];
  return card("s12", "Capabilities", "sliders", null,
    h("div", { class: "capsbox" }, h("div", { class: "caps" }, groups.map(([title, items]) => h("section", { "aria-label": title },
      h("h3", null, title),
      h("ul", null, items.map(([ic, name, cls, text, href, tip]) => h("li", null,
        h("a", { href, title: tip || null }, line(ic, 16), h("span", { class: "cname" }, name),
          h("span", { class: "cstate " + cls }, capParts(text, cls)))))))))));
}

// capParts: a capability's state in parts that each keep together ("serve
// stale", "DNS Cookies"), the state wrapping between them where it lacks
// room. The dot goes with the first, the separator with the one before it.
function capParts(text, cls) {
  const parts = text.split(" · ");
  return parts.map((p, i) => [i ? " " : null, h("span", { class: "cpart" },
    i ? null : h("span", { class: "dot " + cls }), p, i < parts.length - 1 ? " ·" : null)]);
}

// with recursion, the upstream card shows resolution instead
function recCard(rec) {
  const checked = rec.secure + rec.insecure + rec.bogus;
  const share = (n) => (checked ? fmt.pct(n / checked) : "–");
  const rows = [
    ["ok", "Secure", rec.dnssec ? share(rec.secure) : "off", "signed and validated"],
    ["idle", "Insecure", rec.dnssec ? share(rec.insecure) : "–", "unsigned zones"],
    [rec.bogus ? "warn" : "idle", "Bogus", fmt.short(rec.bogus), "validation failed, answered SERVFAIL"],
    // lookups that went to name servers (cache answers are instant)
    ["cyan", "Resolution time", rec.lookup_p50_ms ? fmt.ms(rec.lookup_p50_ms) + " ms" : "–",
      rec.lookup_p95_ms ? `95% within ${fmt.ms(rec.lookup_p95_ms)} ms · ${fmt.pct(rec.queries ? rec.timeouts / rec.queries : 0)} of queries timed out` : "none yet"],
  ];
  if (rec.locality_exits) {
    // private locality: shown among the first rows, next to resolution
    const all = rec.locality_up === rec.locality_exits;
    rows.splice(3, 0, [all ? "ok" : "warn", h("a", { href: "#/locality" }, "Private locality"), `${rec.locality_up}/${rec.locality_exits}`,
      all ? `exits answering · ${fmt.int(rec.locality_zones)} zones vary by place` : "an exit is not answering"]);
  }
  if (rec.fallback) rows.push(["idle", "Forwarded to fallback", fmt.short(rec.fallbacks), "no authoritative name server responded"]);
  if (rec.intercepted) rows.unshift(["err", "Network answers for name servers", fmt.short(rec.rewritten), "port 53 intercepted: use your own DNSNova elsewhere as upstream"]);
  if (rec.clock_off_seconds) rows.unshift(["err", "Server clock is wrong", clockText(rec.clock_off_seconds), "DNSSEC answers fail until the time is set (NTP)"]);
  if (rec.forged) rows.push(["warn", "Forged answers dropped", fmt.short(rec.forged), "injected on the path; the genuine answers were used"]);
  if (rec.spoofed) rows.push(["warn", "Forged answers stopped", fmt.short(rec.spoofed), "someone sent fake answers; asked again over TCP"]);
  return card("s4", "Resolution", "network", more("#/settings/dns", "Settings"),
    h("ul", { class: "slots" }, rows.slice(0, SLOTS).map(([cls, name, value, note]) => h("li", { class: "slot tall", style: { minHeight: "44px" } },
      h("span", { class: "dot lit " + cls }),
      h("div", { class: "grow" }, h("div", null, name), h("div", { class: "small muted" }, note)),
      h("span", { class: "num strong" }, value)))),
    // these counters run since the server started, not over the chosen range
    h("footer", { class: "dfoot" }, h("span", null, "From the root servers · since start"),
      h("span", { class: "num" }, `${fmt.short(rec.cache.zones)} zones · ${fmt.short(rec.cache.servers)} servers`)));
}

// upName: an upstream address as people say it.
function upName(a) {
  try { if (/^\w+:\/\//.test(a)) return new URL(a.replace(/^(tls|quic|udp|tcp):/, "https:")).hostname; } catch (e) { /* fall through */ }
  return a;
}

function miniTrend(vals) {
  const W = 64, H = 24;
  // samples are taken while the overview is open; a dashed line until there are a few
  if (vals.length < 3) return s("svg", { class: "mini", viewBox: `0 0 ${W} ${H}`, "aria-hidden": "true" }, s("line", { class: "base", x1: 2, x2: W - 2, y1: H / 2, y2: H / 2 }));
  const max = Math.max(...vals), min = Math.min(...vals), r = max - min || 1;
  const pts = vals.map((v, i) => [2 + (i * (W - 4)) / (vals.length - 1), H - 3 - ((v - min) / r) * (H - 6)]);
  return s("svg", { class: "mini", viewBox: `0 0 ${W} ${H}`, "aria-hidden": "true" }, s("path", { class: "l", d: smooth(pts) }));
}

// flowLegend counts the states shown on the right of the flow by name, as
// [dot class, name, count]: gray ones are told apart (Standby, Idle, Not
// asked yet), and Healthy, Slow and Failing are always listed.
function flowLegend(outs) {
  const order = ["Healthy", "Standby", "Fallback", "Not asked yet", "Idle", "Slow", "Failing"];
  const always = { Healthy: "ok", Slow: "warn", Failing: "err" };
  const n = {};
  outs.forEach((o) => { n[o.label] = (n[o.label] || 0) + 1; });
  return order.filter((l) => n[l] || always[l]).map((l) => [always[l] || "idle", l, n[l] || 0]);
}

// flowCard draws how queries move through this node: protocols in, the node,
// and where answers come from. The middle column is where more nodes go when
// DNSNova manages a cluster.
function flowCard(st, stats, ups, total, open, rec, nowRate) {
  const W = 400, H = 262, cx = 196, cy = 120;
  const ins = PROTOS.filter(([k]) => open.includes(k) || stats.queries[k]);
  const inList = ins.length ? ins : PROTOS.slice(0, 2);
  const outs = rec
    ? [{ name: "Root & authoritative", sub: `${fmt.short(rec.cache.servers)} servers`, ...(!rec.queries ? { cls: "idle", label: "Not asked yet" } : rec.healthy && !rec.intercepted ? { cls: "ok", label: "Healthy" } : { cls: "err", label: "Failing" }), w: Math.max(1, rec.queries - (rec.fallbacks || 0)) },
      ...(rec.fallback ? ups.slice(0, 3).map((u) => ({ name: upName(u.address), sub: "fallback", cls: "idle", label: "Fallback", w: rec.fallbacks || 0 })) : [])]
    : ups.slice(0, 6).map((u) => { const us = upState(u, ups); return { name: upName(u.address), sub: `${u.latency_ms ? fmt.ms(u.latency_ms) + " ms" : "–"} · ${u.role}`, cls: us.cls, label: us.label, w: u.queries }; });
  const outTotal = Math.max(1, sum(outs.map((o) => o.w)));
  const ys = (n) => Array.from({ length: n }, (_, i) => (n === 1 ? cy : 42 + (i * (H - 62)) / (n - 1)));
  const iy = ys(inList.length), oy = ys(Math.max(1, outs.length));
  const links = [], marks = [];
  const trunc = (t, n) => (t.length > n ? t.slice(0, n - 1) + "…" : t);
  inList.forEach(([k, n, d], i) => {
    const c = stats.queries[k] || 0, share = total ? c / total : 0, y = iy[i], on = open.includes(k);
    const path = `M74,${y} C126,${y} 136,${cy} ${cx - 34},${cy}`;
    links.push(s("path", { class: "link cyan", d: path, "stroke-width": (1 + share * 10).toFixed(2) }));
    marks.push(s("circle", { class: "port" + (on ? " on" : ""), cx: 70, cy: y, r: 4 }),
      s("text", { class: "lab", x: 60, y: y - 2, "text-anchor": "end" }, k === "doh3" ? "DoH3" : n),
      s("text", { class: "sub", x: 60, y: y + 11, "text-anchor": "end" }, total ? fmt.pct(share) : on ? d : "off"));
  });
  outs.forEach((o, i) => {
    const y = oy[i], share = o.w / outTotal;
    const path = `M${cx + 34},${cy} C${cx + 58},${cy} ${cx + 66},${y} 290,${y}`;
    links.push(s("path", { class: "link " + (o.cls === "ok" ? "" : o.cls), d: path, "stroke-width": (1 + share * 8).toFixed(2) }));
    marks.push(s("circle", { class: "up " + o.cls, cx: 296, cy: y, r: 6 }),
      s("text", { class: "lab", x: 308, y: y - 2 }, trunc(o.name, 15)),
      s("text", { class: "sub", x: 308, y: y + 11 }, o.sub));
  });
  const [gid, grad] = vgrad("#3b82f6", "#1d4ed8");
  const node = s("g", null,
    s("circle", { class: "node-ring dash", cx, cy, r: 50 }), s("circle", { class: "node-ring", cx, cy, r: 41 }),
    s("circle", { class: "node", cx, cy, r: 32, fill: `url(#${gid})` }),
    // the trident, small, inside the node
    s("g", { transform: `translate(${cx - 16},${cy - 17}) scale(0.5)` },
      s("path", { class: "glyph", d: "M32 13v46M18 17v9c0 7 6 10 14 10s14-3 14-10v-9M25 49h14" }),
      s("path", { class: "glyphf", d: "M32 3l5.5 10h-11zM18 7l4.5 9h-9zM46 7l4.5 9h-9z" })),
    s("text", { class: "lab", x: cx, y: cy + 68, "text-anchor": "middle" }, trunc(st.domains[0] || location.hostname, 26)),
    s("text", { class: "sub", x: cx, y: cy + 81, "text-anchor": "middle" }, `${total ? fmt.rate(nowRate) + " q/s · " : ""}${st.mode}`));
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Queries arrive over ${inList.map(([, n]) => n).join(", ")}; answers come from ${outs.map((o) => o.name).join(", ") || "nowhere yet"}` },
    s("defs", null, grad),
    s("text", { class: "colh", x: 44, y: 14, "text-anchor": "middle" }, "CLIENTS"),
    s("text", { class: "colh", x: cx, y: 14, "text-anchor": "middle" }, "NODE"),
    s("text", { class: "colh", x: 340, y: 14, "text-anchor": "middle" }, rec ? "RESOLUTION" : "UPSTREAMS"),
    links, node, marks);
  const rowsL = flowLegend(outs);
  const cl = state.cluster || {}, nodes = cl.nodes || [];
  const chip = cl.role === "primary" ? `${nodes.filter((x) => x.online).length} of ${nodes.length} nodes` : cl.role === "follower" ? "follower" : "1 node";
  return card("s4 flowcard", "Traffic Flow", "network", h("a", { class: "nodechip", href: "#/nodes", title: cl.role ? "Nodes of this cluster" : "Standalone node" }, h("span", { class: "dot lit ok" }), chip),
    h("div", { class: "flow" }, svg),
    h("div", { class: "legend3" + (rowsL.length > 3 ? " cols2" : "") }, rowsL.map(([cls, t, n]) => h("div", null, h("span", { class: "dot lit " + cls }), t, h("span", { class: "num" }, n)))));
}

// trafficChart draws queries per second (or response times) as an area with
// a glowing line, with readable axes and a readout under the pointer.
// timeTicks: round local times inside (t0, t1), as ms: every 10 minutes of an
// hour, 4 hours of a day, each day of a week, every 5 days of a month. None
// close to the end, where "now" is.
function timeTicks(t0, t1, range) {
  const [unit, n] = { "1h": ["m", 10], "24h": ["h", 4], "7d": ["d", 1], "30d": ["d", 5] }[range] || ["h", 4];
  const d = new Date(t0);
  d.setHours(0, 0, 0, 0); // from the day's start, so the steps fall on round times
  const next = () => unit === "m" ? d.setMinutes(d.getMinutes() + n) : unit === "h" ? d.setHours(d.getHours() + n) : d.setDate(d.getDate() + n);
  const out = [];
  for (let guard = 0; guard < 1000 && d.getTime() < t1 - (t1 - t0) * 0.08; guard++, next()) {
    if (d.getTime() > t0 + (t1 - t0) * 0.02) out.push(d.getTime());
  }
  return out;
}

function trafficChart(ser0, total, range, label, metric) {
  if (ser0.length < 2 || !total) {
    return h("div", { class: "chartempty" },
      s("svg", { viewBox: "0 0 600 120", preserveAspectRatio: "none", "aria-hidden": "true" },
        s("path", { d: "M0 92 C 80 88, 120 60, 200 66 S 330 96, 400 70 S 520 40, 600 52", class: "ghost", "vector-effect": "non-scaling-stroke" })),
      h("div", null, h("strong", null, "Not enough data yet"),
        h("div", { class: "small muted" }, range === "1h" ? "The first points appear after a minute or two of traffic." : "Points here are " + (range === "24h" ? "five minutes" : "an hour") + " apart. Choose 1h to see the first minutes.")));
  }
  const ser = bucket(ser0, 150);
  const lat = metric === "latency";
  const val = (p) => (lat ? p.latency.p50_ms : p.queries / p.secs);
  const raw = Math.max(...ser.map((p) => (lat ? p.latency.p95_ms : val(p))), lat ? 1 : 1);
  // four even steps of a round size
  const mag = 10 ** Math.floor(Math.log10(raw / 4)), stepY = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((m) => m * 4 >= raw * 1.05) || 10 * mag;
  const yMax = stepY * 4;
  const W = 1000, H = 300;
  const x = (i) => (i * W) / (ser.length - 1);
  const y = (v) => H - (v / yMax) * H;
  const pts = ser.map((p, i) => [x(i), y(val(p))]);
  const d = smooth(pts);
  const [gid, grad] = vgrad("var(--area-top)", "var(--area-bottom)");
  const cursor = s("line", { class: "cursor", x1: 0, x2: 0, y1: 0, y2: H, "vector-effect": "non-scaling-stroke", visibility: "hidden" });
  // the x axis: round times, and "now" at the end
  const t0 = Date.parse(ser[0].t), t1 = Date.parse(ser[ser.length - 1].t);
  const ticks = timeTicks(t0, t1, range).map((t) => [t, (t - t0) / (t1 - t0)]);
  // latency: the median, and the band up to the 95th percentile (where
  // the slower answers lie) instead of a second line
  const p95 = lat ? ser.map((p, i) => [x(i), y(Math.max(p.latency.p95_ms, p.latency.p50_ms))]) : null;
  const band = lat ? `${smooth(p95)}L${pts[pts.length - 1].map((v) => v.toFixed(1)).join(",")}${smooth([...pts].reverse()).replace(/^M[^C]*/, "")}Z` : null;
  const svg = s("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img", "aria-label": `${lat ? "Median response time" : "Queries per second"}, ${label}; highest ${lat ? fmt.ms(raw) + " ms" : fmt.rate(raw)}` },
    s("defs", null, grad),
    [0, 1, 2, 3, 4].map((k) => s("line", { class: "grid", x1: 0, x2: W, y1: y(k * stepY), y2: y(k * stepY), "vector-effect": "non-scaling-stroke" })),
    ticks.map(([, f]) => s("line", { class: "vgrid", x1: f * W, x2: f * W, y1: 0, y2: H, "vector-effect": "non-scaling-stroke" })),
    s("path", { class: "area", d: `${d}L${W},${H}L0,${H}Z`, fill: `url(#${gid})` }),
    lat ? s("path", { class: "band", d: band }) : null,
    lat ? s("path", { class: "p95", d: smooth(p95), "vector-effect": "non-scaling-stroke" }) : null,
    s("path", { class: lat ? "p50" : "traffic", d, "vector-effect": "non-scaling-stroke" }),
    cursor);
  const unitOf = (v) => (!v ? "0" : lat ? fmt.ms(v) + " ms" : fmt.rate(v) + " q/s");
  const yaxis = h("div", { class: "yaxis", "aria-hidden": "true" }, [0, 1, 2, 3, 4].map((k) => { const e = h("span", null, unitOf(k * stepY)); e.style.top = (100 - k * 25) + "%"; return e; }));
  const ends = pts[pts.length - 1];
  const endPin = h("span", { class: "pin" });
  endPin.style.left = "100%";
  endPin.style.top = (ends[1] / H) * 100 + "%";
  const hover = h("span", { class: "pin", hidden: true });
  const tip = h("div", { class: "tip", hidden: true });
  const wrap = h("div", { class: "chartwrap" }, svg, endPin, hover, tip);
  const full = range === "7d" || range === "30d" ? "full" : false;
  // (every other label gives way on a narrow screen, counted from "now")
  const xaxis = h("div", { class: "xaxis", "aria-hidden": "true" }, [...ticks, [t1, 1]].map(([t, f], i, all) => {
    const e = h("span", { class: f === 1 ? "last" : (all.length - 1 - i) % 2 ? "alt" : "" }, f === 1 ? "now" : fmt.time(new Date(t).toISOString(), full ? true : false));
    e.style.left = f * 100 + "%";
    return e;
  }));
  const show = (ev) => {
    const r = svg.getBoundingClientRect();
    const f = Math.min(1, Math.max(0, (ev.clientX - r.left) / r.width));
    const i = Math.round(f * (ser.length - 1));
    const p = ser[i];
    cursor.setAttribute("x1", x(i));
    cursor.setAttribute("x2", x(i));
    cursor.setAttribute("visibility", "visible");
    hover.hidden = false;
    hover.style.left = (i / (ser.length - 1)) * 100 + "%";
    hover.style.top = (pts[i][1] / H) * 100 + "%";
    fill(tip, h("div", { class: "mono small" }, fmt.time(p.t, full)),
      h("div", null, h("span", { class: "swatch" }), lat ? " median " : " ", h("strong", { class: "num" }, lat ? fmt.ms(p.latency.p50_ms) + " ms" : fmt.rate(val(p)) + " q/s")),
      lat ? h("div", null, h("span", { class: "swatch band" }), " 95th ", h("strong", { class: "num" }, fmt.ms(p.latency.p95_ms) + " ms")) : h("div", { class: "muted" }, "median " + fmt.ms(p.latency.p50_ms) + " ms"),
      h("div", { class: "muted" }, fmt.int(p.queries) + " queries"));
    tip.hidden = false;
    // beside the cursor (right, or left near the end), never over the point read
    const left = (i / (ser.length - 1)) * r.width, gap = 14;
    tip.style.left = (left + gap + tip.offsetWidth <= r.width ? left + gap : Math.max(0, left - gap - tip.offsetWidth)) + "px";
  };
  svg.addEventListener("pointermove", show);
  svg.addEventListener("pointerdown", show);
  svg.addEventListener("pointerleave", () => { tip.hidden = true; hover.hidden = true; cursor.setAttribute("visibility", "hidden"); });
  return [h("div", { class: "plot" }, yaxis, wrap, xaxis),
    lat ? h("div", { class: "legend" }, h("span", null, h("span", { class: "swatch" }), "median"), h("span", null, h("span", { class: "swatch band" }), "up to the 95th percentile")) : null];
}

// ---------- upstreams and lookup ----------

function upstreamsPage(main) {
  const body = h("div", { style: { display: "flex", flexDirection: "column", gap: "18px" } }, h("p", { class: "muted" }, "Loading…"));
  main.append(pageHead("Upstreams", "Status"), body);
  const load = async () => {
    try {
      const [{ upstreams }, st] = await Promise.all([api("GET", "/upstreams"), api("GET", "/status")]);
      state.status = st;
      noteLatency(upstreams);
      const rec = st.recursion && st.recursion.enabled ? st.recursion : null;
      if (!upstreams.length) {
        fill(body, noUpstreams(rec, st.features || {}));
        return;
      }
      const q = sum(upstreams.map((u) => u.queries)), errs = sum(upstreams.map((u) => u.errors));
      // healthy: answered when asked; one not asked yet is not counted as either
      const healthyN = upstreams.filter((u) => u.healthy && upAsked(u)).length;
      const failingN = upstreams.filter((u) => !u.healthy).length, unaskedN = upstreams.filter((u) => !upAsked(u)).length;
      // with recursion every upstream is a fallback: average those instead
      const primaries = upstreams.some((u) => u.role === "primary");
      const lats = upstreams.filter((u) => u.healthy && (u.role === "primary" || !primaries) && u.latency_ms).map((u) => u.latency_ms);
      const tile = (color, ic, label, value, unit, note) => kpiCard(color, ic, label, value, unit, null, note, null, true);
      fill(body, upMode(rec),
        h("div", { class: "dash" },
        tile("var(--c3)", "shieldcheck", "Healthy", `${healthyN}/${upstreams.length}`, null, failingN ? "some failing" : unaskedN ? `${unaskedN} not asked yet` : "none failing"),
        tile("var(--c1)", "bolt", primaries ? "Primary latency" : "Fallback latency", lats.length ? fmt.ms(sum(lats) / lats.length) : "–", lats.length ? "ms" : null, "average, smoothed"),
        tile("var(--c2)", "layers", "Success rate", q ? fmt.pct(1 - errs / q) : "–", null, `${fmt.int(errs)} errors`),
        tile("var(--c1)", "bars", "Queries sent", fmt.short(q), null, "since start")),
        h("section", { class: "card" }, h("div", { class: "tablewrap" }, h("table", { class: "stack" },
        h("thead", null, h("tr", null, ["State", "Upstream", "Role", "Trend", "Latency", "Queries", "Errors", "Last error"].map((t, i) => h("th", { scope: "col", class: i >= 4 && i <= 6 ? "r" : i === 7 ? "gap" : "" }, t)))),
        h("tbody", null, upstreams.map((u) => h("tr", null,
          h("td", { "data-label": "State" }, (() => { const st = upState(u, upstreams); return h("span", { class: "state " + st.cls }, h("span", { class: "dot " + st.cls }), st.label); })()),
          h("td", { class: "mono head" }, u.address), h("td", { class: "muted", "data-label": "Role" }, u.role),
          h("td", { "data-label": "Trend", title: "Latency while this page is open" }, miniTrend((state.upHist || {})[u.address] || [])),
          h("td", { class: "r num", "data-label": "Latency" }, u.latency_ms ? fmt.ms(u.latency_ms) + " ms" : "–"),
          h("td", { class: "r num", "data-label": "Queries" }, fmt.int(u.queries)),
          h("td", { class: "r num", "data-label": "Errors" }, fmt.int(u.errors) + (u.queries ? ` · ${successRate(u)} ok` : "")),
          h("td", { class: "muted gap", "data-label": "Last error" }, u.last_error ? fmt.ago(u.last_error) : "never"))))))),
        h("p", { class: "small muted" }, "Latency is smoothed over recent responses; failures are not included. Not asked yet: no query has been sent to it since DNSNova started, so its state is not known. Idle: the last query failed over five minutes ago and none has been sent since. Slow: over 500 ms, or three times slower than the other primaries and over 50 ms. Standby: a secondary upstream resolver, used only when every primary fails. Configure them in ", h("a", { href: "#/settings/dns?focus=upstream.primary" }, "DNS & upstreams"), "; send each the same query in ", h("a", { href: "#/tools/lookup" }, "Compare upstreams"), "."));
    } catch (e) { if (e.status !== 401) fill(body, errorBox(e)); }
  };
  load();
  pageTimer(load, 15000);
}

// upMode says how queries are resolved, and when the upstream resolvers
// listed below are used.
function upMode(rec) {
  const [mode, text] = !rec ? ["Forwarding", "Primary upstream resolvers are queried in parallel; secondary ones only when every primary fails."]
    : rec.fallback ? ["Recursive resolution with upstream fallback", "These upstream resolvers are queried only when a domain\u2019s authoritative name servers cannot be reached, never after a DNSSEC validation failure."]
      : ["Recursive resolution", "Fallback is off, so these upstream resolvers are never queried."];
  return h("p", { class: "notice small", style: { margin: 0 } }, h("strong", null, "Mode: " + mode + ". "), text);
}

// noUpstreams: the Upstreams page with none configured: how queries are
// resolved instead, and the next step.
function noUpstreams(rec, f) {
  const go = (href, text, primary) => h("a", { class: "btn" + (primary ? " primary" : ""), href }, text);
  if (rec) {
    return h("section", { class: "card" }, h("h2", null, "Recursive resolution, no upstream resolvers"),
      h("p", { style: { margin: 0 } }, "Queries not answered from the cache or local records are resolved directly from the root and authoritative name servers. ",
        f.local_forward ? `Only names under the ${f.local_forward === 1 ? "forward zone go" : f.local_forward + " forward zones go"} to other servers: the ones set for ${f.local_forward === 1 ? "it" : "them"}.` : "No other resolver receives any query."),
      h("p", { class: "small muted", style: { margin: 0 } }, f.fallback
        ? "Fallback to upstream resolvers is on, but none is configured: a query whose authoritative name servers cannot be reached fails instead of being forwarded. On networks that intercept DNS, use another DNSNova instance as the upstream resolver."
        : "To forward queries whose authoritative name servers cannot be reached instead of failing them, turn on fallback and add upstream resolvers."),
      h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap" } },
        f.fallback ? go("#/settings/dns?focus=upstream.primary", "Add fallback upstream resolvers") : go("#/settings/dns?focus=recursion.fallback", "Configure fallback"),
        go("#/dnssec", "DNSSEC"), go("#/tools/trace", "Trace a lookup")));
  }
  return h("section", { class: "card" }, h("h2", null, "No upstream resolver configured"),
    h("p", { style: { margin: 0 } }, "Queries are either forwarded to upstream resolvers or resolved directly from the root and authoritative name servers (recursive resolution). Until one is configured, queries cannot be resolved."),
    h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap" } },
      go("#/settings/dns?focus=recursion.enabled", "Enable recursion", true), go("#/settings/dns?focus=upstream.primary", "Add upstream resolvers")));
}

// ---------- trace and DNSSEC ----------

// hashParams reads ?name=…&type=… after the route.
function hashParams() {
  const q = location.hash.split("?")[1] || "";
  return Object.fromEntries(new URLSearchParams(q));
}

const SEC_STATE = { secure: ["ok", "Secure"], insecure: ["idle", "Insecure"], bogus: ["err", "Bogus"], unchecked: ["idle", "Not validated"], exempt: ["warn", "Exempt (NTA)"] };
// a domain under a negative trust anchor is signed, just not checked
const secOf = (sec, why) => sec === "insecure" && /negative trust anchor/.test(why || "") ? "exempt" : sec;
const secPill = (sec) => { const [cls, label] = SEC_STATE[sec] || ["idle", sec]; return h("span", { class: "state " + cls }, h("span", { class: "dot " + cls }), label); };

function tracePage(main) {
  const p = hashParams();
  const name = h("input", { type: "text", class: "mono", value: p.name || "example.com", "aria-label": "Domain name", spellcheck: "false" });
  name.style.maxWidth = "none";
  const type = h("select", { "aria-label": "Record type" }, ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "HTTPS", "CAA", "SOA", "DS", "DNSKEY", "PTR"].map((t) => h("option", { selected: (p.type || "A") === t }, t)));
  type.style.maxWidth = "120px";
  const subnet = h("input", { type: "text", class: "mono", value: p.subnet || "", placeholder: "e.g. 219.141.140.0/24", "aria-label": "As seen from network (optional)", spellcheck: "false" });
  subnet.style.maxWidth = "220px";
  // private locality: ask every zone below the top-level domains through one exit
  const exits = (state.locality && state.locality.enabled ? state.locality.exits : []).map((e) => e.name);
  const exit = h("select", { "aria-label": "Through an exit (optional)" }, h("option", { value: "" }, "This server"), exits.map((n) => h("option", { value: n, selected: p.exit === n }, n)));
  // the exits as they are now (private locality may have been turned on or
  // off since the dashboard was opened)
  api("GET", "/locality").then((l) => {
    state.locality = l;
    const now = (l && l.enabled ? l.exits : []).map((e) => e.name), sel = exit.value || p.exit || "";
    fill(exit, h("option", { value: "" }, "This server"), now.map((n) => h("option", { value: n, selected: sel === n }, n)));
  }).catch(() => {});
  exit.style.maxWidth = "220px";
  const out = h("div", { style: { display: "flex", flexDirection: "column", gap: "18px" } });
  const btn = h("button", { type: "submit", class: "btn primary" }, "Trace");
  const run = async () => {
    btn.disabled = true;
    fill(out, h("p", { class: "muted" }, "Asking the name servers… this can take a few seconds."));
    try {
      const r = await api("POST", "/tools/trace", { name: name.value, type: type.value, subnet: subnet.value, exit: exit.value });
      fill(out, traceView(r));
    } catch (e) { fill(out, errorBox(e)); }
    btn.disabled = false;
  };
  main.append(pageHead("Trace a lookup", "Tools"),
    h("section", { class: "card" },
      h("p", { class: "muted", style: { margin: 0 } }, "Resolves the name from scratch, without the cache, and shows every step: which server was asked, what it answered, and the DNSSEC check of each zone. Use it to see why a name fails."),
      h("form", { class: "row", style: { alignItems: "center" }, onsubmit: (ev) => { ev.preventDefault(); run(); } },
        h("div", { style: { flex: "1 1 260px" } }, name), type, btn),
      h("details", { class: "adv", open: !!p.subnet }, h("summary", null, "As seen from another network"),
        h("label", { class: "small", style: { display: "grid", gap: "6px", marginTop: "8px" } },
          "Client network sent to name servers (EDNS Client Subnet), to see what they answer for it. An address stands for its /24 or /56.", subnet)),
      exits.length ? h("details", { class: "adv", open: !!p.exit }, h("summary", null, "Through an exit"),
        h("label", { class: "small", style: { display: "grid", gap: "6px", marginTop: "8px" } },
          "Every zone below the top-level domains is asked through this exit, to see what name servers answer there (private locality). Nothing it learns goes into the cache.", exit)) : null),
    out);
  if (p.name) run(); else name.focus();
}

function traceView(r) {
  const ok = !r.error && r.rcode !== "SERVFAIL";
  const summary = h("section", { class: "card" },
    h("h2", null, h("span", { class: "mono" }, r.name), " ", h("span", { class: "muted small" }, r.type)),
    h("dl", { class: "kvs" },
      h("div", null, h("dt", null, "Result"), h("dd", { class: ok ? "ok" : "err" }, r.rcode + (r.error ? " · " + r.error : ""))),
      h("div", null, h("dt", null, "DNSSEC"), h("dd", null, secPill(secOf(r.dnssec, r.why)), r.ede ? h("span", { class: "muted small" }, " " + r.ede) : null)),
      r.why ? h("div", null, h("dt", null, "Why"), h("dd", { class: "small", style: { whiteSpace: "normal" } }, r.why)) : null,
      h("div", null, h("dt", null, r.dnssec === "bogus" ? "Answer (refused: clients get SERVFAIL)" : "Answer"), h("dd", { class: "mono small", style: { whiteSpace: "normal" } }, (r.answers || []).length ? r.answers.map((a) => h("div", null, a)) : "none")),
      r.subnet ? h("div", null, h("dt", null, "As seen from"), h("dd", { class: "mono" }, r.subnet)) : null,
      r.exit ? h("div", null, h("dt", null, "Resolved through exit"), h("dd", { class: "mono" }, r.exit)) : null,
      h("div", null, h("dt", null, "Work"), h("dd", null, `${fmt.int(r.queries)} queries · ${fmt.ms(r.ms)} ms`))));
  const kindLabel = { query: "Asked", cname: "Alias", keys: "Keys", validate: "Checked" };
  // private locality: the answers depend on where they were asked from
  const serves = Object.fromEntries(((state.locality && state.locality.exits) || []).map((e) => [e.name, (e.serves || []).join(", ")]));
  const views = (r.views || []).length ? h("section", { class: "card" }, h("h2", null, "Answers by where they were asked from"),
    h("p", { class: "small muted", style: { marginTop: 0 } }, "Responses for this name depend on where the query comes from. Each client gets the response from its own exit; all others get this server's. The response above is this server's."),
    h("div", { class: "tablewrap" }, h("table", { class: "stack" },
      h("thead", null, h("tr", null, ["Asked from", "Clients", "Answer"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", null, r.views.map((v) => h("tr", null,
        h("td", { class: "mono head" }, v.via === "server" ? "this server" : v.via),
        h("td", { class: "small muted", "data-label": "Clients" }, v.via === "server" ? "all others" : serves[v.via] || ""),
        h("td", { class: "mono small wrapany", "data-label": "Answer", style: { whiteSpace: "normal" } }, v.error ? h("span", { class: "err" }, v.error) : (v.answers || []).length ? v.answers.map((a) => h("div", null, a)) : (v.rcode || "")))))))) : null;
  const via = (r.steps || []).some((s) => s.via);
  const rows = (r.steps || []).map((s) => h("tr", null,
    h("td", { class: "r num muted", "data-label": "At" }, fmt.ms(s.ms) + " ms"),
    h("td", { "data-label": "Step", style: { paddingLeft: 12 + 18 * s.depth + "px" } }, h("strong", null, kindLabel[s.kind] || s.kind),
      s.zone ? h("span", { class: "muted small" }, " " + s.zone) : null),
    h("td", { class: "mono small", "data-label": "Server" }, s.server || "", via && s.via ? h("div", { class: "muted" }, "via " + (s.via === "server" ? "this server" : s.via)) : null),
    h("td", { class: "mono small wrapany", "data-label": "Question" }, s.name ? `${s.name} ${s.type || ""}` : ""),
    h("td", { "data-label": "Outcome", style: { whiteSpace: "normal" } }, s.dnssec ? [secPill(secOf(s.dnssec, s.why)), " "] : null, s.result,
      s.why ? h("div", { class: "small muted" }, s.why) : null),
    h("td", { class: "r num", "data-label": "Time" }, s.rtt_ms ? fmt.ms(s.rtt_ms) + " ms" : "")));
  return [summary, views,
    h("section", { class: "card" }, h("h2", null, "Steps"),
      h("div", { class: "tablewrap" }, h("table", { class: "stack" },
        h("thead", null, h("tr", null, ["At", "Step", "Server", "Question", "Outcome", "Time"].map((t, i) => h("th", { scope: "col", class: i === 0 || i === 5 ? "r" : "" }, t)))),
        h("tbody", null, rows))),
      r.truncated ? h("p", { class: "small muted" }, "Only the first steps are shown.") : null,
      h("p", { class: "small muted" }, "Indented steps were needed on the way: name server addresses, and each zone's DS and DNSKEY records. A zone's keys are trusted when they match the DS record signed by its parent; a failed check stops there."))];
}

// setList changes one list setting through the normal path (preview, history).
async function setList(key, fn) {
  const cfg = await api("GET", "/config");
  const cur = (cfg.settings.find((x) => x.key === key) || {}).value || [];
  await api("PATCH", "/config", { hash: cfg.hash, set: { [key]: fn(cur) } });
}

// ntaGuess suggests the domain to exempt: the failing name's last two
// labels (three under a short second level such as co.uk).
function ntaGuess(name) {
  const l = name.replace(/\.$/, "").split(".");
  const keep = l.length >= 3 && l[l.length - 2].length <= 3 && l[l.length - 1].length === 2 ? 3 : 2;
  return l.slice(-keep).join(".");
}

// ---------- private locality ----------

// exitKind says how an exit's queries leave: from its host (tunnel), or
// from here with its network (hint), and how often name servers used it.
function exitKind(e) {
  if (!e.subnet) return h("div", { class: "small muted" }, "Tunnel");
  const used = e.subnet_answers ? ` \u00b7 honored in ${fmt.pct(e.subnet_used / e.subnet_answers)}` : "";
  return h("div", { class: "small muted", title: "Hint exit: queries leave from here with this network as EDNS Client Subnet. Honored: the share of responses whose name server said it used the network." },
    "Hint ", h("span", { class: "mono" }, e.subnet), used);
}

// localityPage shows the exits, the zones whose answers vary by where they
// are queried from, and the site placement report (counts by country, in memory).
function localityPage(main) {
  const body = h("div", { style: { display: "flex", flexDirection: "column", gap: "18px" } }, h("p", { class: "muted" }, "Loading…"));
  main.append(pageHead("Private locality", "Status"), body);
  const load = async () => {
    try {
      const [l, st] = await Promise.all([api("GET", "/locality"), api("GET", "/status")]);
      state.locality = l;
      state.status = st;
      if (!l.enabled) {
        fill(body, ...localityOff(st.features || {}));
        return;
      }
      const ls = l.status || {};
      const up = l.exits.filter((e) => e.up).length;
      const total = l.report.reduce((a, x) => a + x.queries, 0);
      const tile = (color, ic, label, value, note) => kpiCard(color, ic, label, value, null, null, note, null, true);
      fill(body,
        h("div", { class: "dash" },
          tile(up === l.exits.length ? "var(--c3)" : "var(--c2)", "network", "Exits responding", `${up}/${l.exits.length}`, up === l.exits.length ? "all exits in service" : "affected clients get this server's responses"),
          tile("var(--c1)", "layers", "Location-dependent zones", fmt.int(l.zones.length), "responses vary by query origin"),
          tile("var(--c1)", "bars", "Fan-out lookups", fmt.short(ls.forks), ls.forks_limited ? `${fmt.short(ls.forks_limited)} over the limit, resolved from here only` : "location-dependent names, since start"),
          tile("var(--c2)", "shieldcheck", "Local fallback responses", fmt.short(l.exits.reduce((a, e) => a + e.fallbacks, 0)), "exit timed out or unavailable")),
        h("section", { class: "card" }, h("h2", null, "Exits"),
          h("div", { class: "tablewrap" }, h("table", { class: "stack" },
            h("thead", null, h("tr", null, ["State", "Exit", "Clients", "Round-trip time", "Queries", "Timeouts", "Local fallback", "Last response"].map((t, i) => h("th", { scope: "col", class: i >= 3 && i <= 6 ? "r" : "" }, t)))),
            h("tbody", null, l.exits.map((e) => h("tr", null,
              h("td", { "data-label": "State" }, h("span", { class: "state " + (e.up ? "ok" : "err") }, h("span", { class: "dot " + (e.up ? "ok" : "err") }), e.up ? "Answering" : "Not answering")),
              h("td", { class: "head" }, h("div", { class: "exitname" }, h("div", { class: "mono" }, e.name), exitKind(e))),
              h("td", { class: "small", "data-label": "Clients" }, (e.serves || []).join(", ")),
              h("td", { class: "r num", "data-label": "Round-trip time" }, e.rtt_ms ? fmt.ms(e.rtt_ms) + " ms" : "–"),
              h("td", { class: "r num", "data-label": "Queries" }, fmt.int(e.queries)),
              h("td", { class: "r num", "data-label": "Timeouts" }, fmt.int(e.timeouts)),
              h("td", { class: "r num", "data-label": "Local fallback" }, fmt.int(e.fallbacks)),
              h("td", { class: "muted", "data-label": "Last response" }, fmt.ago(e.last_ok))))))),
          h("p", { class: "small muted" }, "Only queries for location-dependent zones are sent through an exit. A tunnel exit sends them from its own host; a hint exit sends them from here with its configured network as EDNS Client Subnet: one network per location, the same for every client and every query, never a client\u2019s own. The root, top-level domains, and DNSSEC keys are always queried from here, without a subnet. An exit that stops responding is taken out of service for a while, and its clients get this server's responses meanwhile.")),
        h("section", { class: "card" }, h("h2", null, "Site placement report"),
          l.countries ? h("p", { class: "small muted", style: { marginTop: 0 } }, `Country table: ${fmt.int(l.countries.blocks)} address blocks from the registries, updated ${fmt.ago(l.countries.updated)}` + (l.countries.error ? ` · last update failed: ${l.countries.error}` : "")) : null,
          total ? h("div", { class: "tablewrap" }, h("table", { class: "stack" },
            h("thead", null, h("tr", null, ["Country", "Share of queries", "Location-dependent", "Possibly served from far away"].map((t, i) => h("th", { scope: "col", class: i ? "r" : "" }, t)))),
            h("tbody", null, l.report.slice(0, 30).map((x) => h("tr", null,
              h("td", { class: "mono head" }, x.country === "--" ? "not known" : x.country),
              h("td", { class: "r num", "data-label": "Share of queries" }, fmt.pct(x.queries / total)),
              h("td", { class: "r num", "data-label": "For names that vary" }, x.queries ? fmt.pct(x.varying / x.queries) : "–"),
              h("td", { class: "r num", "data-label": "Possibly served from far away" }, fmt.pct(x.varying / total))))))) : h("p", { class: "muted" }, "No queries counted yet."),
          h("p", { class: "small muted" }, "Counts only, in memory since start: no names and no addresses. The last column is the share of all queries from that country for names whose answers depend on where they are asked from: where an exit would help most. \"Not known\": private networks and addresses no exit serves by country.")),
        h("section", { class: "card" }, h("h2", null, "Location-dependent zones"),
          l.zones.length ? h("p", { class: "mono small", style: { whiteSpace: "normal", margin: 0 } }, l.zones.join("  ")) : h("p", { class: "muted", style: { margin: 0 } }, "None detected yet: zones are compared, from here and through an exit, as they are queried."),
          h("p", { class: "small muted" }, "Learned by sending the same query from here and through an exit: a zone whose addresses share no /24 three times in a row is location-dependent. Rechecked as it is used.")));
    } catch (e) { if (e.status !== 401) fill(body, errorBox(e)); }
  };
  load();
  pageTimer(load, 15000);
}

// localityOff: the Private locality page while it is off: what it does,
// next to the other two ways, and the next step from where this server is.
function localityOff(f) {
  const docs = PROJECT + "/blob/main/docs/private-locality.md";
  const n = f.locality_exits || 0;
  const exits = `${n} exit${n === 1 ? " is" : "s are"} set in the configuration file`;
  const next = n && f.recursion
    ? [h("p", { style: { margin: 0 } }, exits, ". Ready to enable."), h("div", { class: "row" }, h("a", { class: "btn primary", href: "#/settings/dns?focus=locality.enabled" }, "Enable private locality"))]
    : n
      ? [h("p", { style: { margin: 0 } }, exits, ". Requires recursive resolution: queries go to authoritative name servers, from here and through the exits."), h("div", { class: "row" }, h("a", { class: "btn primary", href: "#/settings/dns?focus=recursion.enabled" }, "Enable recursion"))]
      : [h("p", { style: { margin: 0 } }, "Set up one or more exits and list them under [locality] in the host configuration file: a tunnel exit is a lightweight relay near your clients; a hint exit needs no host, only a network that represents their location. Then enable it under DNS & upstreams \u203a Answer location.", f.recursion ? "" : " Also requires recursive resolution."),
        h("div", { class: "row" }, h("a", { class: "btn primary", href: docs, target: "_blank", rel: "noopener noreferrer" }, "Exit deployment guide"), h("a", { class: "btn", href: "#/settings/admin?focus=file" }, "Edit the configuration file"))];
  const rows = [
    ["Responses fit", "this server\u2019s location", "each client\u2019s network (or one configured network)", "each client\u2019s location"],
    ["Sent about clients", "nothing", "each client\u2019s network (or one fixed network)", "nothing (hint exits: one fixed network per location)"],
    ["Distant clients", "served from near this server", "served from near them (or near that network)", "served from near them"],
    ["Requires", "nothing", "nothing (without recursion: upstream resolvers that support it)", "exits and recursive resolution"],
  ];
  return [
    h("section", { class: "card" }, h("h2", null, "Private locality is off"),
      h("p", { style: { margin: 0 } }, "CDNs serve each client from the copy nearest to where the query comes from. Resolved from here, distant clients are directed to copies near this server, not near them: slower video, downloads, and pages."),
      h("p", { style: { margin: 0 } }, "Private locality also resolves location-dependent names as seen from the clients\u2019 locations, through exits, and gives each client the response for its own location. Unlike EDNS Client Subnet with each client\u2019s own network, nothing about clients is sent: not their addresses, not their networks. The root, top-level domains, and DNSSEC keys are always queried from here."),
      f.ecs || f.ecs_clients ? h("p", { class: "notice small", style: { margin: 0 } }, "EDNS Client Subnet is in use (", f.ecs_clients ? "each client\u2019s own network" : h("span", { class: "mono" }, f.ecs), "). The two are mutually exclusive; choose under ", h("a", { href: "#/settings/dns?focus=locality.enabled" }, "DNS & upstreams \u203a Answer location"), ".") : null,
      ...next),
    h("section", { class: "card" }, h("h2", null, "Answer location modes"),
      h("div", { class: "tablewrap" }, h("table", { class: "stack" },
        h("thead", null, h("tr", null, ["", "This server (default)", "EDNS Client Subnet", "Private locality"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", null, rows.map(([k, a, b, c]) => h("tr", null, h("td", { class: "head" }, h("strong", null, k)),
          h("td", { "data-label": "This server" }, a), h("td", { "data-label": "EDNS Client Subnet" }, b), h("td", { "data-label": "Private locality" }, c)))))),
      h("p", { class: "small muted", style: { margin: 0 } }, "Configured under ", h("a", { href: "#/settings/dns?focus=locality.enabled" }, "DNS & upstreams \u203a Answer location"), ". ", h("a", { href: docs, target: "_blank", rel: "noopener noreferrer" }, "Private locality design"), ".")),
  ];
}

function dnssecPage(main) {
  const body = h("div", { style: { display: "flex", flexDirection: "column", gap: "18px" } }, h("p", { class: "muted" }, "Loading…"));
  main.append(pageHead("DNSSEC", "Status"), body);
  const load = async () => {
    try {
      const d = await api("GET", "/dnssec");
      state.dnssec = d;
      if (!d.recursion) {
        fill(body, h("section", { class: "card" }, h("h2", null, "DNSSEC validation is delegated to upstream resolvers"),
          h("p", { style: { margin: 0 } }, "In forwarding mode, DNSSEC validation depends on the upstream resolvers. With recursive resolution, DNSNova validates every signed response itself: forged or tampered responses are refused, and this page lists each validation failure with its reason and a trace."),
          h("p", { class: "small muted", style: { margin: 0 } }, "Domains with broken DNSSEC can be exempted here as negative trust anchors until their operators fix them."),
          h("div", null, h("a", { class: "btn primary", href: "#/settings/dns?focus=recursion.enabled" }, "Enable recursion"))));
        return;
      }
      const total = d.secure + d.insecure + d.bogus;
      const share = (n) => total ? fmt.pct(n / total) : "–";
      const tile = (color, ic, label, value, note) => kpiCard(color, ic, label, value, null, null, note, null, true);
      const editor = (f, row) => {
        const input = h("input", { type: "text", class: "mono", value: ntaGuess(f.name), "aria-label": "Domain to stop validating" });
        input.style.maxWidth = "220px";
        const save = h("button", { type: "button", class: "btn small primary", onclick: async () => {
          save.disabled = true;
          try {
            const dom = input.value.trim().replace(/\.$/, "").toLowerCase();
            await setList("recursion.negative_trust_anchors", (cur) => cur.includes(dom) ? cur : [...cur, dom]);
            toast(`${dom}: no longer validated`);
            load();
          } catch (e) { toast(e.message, "err"); save.disabled = false; }
        } }, "Stop validating");
        fill(row, h("td", { colspan: 6 }, h("div", { class: "row", style: { alignItems: "center", gap: "8px" } },
          h("span", { class: "small" }, "Stop validating this domain and everything under it:"), input, save,
          h("button", { type: "button", class: "btn small", onclick: () => load() }, "Cancel")),
          h("p", { class: "small muted", style: { margin: "6px 0 0" } }, "Only when the domain's own DNSSEC is broken and its owner is fixing it: its answers then reach clients unchecked, so a forged one would too. Remove it once the domain validates again.")));
      };
      fill(body,
        h("div", { class: "dash" },
          tile("var(--c3)", "shieldcheck", "Secure", share(d.secure), `${fmt.int(d.secure)} answers signed and checked`),
          tile("var(--c1)", "layers", "Insecure", share(d.insecure), `${fmt.int(d.insecure)} responses from unsigned zones`),
          tile("var(--c4)", "alert", "Failed", share(d.bogus), `${fmt.int(d.bogus)} answers refused`),
          tile("var(--c2)", "file", "Exempt domains", String(d.negative_trust_anchors.length), "not validated, on purpose")),
        d.enabled ? null : h("p", { class: "notice warn" }, "DNSSEC checking is off: answers are not checked, so forged ones can get through. Turn it on in ", h("a", { href: "#/settings/dns?focus=recursion.dnssec" }, "DNS & upstreams"), "."),
        h("section", { class: "card" },
          h("div", { class: "row", style: { alignItems: "center", justifyContent: "space-between" } }, h("h2", { style: { margin: 0 } }, "Names that failed"),
            d.failures.length ? h("button", { type: "button", class: "btn small", onclick: async () => { await api("DELETE", "/dnssec/failures"); load(); } }, "Clear list") : null),
          d.failures.length ? h("div", { class: "tablewrap" }, h("table", { class: "stack" },
            h("thead", null, h("tr", null, ["Name", "Reason", "Refused", "Last", "", ""].map((t, i) => h("th", { scope: "col", class: i === 2 ? "r" : "" }, t)))),
            h("tbody", null, d.failures.map((f) => {
              const row = h("tr", null,
                h("td", { class: "mono head" }, f.name, h("span", { class: "muted small" }, " " + f.type)),
                h("td", { "data-label": "Reason", style: { whiteSpace: "normal" } }, h("strong", { class: "err" }, f.ede), h("div", { class: "small muted" }, f.why)),
                h("td", { class: "r num", "data-label": "Refused" }, fmt.int(f.count) + "×"),
                h("td", { class: "muted", "data-label": "Last" }, fmt.ago(f.last)),
                h("td", null, h("a", { class: "btn small", href: `#/tools/trace?name=${encodeURIComponent(f.name)}&type=${encodeURIComponent(f.type)}` }, "Trace")),
                h("td", null, h("button", { type: "button", class: "btn small", onclick: () => editor(f, row) }, "Stop validating…")));
              return row;
            })))) : h("p", { class: "muted", style: { margin: 0 } }, "None since the server started (or since the list was cleared)."),
          h("p", { class: "small muted" }, "Names whose answers failed the DNSSEC check (clients got SERVFAIL). Usually the owner broke it: expired signatures, a failed key rollover. Several unrelated domains at once can mean answers are tampered with on the way. No client addresses are kept.")),
        h("section", { class: "card" }, h("h2", null, "Domains not validated"),
          d.negative_trust_anchors.length ? h("div", { class: "tablewrap" }, h("table", null, h("tbody", null, d.negative_trust_anchors.map((n) => h("tr", null,
            h("td", { class: "mono wrapany" }, n),
            h("td", { class: "r" }, h("button", { type: "button", class: "btn small", onclick: async () => {
              try { await setList("recursion.negative_trust_anchors", (cur) => cur.filter((x) => x !== n)); toast(`${n}: validated again`); load(); } catch (e) { toast(e.message, "err"); }
            } }, "Validate again")))))))
            : h("p", { class: "muted", style: { margin: 0 } }, d.enabled ? "No DNSSEC exceptions configured: every signed domain is validated." : "No DNSSEC exceptions configured. DNSSEC validation is off."),
          h("p", { class: "small muted" }, "Negative trust anchors (RFC 7646): domains whose answers are passed on without the DNSSEC check. They are kept in recursion.negative_trust_anchors, with the other settings and their history.")));
    } catch (e) { if (e.status !== 401) fill(body, errorBox(e)); }
  };
  load();
  pageTimer(() => { if (!body.querySelector("input")) load(); }, 15000);
}

// ---------- nodes (cluster) ----------

const PROTO_LABEL = { udp: "UDP", tcp: "TCP", dot: "DoT", doh: "DoH", doq: "DoQ" };

// anycastCell: the announcement, and the protocols failing their check
// while the route stays announced (degraded).
function anycastCell(any, failing) {
  const pill = ([cls, label]) => h("span", { class: "state " + cls }, h("span", { class: "dot " + cls }), label);
  if (any === "announced" && failing.length) {
    return [pill(["warn", "Degraded"]), h("span", { class: "small warn" }, " \u00b7 " + failing.map((p) => PROTO_LABEL[p] || p).join(", ") + " not answering")];
  }
  return any === "announced" ? pill(["ok", "Announced"]) : any === "withdrawn" ? pill(["warn", "Withdrawn"]) : pill(["idle", "Off"]);
}

function nodesPage(main) {
  const body = h("div", { style: { display: "flex", flexDirection: "column", gap: "18px" } }, h("p", { class: "muted" }, "Loading…"));
  main.append(pageHead("Nodes", "Status"), body);
  const stateOf = (n) => !n.online ? ["err", "Offline"] : n.status === "ok" ? ["ok", "Healthy"] : n.status === "setup" ? ["idle", "Setup pending"] : ["err", "Unhealthy"];
  const pill = ([cls, label]) => h("span", { class: "state " + cls }, h("span", { class: "dot " + cls }), label);
  const certCell = (t) => {
    if (!t) return h("span", { class: "muted" }, "–");
    const days = Math.floor((new Date(t).getTime() - Date.now()) / 86400000);
    return h("span", { class: days < 14 ? "warn" : "" }, days < 0 ? "expired" : `${days} days`);
  };
  const load = async () => {
    try {
      const [c, st] = await Promise.all([api("GET", "/cluster"), api("GET", "/status")]);
      state.cluster = c;
      state.status = st;
      // this node's anycast announcement, shown whatever its role, with the
      // check of every protocol it listens on
      const any = (st.features || {}).anycast || "";
      const checks = st.anycast_checks;
      const anyPill = anycastCell(any, ((checks && checks.protocols) || []).filter((p) => !p.ok).map((p) => p.protocol));
      const checkRow = checks ? h("div", null, h("dt", null, "Protocol checks"), h("dd", null,
        checks.protocols.map((p, i) => [i ? " \u00b7 " : "", h("span", { class: p.ok ? "" : "err", title: (p.ok ? "Answering since " : "Not answering since ") + fmt.time(p.since, "full") }, h("span", { class: "dot lit " + (p.ok ? "ok" : "err"), style: { marginRight: "5px" } }), PROTO_LABEL[p.protocol] || p.protocol)]),
        h("span", { class: "muted small" }, ` \u00b7 checked ${fmt.ago(checks.checked)}, every ${checks.every} seconds`))) : null;
      if (!c.role) {
        const docs = PROJECT + "/blob/main/docs/cluster.md";
        fill(body, h("section", { class: "card" }, h("h2", null, "Standalone node"),
          h("dl", { class: "kvs" }, h("div", null, h("dt", null, "Anycast"), h("dd", null, anyPill)), checkRow),
          h("p", { style: { margin: 0 } }, "In a cluster, configuration changes made on the primary reach every follower within seconds, and this page shows each node\u2019s health, configuration version, software version, certificate, and anycast announcement. The primary can send every node\u2019s alerts, and with anycast a node that stops resolving withdraws its route automatically."),
          h("p", { class: "small muted", style: { margin: 0 } }, "A node\u2019s role is set in its own host configuration file ([cluster]), together with its node-specific listeners."),
          h("div", { class: "row" }, h("a", { class: "btn primary", href: docs, target: "_blank", rel: "noopener noreferrer" }, "Cluster deployment guide"), h("a", { class: "btn", href: "#/settings/admin?focus=file" }, "Edit the configuration file"))));
        return;
      }
      if (c.role === "follower") {
        const ok = !c.sync_error, synced = !!c.last_sync;
        fill(body, h("section", { class: "card" },
          h("h2", null, c.name, c.region ? h("span", { class: "muted small" }, " · " + c.region) : null),
          h("dl", { class: "kvs" },
            h("div", null, h("dt", null, "Follows"), h("dd", { class: "mono" }, (c.primary_name ? c.primary_name + " · " : "") + c.primary)),
            h("div", null, h("dt", null, "Last sync"), h("dd", null, !ok ? [pill(["err", "Sync failed"]), " ", synced ? "last synced " + fmt.ago(c.last_sync) : "never synced"]
              : synced ? [pill(["ok", "Synced"]), " ", fmt.ago(c.last_sync)] : pill(["idle", "Waiting for first sync"]))),
            h("div", null, h("dt", null, "Settings version"), h("dd", { class: "mono" }, c.config_hash ? c.config_hash.slice(0, 12) : "–")),
            h("div", null, h("dt", null, "Set on this node"), h("dd", { class: "mono small" }, (c.overrides || []).join(", ") || "nothing")),
            h("div", null, h("dt", null, "Anycast"), h("dd", null, anyPill)), checkRow),
          ok ? null : h("p", { class: "notice warn small" }, h("span", { class: "mono" }, c.sync_error), " This node keeps serving with the last configuration it applied.")));
        return;
      }
      const nodes = c.nodes || [];
      const online = nodes.filter((n) => n.online).length, insync = nodes.filter((n) => n.in_sync).length;
      const versions = [...new Set(nodes.map((n) => n.version))];
      const tile = (color, ic, label, value, note) => kpiCard(color, ic, label, value, null, null, note, null, true);
      fill(body, h("div", { class: "dash" },
        tile("var(--c3)", "network", "Online", `${online}/${nodes.length}`, online === nodes.length ? "all nodes reporting" : "some nodes not reporting"),
        tile("var(--c1)", "file", "Configuration in sync", `${insync}/${nodes.length}`, insync === nodes.length ? "all on the current version" : "some behind or rejected"),
        tile("var(--c2)", "layers", "Versions", String(versions.length), versions.length === 1 ? versions[0] : versions.join(", ")),
        tile("var(--c4)", "shieldcheck", "Healthy", String(nodes.filter((n) => n.online && n.status === "ok").length), "can resolve")),
        h("section", { class: "card" }, h("div", { class: "tablewrap" }, h("table", { class: "stack" },
          h("thead", null, h("tr", null, ["State", "Node", "Region", "Address", "Settings", "Anycast", "Version", "Certificate", "Last seen"].map((t) => h("th", { scope: "col" }, t)))),
          h("tbody", null, nodes.map((n) => h("tr", null,
            h("td", { "data-label": "State" }, pill(stateOf(n))),
            h("td", { class: "head" }, n.name, n.self ? h("span", { class: "muted small" }, " (this node)") : null),
            h("td", { class: "muted", "data-label": "Region" }, n.region || "–"),
            h("td", { class: "mono small", "data-label": "Address" }, n.address || "–"),
            h("td", { "data-label": "Settings", title: n.config_error || (n.overrides || []).join(", ") }, n.config_error ? h("span", { class: "err" }, "Refused") : n.in_sync ? "Current" : h("span", { class: "warn" }, "Behind")),
            h("td", { "data-label": "Anycast" }, n.anycast ? anycastCell(n.anycast, n.anycast_degraded || []) : h("span", { class: "muted" }, "–")),
            h("td", { class: "mono small" + (versions.length > 1 && n.version !== nodes[0].version ? " warn" : ""), "data-label": "Version" }, n.version),
            h("td", { "data-label": "Certificate" }, certCell(n.cert_until)),
            h("td", { class: "muted", "data-label": "Last seen" }, n.self ? "now" : fmt.ago(n.last_seen)))))))),
        h("p", { class: "small muted" }, "Followers sync every few seconds and are offline after three missed syncs. Settings changed here reach every node; settings in a node's own file stay its own. Behind: not yet on the current settings. Refused: they do not work on that node (hover for why); it keeps the last working ones."));
    } catch (e) { if (e.status !== 401) fill(body, errorBox(e)); }
  };
  load();
  pageTimer(load, 10000);
}

function lookupTable(results) {
  return h("div", { class: "tablewrap" }, h("table", null,
    h("thead", null, h("tr", null, h("th", { scope: "col" }, "Upstream"), h("th", { scope: "col" }, "Result"), h("th", { scope: "col", class: "r" }, "Time"))),
    h("tbody", null, results.map((r) => h("tr", null,
      h("td", { class: "mono small wrapany" }, r.upstream),
      h("td", null, r.error ? h("span", { class: "err" }, r.error)
        : [h("strong", { class: r.rcode === "NOERROR" ? "ok" : "warn" }, r.rcode), (r.answers || []).length ? h("div", { class: "mono small wrapany" }, r.answers.map((a) => h("div", null, a))) : h("div", { class: "small muted" }, "no records")]),
      h("td", { class: "r num" }, r.error && !r.ms ? "–" : fmt.ms(r.ms) + " ms"))))));
}

function lookupPage(main) {
  const name = h("input", { type: "text", class: "mono", value: "example.com", "aria-label": "Domain name", spellcheck: "false" });
  name.style.maxWidth = "none";
  const type = h("select", { "aria-label": "Record type" }, ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "HTTPS", "CAA", "SOA", "PTR"].map((t) => h("option", null, t)));
  type.style.maxWidth = "120px";
  const out = h("div");
  const btn = h("button", { type: "submit", class: "btn primary" }, "Ask every upstream");
  main.append(pageHead("Compare upstreams", "Tools"),
    h("section", { class: "card" },
      h("p", { class: "muted", style: { margin: 0 } }, "Sends the same query to each upstream resolver directly, bypassing the cache, and shows each response code, answer, and response time."),
      h("form", {
        class: "row", style: { alignItems: "center" }, onsubmit: async (ev) => {
          ev.preventDefault();
          btn.disabled = true;
          fill(out, h("p", { class: "muted" }, "Asking…"));
          try {
            const r = await api("POST", "/tools/lookup", { name: name.value, type: type.value });
            fill(out, (r.results || []).length ? lookupTable(r.results)
              : h("p", { class: "empty small" }, "No upstream resolvers are configured: queries are resolved recursively. ",
                h("a", { href: "#/tools/trace" }, "Trace a lookup"), " to follow one, or ", h("a", { href: "#/settings/dns?focus=upstream.primary" }, "add upstream resolvers"), "."));
          } catch (e) { fill(out, errorBox(e)); }
          btn.disabled = false;
        },
      }, h("div", { style: { flex: "1 1 260px" } }, name), type, btn), out));
  name.focus();
}

// ---------- query log ----------

const QL_LENGTHS = [[15, "15 minutes"], [60, "1 hour"], [360, "6 hours"], [1440, "24 hours"]];
// QUERY_RECORDS_LINK opens Settings › Logs & statistics at the query records setting.
const QUERY_RECORDS_LINK = "#/settings/logs?focus=log.query_days";
// QUERY_DAYS are the usual lengths for query records; any other is "Custom".
const QUERY_DAYS = [[0, "Off"], [7, "7 days"], [30, "30 days"], [90, "90 days"], [365, "365 days"]];

// focusParam is the setting named by "?focus=" in a page address: a link
// from another page opens the settings page at that setting.
function focusParam(hash) {
  return new URLSearchParams(hash.split("?")[1] || "").get("focus");
}

// daysChoice is the option shown for a number of days: one of choices, or
// "custom" for any other number.
function daysChoice(v, choices) {
  return choices.some(([d]) => d === v) ? String(v) : "custom";
}

// qlTSV is query records as tab-separated text with a header line, in the
// same columns as the files of Query records: for a spreadsheet, or to
// paste into a message.
function qlTSV(entries) {
  const head = ["time", "client", "protocol", "domain", "type", "result", "from", "ms", "filtered", "group"];
  const clean = (v) => String(v ?? "").replace(/[\t\r\n]+/g, " ");
  return [head.join("\t"), ...entries.map((q) => [new Date(q.time).toISOString(), q.client, q.proto, q.name, q.type, q.rcode, q.source,
    q.ms ? Number(q.ms.toFixed(2)) : 0, q.filtered ? "yes" : "", q.group || ""].map(clean).join("\t"))].join("\n") + "\n";
}

// nameLine shows a domain name on one line. A name too long for it loses
// its start, not its end ("…minerva.devices.a2z.com"): the end says whose
// it is, and names that long are mostly generated ones nobody reads. The
// whole name is in the tooltip, and in the filter after a click on it.
function nameLine(name, el, extra) {
  return h("div", { class: "qn-row" }, h("span", { class: "qn", title: name }, h("span", { dir: "ltr" }, el ?? name)), extra);
}

// qlTable shows query records; withDate adds the date (for the archive).
// With pick, a click on a client or a domain filters by it (not when the
// click ends a text selection).
function qlTable(entries, withDate, pick) {
  const when = (t) => withDate ? new Date(t).toLocaleString([], { hour12: false, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : new Date(t).toLocaleTimeString([], { hour12: false });
  const pickable = (v, kind) => pick ? h("span", {
    class: "pick", title: `Show only this ${kind}`, onclick: () => { const sel = getSelection(); if (!sel || sel.isCollapsed) pick(v, kind); },
  }, v) : v;
  const rcodeCls = (q) => q.rcode === "NOERROR" ? "" : "warn";
  const sourceCls = (q) => q.source.startsWith("blocked") ? "warn" : "muted";
  const ms = (q) => (q.ms ? fmt.ms(q.ms) : "<0.1") + " ms";
  const isNew = (q) => q.new_domain ? h("span", { class: "tag warn", title: "The first lookup of this domain here" }, "new") : null;
  // short: the table's label ("Allow"), its title saying what it does
  const actions = (q, short) => [
    q.source === "blocked" ? h("button", { type: "button", class: "btn link small", title: "Add " + q.name + " to the filter allowlist", onclick: () => allowDomain(q.name).catch((e) => toast(e.message, "err")) }, short ? "Allow" : "Add to filter allowlist") : null,
    q.source === "blocked (rebinding)" ? h("button", { type: "button", class: "btn link small", title: `Let ${q.name} resolve to addresses in this network (a public name for a device here)`, onclick: () => allowPrivate(q.name).catch((e) => toast(e.message, "err")) }, short ? "Allow" : "Allow private-address responses") : null,
  ].filter(Boolean);
  const sourceTitle = (q) => q.source === "blocked (group)" ? "By a rule of the client's group (Settings › DNS & upstreams › Clients)" : q.source === "blocked (rebinding)" ? "A name from outside answered with an address of this network: no address given (Settings › DNS & upstreams › Local names)" : null;
  // Columns in reading order (when, what, the answer, who), with short
  // headings: a column is never narrower than its heading, and long ones
  // left the name, the widest content, a sliver.
  return h("div", { class: "tablewrap qlogbox" }, h("table", { class: "qlog" },
    h("thead", null, h("tr", null, ["Time", "Name", "Type", "Response", "Latency", "Client", "Protocol"].map((t, i) => h("th", { scope: "col", class: i === 4 ? "r" : "" }, t)))),
    h("tbody", null, entries.map((q) => h("tr", null,
      h("td", { class: "mono small" }, when(q.time)),
      h("td", { class: "mono small qname" }, nameLine(q.name, pickable(q.name, "domain"), isNew(q))),
      h("td", { class: "small" }, q.type),
      h("td", { class: "small" }, h("span", { class: rcodeCls(q) }, q.rcode), " · ", h("span", { class: sourceCls(q), title: sourceTitle(q) }, q.source), actions(q, true)),
      h("td", { class: "r num small" }, ms(q)),
      h("td", { class: "mono small" }, h("span", { class: "qc-who", title: q.client }, pickable(q.client, "client")), q.group ? h("span", { class: "tag", title: "Client group" }, q.group) : null),
      h("td", { class: "small" }, q.proto, q.filtered ? h("span", { class: "tag", title: "The block lists applied" }, "filtered") : null),
      // Phones show this instead of the cells above: when, how and who
      // asked; the name; the answer and how long it took.
      h("td", { class: "qcard" },
        h("div", { class: "qc-line qc-sub" },
          h("span", null, h("span", { class: "num" }, when(q.time)), " · ", q.proto, q.filtered ? " · filtered" : "", q.group ? " · " + q.group : ""),
          h("span", { class: "qc-who" }, pickable(q.client, "client"))),
        h("div", { class: "qc-name mono" }, nameLine(q.name, pickable(q.name, "domain"), isNew(q))),
        h("div", { class: "qc-line" },
          h("span", null, q.type, " · ", h("span", { class: rcodeCls(q) }, q.rcode), " · ", h("span", { class: sourceCls(q), title: sourceTitle(q) }, q.source)),
          h("span", { class: "num muted" }, ms(q))),
        actions(q).length ? h("div", { class: "qc-act" }, actions(q)) : null))))));
}

// Sizes on disk, in binary units as df and ls -h count them (1 GiB = 1024 MiB).
const fmtBytes = (n) => n <= 0 ? "0 B" : n >= 1 << 30 ? (n / (1 << 30)).toFixed(1) + " GiB" : n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + " MiB" : Math.max(1, Math.round(n / 1024)) + " KiB";

function queryLogPage(main) {
  const nav = state.nav;
  const box = h("div", { style: { display: "flex", flexDirection: "column", gap: "16px" } }, h("p", { class: "muted" }, "Loading…"));
  main.append(pageHead("Query log", "Status"), box);
  (async () => {
    try {
      const r = await api("GET", "/querylog?limit=1");
      if (nav !== state.nav) return; // left meanwhile
      if (r.archive && r.archive.on) {
        archiveView(box, r.archive, r.files || []);
        box.prepend(liveCaptureCard(r.state, () => { box.replaceChildren(); liveLogView(box, nav); }, () => state.reloadPage(nav)));
      } else { box.replaceChildren(); liveLogView(box, nav); }
      if (r.dnstap && r.dnstap.on) box.prepend(tapNotice(r.dnstap));
    } catch (e) { if (nav === state.nav && e.status !== 401) fill(box, errorBox(e)); }
  })();
}

// liveCaptureCard: next to the archived query records, the live capture,
// held in memory, with its own state and actions, so a capture started
// before archiving was turned on can still be seen, stopped and deleted.
function liveCaptureCard(st, open, reload) {
  const del = async () => {
    try { await api("DELETE", "/querylog"); toast("Live capture stopped and its queries deleted"); reload(); } catch (e) { toast(e.message, "err"); }
  };
  const ended = st.stopped ? new Date(new Date(st.stopped).getTime() + 3600e3).toISOString() : "";
  const text = st.on
    ? [`Live capture is running until ${fmt.time(st.until, "full")}, `, st.full_ip ? h("strong", { class: "warn" }, "with full client IP addresses") : "with shortened client IP addresses", ". Held in memory only."]
    : st.count ? `Capture ended. ${fmt.int(st.count)} recorded queries are kept in memory until ${fmt.time(ended, "full")}.`
      : "Capture queries as they arrive, in memory only, separate from the archived records below.";
  return h("section", { class: "card", "aria-label": "Live capture" },
    h("div", { class: "pagehead" }, h("h2", null, st.on ? h("span", { class: "dot warn", style: { marginRight: "8px" } }) : null, "Live capture"),
      h("div", { class: "row", style: { gap: "8px" } },
        st.on || st.count ? h("button", { type: "button", class: "btn small", onclick: open }, "Show captured queries") : h("button", { type: "button", class: "btn small", onclick: open }, "Start capture\u2026"),
        st.on ? h("button", { type: "button", class: "btn small danger", onclick: del }, "Stop capture and delete recorded queries")
          : st.count ? h("button", { type: "button", class: "btn small danger", onclick: del }, "Delete captured queries") : null)),
    h("p", { class: "small", style: { margin: 0 } }, ...[text].flat()));
}

// tapNotice says where dnstap sends queries and how that goes.
function tapNotice(t) {
  const how = t.connected ? `connected, ${fmt.int(t.sent)} messages sent` : "not connected" + (t.last_error ? ": " + t.last_error : "");
  return h("p", { class: "notice small " + (t.connected && !t.dropped ? "" : "warn"), style: { margin: 0 } },
    h("strong", null, "dnstap: "), `every query also goes to ${t.target}, ${how}.`,
    t.dropped ? ` ${fmt.int(t.dropped)} dropped while the collector was gone or slow.` : "",
    " ", h("a", { href: "#/settings/logs?focus=dnstap.target" }, "Settings"));
}

// archiveView searches the queries kept on disk (log.query_days).
function archiveView(box, ar, files) {
  const name = h("input", { type: "search", placeholder: "Domain contains", "aria-label": "Domain contains", spellcheck: "false" });
  const client = h("input", { type: "search", placeholder: "Client starts with", "aria-label": "Client starts with", spellcheck: "false" });
  const result = h("select", { "aria-label": "Result" }, [["", "All results"], ["blocked", "Blocked"], ["error", "Errors (not NOERROR)"]].map(([v, t]) => h("option", { value: v }, t)));
  const day = h("select", { "aria-label": "Day" }, h("option", { value: "" }, "Every day"), files.map((f) => h("option", { value: f.day }, f.day + " (UTC)")));
  const table = h("div");
  const note = h("p", { class: "small muted", style: { margin: 0 } });
  const copyBtn = h("button", { type: "button", class: "btn small", disabled: true, title: "Copy the queries shown, tab-separated, for a message or a spreadsheet", onclick: () => copy(qlTSV(shown), `${fmt.int(shown.length)} queries`) }, "Copy");
  const saveBtn = h("button", { type: "button", class: "btn small", disabled: true, title: "Download the queries shown as a tab-separated file", onclick: () => saveFile(`dnsnova-queries-${new Date().toISOString().slice(0, 19).replace(/:/g, "")}.tsv`, qlTSV(shown), "text/tab-separated-values") }, "Download shown rows");
  const warn = ar.dropped || ar.errors ? h("p", { class: "notice warn small", style: { margin: 0 } },
    ar.dropped ? `${fmt.int(ar.dropped)} queries could not be written fast enough and are missing. ` : "",
    ar.errors ? `Writing failed ${fmt.int(ar.errors)} times${ar.last_error ? ": " + ar.last_error : ""}.` : "") : null;
  fill(box,
    h("section", { class: "card" },
      h("div", { class: "pagehead" }, h("h2", null, h("span", { class: "dot warn", style: { marginRight: "8px" } }), `Every query is kept for ${ar.days} ${ar.days === 1 ? "day" : "days"}`),
        h("a", { class: "btn", href: QUERY_RECORDS_LINK }, "Settings")),
      h("p", { style: { margin: 0 } }, ar.full_ip ? h("strong", { class: "warn" }, "Full client addresses are kept. ") : "Client addresses are shortened (203.0.113.x, 2001:db8:1::/48). ",
        ar.full_ip_until ? h("strong", { class: "warn" }, `Files written while full addresses were kept still have them, until they are deleted on ${ar.full_ip_until}. `) : null,
        ar.full_ip_check === "checking" ? h("strong", { class: "warn" }, "Checking whether files written by an earlier version have full addresses. ")
          : ar.full_ip_check === "failed" ? h("strong", { class: "warn" }, "Some archived files could not be read, so whether they have full addresses is unknown; they are checked again every hour. ") : null,
        `${fmt.int(ar.files)} ${ar.files === 1 ? "file" : "files"}, ${fmtBytes(ar.bytes)} on disk. The status page tells visitors that queries are kept.`),
      warn),
    h("section", { class: "card" },
      h("div", { class: "row", style: { alignItems: "center" } },
        h("div", { style: { flex: "2 1 220px" } }, name), h("div", { style: { flex: "1 1 160px" } }, client),
        h("div", { style: { flex: "0 1 190px" } }, result), h("div", { style: { flex: "0 1 190px" } }, day)),
      h("div", { class: "row qlbar" }, note, h("span", { class: "grow" }),
        h("button", { type: "button", class: "btn small", title: "Search again, with the queries written since", onclick: () => load() }, "Refresh"), copyBtn, saveBtn),
      table),
    files.length ? h("section", { class: "card" }, h("h2", null, "Daily archive files (UTC)"),
      h("p", { class: "small muted", style: { margin: 0 } }, "One file per UTC day, tab-separated: time, client, protocol, query name, record type, response code, response source, milliseconds, filtered, group. Finished days are gzipped. Each download is recorded in the service log."),
      h("div", { class: "addrs" }, files.map((f) => h("div", { class: "copyrow" }, h("span", { class: "k" }, f.day), h("code", null, `${f.name} · ${fmtBytes(f.size)}`),
        h("a", { class: "btn small", href: "/api/v1/querylog/files/" + encodeURIComponent(f.name), download: "" }, "Download day"))))) : null);
  let seq = 0, shown = [];
  const pick = (v, kind) => {
    if (kind === "domain") name.value = v; else client.value = v;
    load();
  };
  const load = async () => {
    const my = ++seq;
    resetResults();
    try {
      const qs = new URLSearchParams({ limit: "500", name: name.value, client: client.value, result: result.value, day: day.value });
      const r = await api("GET", "/querylog/archive?" + qs);
      if (my !== seq) return;
      note.textContent = r.partial ? r.partial : r.entries.length === 500 ? "The newest 500 matches." : `${fmt.int(r.entries.length)} ${r.entries.length === 1 ? "match" : "matches"}.`;
      note.className = "small " + (r.partial ? "warn" : "muted");
      shown = r.entries;
      copyBtn.disabled = saveBtn.disabled = !shown.length;
      fill(table, r.entries.length ? qlTable(r.entries, true, pick) : h("p", { class: "empty small", style: { margin: 0 } }, "No queries match."));
    } catch (e) { if (my === seq && e.status !== 401) { note.textContent = ""; fill(table, errorBox(e)); } }
  };
  let deb;
  const resetResults = () => {
    shown = [];
    copyBtn.disabled = saveBtn.disabled = true;
    fill(table);
    note.textContent = "Searching…";
  };
  const later = () => { ++seq; resetResults(); clearTimeout(deb); deb = setTimeout(load, 350); };
  name.addEventListener("input", later);
  client.addEventListener("input", later);
  result.addEventListener("change", load);
  day.addEventListener("change", load);
  load();
}

// liveLogView is the in-memory query log, started by hand for a while.
function liveLogView(main, nav = state.nav) {
  const head = h("section", { class: "card" });
  const filter = h("input", { type: "search", placeholder: "Filter by domain or client", "aria-label": "Filter by domain or client", spellcheck: "false" });
  const table = h("div");
  // The table changes only when there are new queries, and not while it
  // is being read: with Pause, or while text in it is selected, new queries
  // wait behind a button instead of moving the rows.
  let st = null, shown = [], pending = null, paused = false, hadError = false, idleTicks = 0;
  const pauseBtn = h("button", { type: "button", class: "btn small", "aria-pressed": "false", title: "Stop adding new queries while you read or copy", onclick: () => setPaused(!paused) }, "Pause");
  const newBtn = h("button", { type: "button", class: "btn small primary", hidden: true, onclick: () => { setPaused(false); load(true); } });
  const copyBtn = h("button", { type: "button", class: "btn small", disabled: true, title: "Copy the queries shown, tab-separated, for a message or a spreadsheet", onclick: () => copy(qlTSV(shown), `${fmt.int(shown.length)} queries`) }, "Copy");
  const saveBtn = h("button", { type: "button", class: "btn small", disabled: true, title: "Download the queries shown as a tab-separated file", onclick: () => saveFile(`dnsnova-queries-${new Date().toISOString().slice(0, 19).replace(/:/g, "")}.tsv`, qlTSV(shown), "text/tab-separated-values") }, "Download shown rows");
  const liveNote = h("span", { class: "small muted" });
  main.append(head, h("section", { class: "card" },
    h("div", { class: "row qlbar" }, h("div", { style: { flex: "1 1 260px" } }, filter), newBtn, pauseBtn, copyBtn, saveBtn),
    liveNote, table));
  const setPaused = (on) => {
    paused = on;
    pauseBtn.textContent = on ? "Resume" : "Pause";
    pauseBtn.setAttribute("aria-pressed", String(on));
    pauseBtn.classList.toggle("primary", on && !pending);
    if (!on && pending) render(pending);
    showNote();
  };
  const showNote = () => {
    liveNote.textContent = !st || !st.on ? "" : paused ? "Paused: new queries are not added until you resume." : "New queries appear every few seconds, newest first. Selecting text holds them back.";
  };
  const keyOf = (q) => q ? `${q.time}|${q.client}|${q.name}|${q.type}|${q.proto}` : "";
  const reading = () => {
    const sel = getSelection();
    return !!sel && !sel.isCollapsed && table.contains(sel.anchorNode);
  };
  const pick = (v) => { filter.value = v; load(true); };
  const render = (entries) => {
    shown = entries;
    pending = null;
    newBtn.hidden = true;
    pauseBtn.classList.toggle("primary", paused);
    copyBtn.disabled = saveBtn.disabled = !shown.length;
    fill(table, entries.length ? qlTable(entries, false, pick)
      : h("p", { class: "empty small", style: { margin: 0 } }, st.on ? (filter.value ? "No queries match." : "Waiting for queries…") : "No captured queries."));
  };
  const drawHead = () => {
    if (st.on) {
      fill(head,
        h("div", { class: "pagehead" }, h("h2", null, h("span", { class: "dot warn", style: { marginRight: "8px" } }), "Live capture is running"),
          h("button", { type: "button", class: "btn danger", onclick: stop }, "Stop capture and delete recorded queries")),
        h("p", { style: { margin: 0 } }, `Stops by itself at ${fmt.time(st.until, "full")}. `,
          st.full_ip ? h("strong", { class: "warn" }, "Full client addresses are being kept.") : "Client addresses are shortened (203.0.113.x, 2001:db8:1::/48)."),
        h("p", { class: "small muted", style: { margin: 0 } }, `Kept in memory only, at most ${fmt.int(10000)} queries. Starting it is recorded in the service log, and the overview shows that it is on.`));
      return;
    }
    const len = h("select", { "aria-label": "How long" }, QL_LENGTHS.map(([v, t]) => h("option", { value: v }, t)));
    len.value = "60";
    len.style.maxWidth = "160px";
    const full = h("input", { type: "checkbox" });
    const err = h("p", { class: "err small", role: "alert" });
    fill(head,
      h("h2", null, "Live capture is off"),
      h("p", { style: { margin: 0 } }, "Capture queries as they arrive, for troubleshooting. Capture stops automatically after the duration you choose. Held in memory only: nothing is written to disk, and a restart clears it."),
      h("p", { class: "small muted", style: { margin: 0 } }, "To retain queries for days or months, turn on the query archive. ", h("a", { href: QUERY_RECORDS_LINK }, "Configure the query archive →")),
      st.count ? h("div", { class: "row", style: { alignItems: "center", gap: "10px" } },
        h("p", { class: "small muted", style: { margin: 0, flex: "1 1 260px" } }, `Capture ended. The ${fmt.int(st.count)} queries below are kept in memory until ${fmt.time(new Date(new Date(st.stopped).getTime() + 3600e3).toISOString(), "full")}.`),
        h("button", { type: "button", class: "btn small danger", onclick: stop }, "Delete captured queries")) : null,
      h("div", { class: "row", style: { alignItems: "center" } }, h("label", { class: "small" }, "Run for "), len,
        h("label", { class: "check", style: { flex: "1 1 260px" } }, full, h("span", null, "Capture full client IP addresses (masked by default)"))),
      err,
      h("div", null, h("button", {
        type: "button", class: "btn primary", onclick: async () => {
          try {
            const r = await api("POST", "/querylog", { minutes: Number(len.value), full_ip: full.checked });
            st = r.state;
            drawHead();
            showNote();
            load(true);
          } catch (e) { err.textContent = e.message; }
        },
      }, "Start capture")));
  };
  const stop = async () => {
    try {
      await api("DELETE", "/querylog");
      shown = [];
      pending = null;
      newBtn.hidden = true;
      copyBtn.disabled = saveBtn.disabled = true;
      fill(table, h("p", { class: "empty small", style: { margin: 0 } }, "No captured queries."));
      toast("Live capture stopped and its queries deleted");
      load(true);
    } catch (e) { toast(e.message, "err"); }
  };
  // load fetches the newest queries; force shows them even while held. A
  // reply to an earlier request (an older filter) is dropped.
  let seq = 0;
  const load = async (force) => {
    const my = ++seq;
    try {
      const r = await api("GET", "/querylog?limit=500&q=" + encodeURIComponent(filter.value));
      if (my !== seq || nav !== state.nav) return;
      const was = st && st.on;
      const wasErr = hadError;
      hadError = false;
      st = r.state;
      if (!head.childNodes.length || was !== st.on || wasErr) { drawHead(); showNote(); }
      const e = r.entries;
      if (!force && !wasErr && e.length === shown.length && keyOf(e[0]) === keyOf(shown[0]) && keyOf(e[e.length - 1]) === keyOf(shown[shown.length - 1])) return; // nothing new
      if (!force && !wasErr && shown.length && (paused || reading())) {
        pending = e;
        const at = e.findIndex((q) => keyOf(q) === keyOf(shown[0]));
        const n = at < 0 ? e.length : at;
        if (n > 0) {
          newBtn.textContent = `Show ${n >= 500 ? "500+" : fmt.int(n)} new`;
          newBtn.title = "Show the newest queries";
          newBtn.hidden = false;
          pauseBtn.classList.remove("primary");
        }
        return;
      }
      render(e);
    } catch (e) {
      if (my !== seq || nav !== state.nav) return;
      hadError = true;
      if (e.status !== 401) fill(table, errorBox(e));
    }
  };
  let deb;
  filter.addEventListener("input", () => { clearTimeout(deb); deb = setTimeout(() => load(true), 250); });
  load(true);
  pageTimer(() => {
    if (st && st.on) { idleTicks = 0; load(false); return; }
    if (++idleTicks >= 3) { idleTicks = 0; load(false); }
  }, 5000, nav);
}

// ---------- clients ----------

// clientsPage lists stats.per_client: each device's queries and blocked
// lookups, with the domains it was blocked from most.
function clientsPage(main) {
  const box = h("div", { style: { display: "flex", flexDirection: "column", gap: "16px" } }, h("p", { class: "muted" }, "Loading…"));
  main.append(pageHead("Clients", "Status"), box);
  const nav = state.nav;
  const load = async () => {
    try {
      const r = await api("GET", "/clients?limit=500");
      if (nav !== state.nav) return;
      if (!r.on) {
        fill(box, h("section", { class: "card" }, h("h2", null, "Per-client statistics are off"),
          h("p", { style: { margin: 0 } }, "On a home or office server, DNSNova can count each device’s queries and blocked lookups, and the domains it was blocked from most. Kept in memory only, never on a public server."),
          h("div", null, h("a", { class: "btn primary", href: "#/settings/logs?focus=stats.per_client" }, "Turn it on in Logs & statistics"))));
        return;
      }
      const top = (c) => (c.top_blocked || []).slice(0, 3).map((e) => `${e.name} (${fmt.int(e.count)})`).join(", ");
      const blocked = (c) => [fmt.int(c.blocked), c.blocked_cname ? `${fmt.int(c.blocked_cname)} CNAME` : ""].filter(Boolean).join(" \u00b7 ");
      const table = r.clients.length ? h("div", { class: "tablewrap qlogbox" }, h("table", { class: "qlog" },
        h("thead", null, h("tr", null, ["Client", "Queries", "Blocked", "Blocked most", "Group", "Last query"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", null, r.clients.map((c) => h("tr", null,
          h("td", { class: "mono small" }, c.client),
          h("td", { class: "mono small" }, fmt.int(c.queries)),
          h("td", { class: "mono small" }, blocked(c)),
          h("td", { class: "mono small qname" }, top(c) ? h("div", { class: "qn-row" }, h("span", { class: "qn ltr", title: top(c) }, top(c))) : "\u2014"),
          h("td", { class: "small" }, c.group || "\u2014"),
          h("td", { class: "small" }, fmt.ago(c.last_seen)),
          h("td", { class: "qcard" },
            h("div", { class: "qc-line qc-sub" }, h("span", { class: "num" }, fmt.ago(c.last_seen)), h("span", { class: "qc-who" }, c.group || "")),
            h("div", { class: "qc-name mono" }, c.client),
            h("div", { class: "qc-line" }, h("span", null, `${fmt.int(c.queries)} queries \u00b7 ${blocked(c)} blocked`)),
            top(c) ? h("div", { class: "qc-line qc-sub" }, h("span", { class: "mono" }, top(c))) : null))))))
        : h("p", { class: "empty small", style: { margin: 0 } }, "No queries yet.");
      fill(box, h("section", { class: "card" },
        h("div", { class: "pagehead" }, h("h2", null, `${fmt.int(r.clients.length)} ${r.clients.length === 1 ? "client" : "clients"}`),
          h("a", { class: "btn", href: "#/settings/logs?focus=stats.per_client" }, "Settings")),
        h("p", { class: "small muted", style: { margin: 0 } }, "Kept in memory only: a restart, turning the setting off, or clearing the statistics empties it.")),
        h("section", { class: "card" }, table));
    } catch (e) { if (nav === state.nav && e.status !== 401) fill(box, errorBox(e)); }
  };
  load();
  pageTimer(load, 10000);
}

// ---------- newly observed domains ----------

function newDomainsPage(main) {
  const box = h("div", { style: { display: "flex", flexDirection: "column", gap: "16px" } }, h("p", { class: "muted" }, "Loading…"));
  main.append(pageHead("Newly observed domains", "Status"), box);
  const load = async () => {
    try {
      const r = await api("GET", "/nod");
      if (!r.on) {
        fill(box, h("section", { class: "card" }, h("h2", null, "Domain monitoring is off"),
          h("p", { style: { margin: 0 } }, "DNSNova can tell when a domain is looked up here for the first time. Phishing and malware mostly use domains registered days before, which nobody on a network has asked for until then; a first lookup is often the first sign."),
          h("p", { class: "small muted", style: { margin: 0 } }, "Domains already seen are kept as hashes, from which no domain can be read back. The recent first lookups are listed here by name, held in memory, and can be sent to your alert destinations."),
          h("div", null, h("a", { class: "btn primary", href: "#/settings/filter?focus=nod.enabled" }, "Turn it on in Filtering"))));
        return;
      }
      const st = r.state;
      const head = h("section", { class: "card" },
        h("div", { class: "pagehead" }, h("h2", null, st.learning ? "Learning the network's domains" : `${fmt.int(st.total)} new ${st.total === 1 ? "domain" : "domains"} since the start`),
          h("a", { class: "btn", href: "#/settings/filter?focus=nod.enabled" }, "Settings")),
        h("p", { style: { margin: 0 } }, st.learning ? `Nothing is reported until ${fmt.time(st.learn_until, "full")}, while DNSNova learns which domains are usual here.` :
          "Domains looked up here for the first time in 30 to 60 days. Most are harmless (a new site, a new service); look twice at unfamiliar names, especially lookalikes of brands."));
      const table = r.domains.length ? h("div", { class: "tablewrap qlogbox" }, h("table", { class: "qlog" },
        h("thead", null, h("tr", null, ["First seen", "Domain", "Name", "Type", "First asked by", ""].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", null, r.domains.map((d) => h("tr", null,
          h("td", { class: "mono small" }, new Date(d.time).toLocaleString([], { hour12: false })),
          h("td", { class: "mono small" }, h("strong", null, d.domain)),
          h("td", { class: "mono small qname" }, nameLine(d.name)),
          h("td", { class: "small" }, d.type),
          h("td", { class: "mono small" }, d.client),
          h("td", { class: "r" }, h("button", { type: "button", class: "btn small", title: "Add " + d.domain + " to the blocklist", onclick: () => blockDomain(d.domain).catch((e) => toast(e.message, "err")) }, "Block")),
          h("td", { class: "qcard" },
            h("div", { class: "qc-line qc-sub" }, h("span", { class: "num" }, new Date(d.time).toLocaleString([], { hour12: false })), h("span", { class: "qc-who" }, d.client)),
            h("div", { class: "qc-name mono" }, nameLine(d.name)),
            h("div", { class: "qc-line" }, h("span", null, d.type, " · ", h("strong", null, d.domain)),
              h("button", { type: "button", class: "btn small", title: "Add " + d.domain + " to the blocklist", onclick: () => blockDomain(d.domain).catch((e) => toast(e.message, "err")) }, "Block"))))))))
        : h("p", { class: "empty small", style: { margin: 0 } }, st.learning ? "Learning…" : "None yet.");
      fill(box, head, h("section", { class: "card" }, table));
    } catch (e) { if (e.status !== 401) fill(box, errorBox(e)); }
  };
  load();
  pageTimer(load, 15000);
}

// ---------- setup guide ----------

function guidePage(main) {
  const body = h("div", { style: { display: "flex", flexDirection: "column", gap: "16px" } }, h("p", { class: "muted" }, "Loading…"));
  main.classList.add("narrow");
  main.append(pageHead("Setup guide", "Tools"), body);
  const copyrow = (k, v) => h("div", { class: "copyrow" }, h("span", { class: "k" }, k), h("code", null, v), h("button", { type: "button", class: "btn small", onclick: () => copy(v) }, "Copy"));
  (async () => {
    try {
      const info = await api("GET", "/guide");
      if (!(info.plain || []).length && !info.doh && !info.dot && !info.doq) {
        fill(body, h("p", { class: "notice" }, "Unencrypted DNS listens only on this host, so no other device can use it yet. Add an address devices can reach to the ", h("a", { href: "#/settings/encryption?focus=server.listen" }, "unencrypted DNS listeners"), "."));
        return;
      }
      const addrs = [...(info.plain || []).map((ip) => ["DNS server", ip]), info.doh ? ["DNS over HTTPS", info.doh] : null, info.dot ? ["DNS over TLS", info.dot] : null, info.doq ? ["DNS over QUIC", info.doq] : null].filter(Boolean);
      const filt = filtered(info, { h, copyrow }, info.profile);
      fill(body,
        h("section", { class: "card" }, h("h2", null, "Addresses"), h("div", { class: "addrs" }, addrs.map(([k, v]) => copyrow(k, v))),
          info.port && info.port !== 53 ? h("p", { class: "notice warn small", style: { margin: 0 } }, `Unencrypted DNS listens on port ${info.port}. Most phones, computers, and routers can use only port 53; set the port where they allow it.`) : null),
        filt ? h("section", { class: "card" }, h("h2", null, "Addresses with filtering"), ...filt) : null,
        h("section", { class: "card" }, h("h2", null, "Point a device or your router at DNSNova"),
          h("p", { class: "small muted", style: { margin: 0 } }, "Setting it once on the router covers every device on the network. Set it on a device to use it there only, or when away from home with encrypted DNS."),
          ...tabs(guides(info, { h, copyrow }), { h, fill })));
    } catch (e) { if (e.status !== 401) fill(body, errorBox(e)); }
  })();
}

// ---------- settings ----------

// Field types: text, list (one per line), bool, number, select, listen (a
// switch that fills a listen list from server.listen with a port).
// upstream settings matter without recursion, or as its fallback
const upShown = (v) => !v["recursion.enabled"] || v["recursion.fallback"];

// whereMode: whose place answers are made for. "off": this server's;
// "ecs": a network sent with each query (EDNS Client Subnet); "private":
// each client's own, nothing about clients sent (private locality).
// ecsMode: with "ecs", which network: "own" (each client's,
// ecs.client_networks) or "fixed" (one for all, ecs.address). "@where" and
// "@ecs" keep a choice while its address is still empty.
function whereMode(v) {
  if (v["locality.enabled"]) return "private";
  if (v["ecs.client_networks"] || v["ecs.address"] || v["@where"] === "ecs") return "ecs";
  return "off";
}
function ecsMode(v) {
  if (v["ecs.client_networks"]) return "own";
  return v["ecs.address"] || v["@ecs"] === "fixed" ? "fixed" : "own";
}

const SETTINGS = {
  dns: {
    title: "DNS & upstreams",
    sections: [
      { title: "Resolution", fields: [
        { key: "recursion.enabled", label: "Recursive resolution", type: "bool", help: "Resolve queries directly from the root and authoritative name servers instead of forwarding them. No query reaches an upstream resolver unless fallback is on and one is configured." },
        { key: "recursion.dnssec", label: "DNSSEC validation", type: "bool", help: "Responses that fail validation are answered with SERVFAIL, never passed on. Keep it on.", show: (v) => v["recursion.enabled"] },
        { key: "recursion.qname_minimisation", label: "QNAME minimization", type: "bool", help: "Send each name server only the part of the query name it needs (RFC 9156): the root sees \u201ccom\u201d, not the full name.", show: (v) => v["recursion.enabled"] },
        { key: "recursion.fallback", label: "Fallback to upstream resolvers", type: "bool", help: "When none of a domain\u2019s authoritative name servers can be reached, forward the query to the upstream resolvers below. Never used after a DNSSEC validation failure. Off: no query is ever forwarded.", show: (v) => v["recursion.enabled"] },
        { key: "recursion.ipv6", label: "IPv6 transport", type: "bool", help: "Also query authoritative name servers over IPv6 when this host has IPv6 connectivity.", show: (v) => v["recursion.enabled"] },
        { key: "recursion.cookies", label: "DNS Cookies (authoritative side)", type: "bool", help: "Send DNS Cookies to authoritative name servers and verify the server cookie returned (RFC 7873). A UDP response with a wrong cookie, or none from a server that always sends one, is dropped as forged. Client-side cookies are under Access & limits.", show: (v) => v["recursion.enabled"] },
        { key: "recursion.negative_trust_anchors", adv: true, label: "Negative trust anchors", type: "list", help: "Domains with broken DNSSEC, resolved without validation (RFC 7646). Remove each entry once the domain is fixed. The DNSSEC page lists validation failures.", show: (v) => v["recursion.enabled"] && v["recursion.dnssec"] },
        { key: "recursion.allow_networks", label: "Private networks to query", type: "list", help: "Networks with your own authoritative name servers, such as 10.0.0.0/8. Otherwise queries are never sent to private addresses.", show: (v) => v["recursion.enabled"] },
        { key: "locality.enabled", label: "Answer location", changeLabel: "Private locality", type: "where", help: "CDNs return the copy of a site nearest to where a query comes from. Choose whose location responses are made for." },
        { key: "ecs.client_networks", label: "Network sent", changeLabel: "EDNS Client Subnet: each client\u2019s own network", type: "ecsmode", help: "Without recursion, upstream resolvers must support EDNS Client Subnet. Changing it clears the cache.", show: (v) => whereMode(v) === "ecs" },
        { key: "ecs.address", label: "Network for all clients", type: "text", placeholder: "a public network or address", help: "A public address or network where your clients are. Authoritative name servers answer as they would for it; clients\u2019 addresses and networks are never sent. An address stands for its /24 (IPv6: /56).", show: (v) => whereMode(v) === "ecs" && ecsMode(v) === "fixed" },
        { key: "ecs.ipv4_prefix", adv: true, label: "IPv4 prefix length", type: "number", help: "How much of a client\u2019s IPv4 address is sent: 24 bits by default, as RFC 7871 recommends; 8 to 24. Shorter sends less, and responses fit clients less closely.", show: (v) => whereMode(v) === "ecs" && ecsMode(v) === "own" },
        { key: "ecs.ipv6_prefix", adv: true, label: "IPv6 prefix length", type: "number", help: "How much of a client\u2019s IPv6 address is sent: 56 bits by default, as RFC 7871 recommends; 16 to 56.", show: (v) => whereMode(v) === "ecs" && ecsMode(v) === "own" },
        { key: "ecs.client_path", adv: true, label: "ECS measurement endpoint", type: "text", placeholder: "off", help: "For measurement tools only: a secret DoH path, such as /ecs- followed by 24 random letters and digits, that sends each query\u2019s own client subnet to authoritative name servers. Its responses bypass the cache. Anyone who knows the path can query on behalf of any network. Empty: off.", show: (v) => v["recursion.enabled"] },
        { key: "recursion.root_hints", adv: true, label: "Custom root servers", type: "list", help: "Only for an isolated network with its own root zone: root server IP addresses, one per line, replacing the internet root servers. Leave empty otherwise.", show: (v) => v["recursion.enabled"] },
        { key: "recursion.trust_anchors", adv: true, label: "Custom root trust anchors", type: "list", help: "Only with custom root servers: their keys as DS records (\u201ctag algorithm digest-type digest\u201d), replacing the built-in root trust anchors. Leave empty otherwise.", show: (v) => v["recursion.enabled"] && v["recursion.dnssec"] },
      ] },
      { title: "Upstream resolvers", fields: [
        { key: "upstream.primary", label: "Primary upstream resolvers", type: "list", help: "Queried in parallel; the first valid response is used. Formats: https://\u2026/dns-query, h3://\u2026/dns-query (HTTP/3), tls://host, quic://host, udp://IP, or an IP address. With recursion, used only as fallback.", show: upShown },
        { key: "upstream.fallback", label: "Secondary upstream resolvers", type: "list", help: "Used only when every primary upstream resolver fails or is slow.", show: upShown },
        { key: "upstream.bootstrap", adv: true, label: "Bootstrap resolvers", type: "list", help: "Unencrypted DNS servers (IP addresses) used only to resolve the upstream resolvers\u2019 own host names.", show: upShown },
        { key: "upstream.parallel", adv: true, label: "Parallel queries", type: "number", help: "How many primary upstream resolvers are queried at once.", show: upShown },
        { key: "upstream.timeout", adv: true, label: "Timeout", type: "text", help: "How long to wait for an upstream resolver, such as 3s.", show: upShown },
        { key: "upstream.fallback_delay", adv: true, label: "Secondary delay", type: "text", help: "Query the secondary upstream resolvers if the primaries have not responded after this long.", show: upShown },
      ] },
      { title: "Cache", action: ["Clear cache", async () => { await api("POST", "/cache/clear"); toast("Cache cleared"); }], fields: [
        { key: "cache.size", label: "Maximum cache entries", type: "number", help: "Maximum number of responses held in the cache." },
        { key: "cache.prefetch", label: "Prefetch", type: "bool", help: "Refresh popular entries shortly before they expire, so they are always answered from the cache." },
        { key: "cache.persist", label: "Persistent cache", type: "select", options: [["auto", "Automatic"], ["on", "On"], ["off", "Off"]], help: "Save the cache every 10 minutes and at shutdown, and load it at startup, so responses stay fast after a restart. The file lists names queried, never by whom; with few users, as at home, that approximates their browsing history. Deleted when turned off. Automatic: on in public mode, off in private mode." },
        { key: "cache.serve_stale", label: "Serve stale", type: "text", help: "Keep expired entries for this long, such as 1d, and answer from them when name servers fail (RFC 8767). Within an hour of expiring they are given at once, while a fresh answer is fetched. 0s: off." },
        { key: "cache.min_ttl", adv: true, label: "Minimum TTL", type: "text", help: "Entries are kept at least this long." },
        { key: "cache.max_ttl", adv: true, label: "Maximum TTL", type: "text", help: "Entries are kept at most this long." },
        { key: "cache.max_negative_ttl", adv: true, label: "Maximum negative TTL", type: "text", help: "Longest time a nonexistent name (NXDOMAIN or NODATA) is cached." },
      ] },
      { title: "Local records & forward zones", fields: [
        { key: "local.records", label: "Local records", type: "list", help: "One per line: a name and an address, such as \u201cnas.home 192.168.1.5\u201d. \u201c*.dev.home\u201d covers every name under dev.home. Use two lines for IPv4 and IPv6. 0.0.0.0 blocks a name." },
        { key: "local.domains", label: "Local-only domains", type: "list", help: "One domain per line, such as \u201clan\u201d or \u201chome.arpa\u201d. Names under them that are not in local records, hosts files, or forward zones answer NXDOMAIN locally and are never sent upstream." },
        { key: "local.block_single_label", label: "Keep single-label names local", type: "bool", help: "Answer single-label host lookups (A, AAAA, HTTPS, SVCB, such as \u201cprinter\u201d) with NXDOMAIN locally when not in local records, hosts files, or forward zones, instead of sending them upstream. TLD queries (DS, DNSKEY, NS, SOA) still go upstream." },
        { key: "local.forward", label: "Forward zones", type: "list", help: "One per line: a domain and its servers, such as \u201ccorp.example 10.0.0.53\u201d or \u201clan 192.168.1.1\u201d. Names under it are sent to those servers only (Active Directory, a router\u2019s device names), including private reverse zones such as 168.192.in-addr.arpa. Servers use the upstream resolver formats." },
        { key: "local.rebinding_protection", label: "DNS rebinding protection", type: "bool", help: "A public name that resolves to an address in this network (192.168.x.x, 10.x.x.x, 127.0.0.1\u2026) is answered without that address, so a web page cannot reach your router, NAS, or printer through it. Forward zones, lan, home, internal, home.arpa, and single-label names are exempt." },
        { key: "local.allow_private", label: "Private-address exceptions", type: "list", help: "One domain per line, such as \u201cnas.example.com\u201d: names under it may resolve to addresses in this network (a public name for a device here). The query log\u2019s Allow private-address responses adds one.", show: (v) => v["local.rebinding_protection"] },
      ] },
      { title: "Client groups", fields: [
        { key: "clients.groups", label: "Client groups", type: "groups", help: "Clients grouped by network, each with its own filtering policy: the finance office filtered, the lab never, social networks blocked for guests. The query log shows each query\u2019s group." },
      ] },
    ],
  },
  filter: {
    title: "Filtering",
    filterStatus: true,
    sections: [
      { title: "Filtered endpoints", fields: [
        { key: "filter.enabled", label: "Filtering", type: "bool", help: "Offer filtered DNS endpoints that block ads, trackers, and malicious sites. The standard endpoints keep answering unfiltered; clients choose which to use." },
        { key: "filter.doh_path", label: "Filtered DoH path", type: "text", help: "DNS over HTTPS with filtering: the standard DoH URL with this path.", show: (v) => v["filter.enabled"] && !v["filter.all"] },
        { key: "filter.names", label: "Filtered host names", type: "list", help: "For DoT and DoQ (and DoH), such as filtered.dns.example.com. Point each at this server; Let\u2019s Encrypt certificates include them.", show: (v) => v["filter.enabled"] && !v["filter.all"] },
        { key: "filter.listen", label: "Filtered unencrypted DNS listeners", type: "list", help: "Addresses that filter DNS over UDP and TCP, such as a second IP address on port 53. Must differ from the standard listeners.", show: (v) => v["filter.enabled"] && !v["filter.all"] },
        { key: "filter.all", label: "Filter all DNS endpoints", type: "bool", help: "Every endpoint filters, for a home or office resolver where every client should be filtered.", show: (v) => v["filter.enabled"] },
      ] },
      { title: "Blocklists", action: ["Refresh blocklists", async () => {
        const since = Date.now() - 1000;
        const st = await api("POST", "/filter/update");
        const lists = st.lists || [];
        const fresh = lists.filter((l) => l.updated && new Date(l.updated).getTime() >= since).length;
        const failed = lists.filter((l) => l.error && l.checked && new Date(l.checked).getTime() >= since);
        toast(`${fresh} of ${lists.length} ${lists.length === 1 ? "list" : "lists"} downloaded` + (failed.length ? `; ${failed.length} failed and ${failed.length === 1 ? "keeps its" : "keep their"} previous copy` : "") + ` · ${st.rules.toLocaleString()} rules in force`, failed.length ? "err" : undefined);
      }], fields: [
        { key: "filter.lists", label: "Blocklists", type: "list", help: "List URLs, one per line: adblock domain rules, hosts files, RPZ zones, or plain domains. Preset: ShieldNova, with few false positives, free to use with DNSNova, commercially too (other uses need its license).", show: (v) => v["filter.enabled"] },
        { key: "filter.update_interval", adv: true, label: "Refresh interval", type: "text", help: "Such as 24h. A failed or much shorter download keeps the list in use.", show: (v) => v["filter.enabled"] },
      ] },
      { title: "Custom rules", fields: [
        { key: "filter.allow", label: "Allowlist", type: "list", help: "One domain per line; covers every name under it and overrides every blocklist. Use it when something stops working.", show: (v) => v["filter.enabled"] },
        { key: "filter.block", label: "Blocklist", type: "list", help: "One domain per line; covers every name under it.", show: (v) => v["filter.enabled"] },
      ] },
      { title: "Newly observed domains", fields: [
        { key: "nod.enabled", label: "Newly observed domains", type: "bool", help: "Report a domain queried here for the first time in 30 to 60 days, often the first sign of phishing or malware. Seen domains are tracked as hashes; recent detections show domain names and may be included in alerts. Listed under Status \u203a Newly observed domains." },
        { key: "nod.alert", label: "Send to alert destinations", type: "bool", help: "At most every 10 minutes, the domains detected since the last message. Requires alerts.", show: (v) => v["nod.enabled"] },
        { key: "nod.learn", label: "Learning period", type: "text", help: "After it is first turned on, stay quiet this long while learning which domains are usual here, such as 24h.", show: (v) => v["nod.enabled"] },
        { key: "nod.ignore", adv: true, label: "Excluded domains", type: "list", help: "Domains, with every name under them, never reported, such as your own or a CDN that generates names constantly.", show: (v) => v["nod.enabled"] },
        { key: "nod.full_ip", adv: true, label: "Full client IP addresses", type: "bool", help: "Report the client that queried first with its full address (normally 203.0.113.x).", show: (v) => v["nod.enabled"] },
      ] },
    ],
  },
  encryption: {
    title: "Addresses & encryption",
    certificate: true,
    sections: [
      { title: "Domain & certificate", fields: [
        { key: "tls.domains", label: "Domain names", type: "list", placeholder: "dns.example.com", help: "Host names whose A or AAAA records point here, such as dns.example.com, for DoH, DoT, and DoQ. One per line; the first is shown to clients. Empty: no encrypted DNS.",
          then: (v) => {
            if (v["tls.domains"].length && v["tls.certificate"] === "off") v["tls.certificate"] = "acme";
            // a domain with no encrypted protocol on would do nothing: turn them on
            if (v["tls.domains"].length && !v["dot.listen"].length && !v["doq.listen"].length && !v["doh.https_listen"].length) Object.assign(v, encryptedListen(v["server.listen"]));
            // no domain, no encrypted DNS
            if (!v["tls.domains"].length && v["tls.certificate"] === "acme") Object.assign(v, { "tls.certificate": "off", "dot.listen": [], "doq.listen": [], "doh.https_listen": [] });
          } },
        { key: "tls.certificate", label: "Certificate", type: "select", options: [["acme", "Let's Encrypt (ACME, automatic)"], ["files", "Certificate files"], ["off", "None (no encrypted DNS)"]], help: "Where the certificate comes from. One certificate serves DoH, DoT, and DoQ." },
        { key: "tls.email", label: "ACME account email (optional)", type: "text", help: "Contact address registered with the ACME account.", show: (v) => v["tls.certificate"] === "acme" },
        { key: "tls.challenge", label: "ACME challenge", type: "select", options: [["", "Automatic (recommended)"], ["tls-alpn-01", "TLS-ALPN-01 (port 443)"], ["http-01", "HTTP-01 (port 80)"]], help: "How the domain is verified at each issuance and renewal. Automatic: TLS-ALPN on port 443 when DoH uses it, otherwise HTTP on port 80. The port must be reachable from the internet.", show: (v) => v["tls.certificate"] === "acme" },
        { key: "tls.ip_addresses", label: "Include IP addresses", type: "bool", help: "Lets clients upgrade to encrypted DNS automatically (DDR). Such certificates are renewed every few days.", show: (v) => v["tls.certificate"] === "acme" },
        { key: "tls.http_challenge_listen", adv: true, label: "HTTP challenge listener", type: "text", help: "Where the ACME HTTP challenge on port 80 is answered, such as :80.", show: (v) => v["tls.certificate"] === "acme" && v["tls.challenge"] !== "tls-alpn-01" },
        { key: "tls.acme_directory", adv: true, label: "ACME directory", type: "text", help: "The certificate authority\u2019s ACME directory URL. Let\u2019s Encrypt unless your organization runs its own ACME CA.", show: (v) => v["tls.certificate"] === "acme" },
        { key: "tls.cert_file", label: "Certificate file", type: "text", help: "PEM file with the full chain; reloaded when it changes.", show: (v) => v["tls.certificate"] === "files" },
        { key: "tls.key_file", label: "Private key file", type: "text", help: "PEM private key. The dnsnova user must be able to read it.", show: (v) => v["tls.certificate"] === "files" },
      ] },
      { title: "Listeners & protocols", fields: [
        { key: "server.listen", label: "Unencrypted DNS listeners", type: "list", help: "DNS over UDP and TCP, port 53 (devices and routers cannot use another). List each address rather than 0.0.0.0, and keep 127.0.0.1:53 for this host. For encrypted DNS only, use 127.0.0.1:53 alone." },
        { key: "dot.listen", label: "DoT listeners", type: "listen", port: 853, help: "DNS over TLS, TCP 853: Android Private DNS, iOS, and most routers." },
        { key: "doq.listen", label: "DoQ listeners", type: "listen", port: 853, help: "DNS over QUIC, UDP 853: lower latency on mobile networks; fewer clients support it." },
        { key: "doh.https_listen", label: "DoH listeners", type: "listen", port: 443, help: "DNS over HTTPS, TCP 443: browsers, Windows, and iOS profiles." },
        { key: "doh.http3", label: "DoH over HTTP/3", type: "bool", help: "UDP 443 on the same addresses: lower latency on mobile networks and lossy Wi-Fi. Where UDP 443 is blocked, clients use HTTP/2.", show: (v) => v["doh.https_listen"].length > 0 },
        { key: "ddr.enabled", label: "Discovery of Designated Resolvers (DDR)", type: "bool", help: "Clients querying over unencrypted DNS learn the encrypted endpoints and upgrade automatically (RFC 9462).", show: encryptedOn },
        { key: "doh.path", adv: true, label: "DoH path", type: "text", help: "Usually /dns-query." },
        { key: "status.enabled", label: "Public status page", type: "bool", help: "A page at https://domain/: endpoints, device setup steps, data retention, and a check that a device uses this resolver. No statistics." },
        { key: "doh.listen", adv: true, label: "Reverse proxy listener", type: "text", help: "Plain HTTP for a reverse proxy such as nginx or Caddy, such as 127.0.0.1:8053. Empty: off." },
        { key: "doh.trusted_proxies", adv: true, label: "Trusted reverse proxies", type: "list", help: "Networks, one per line, whose X-Real-IP header gives the client IP address; from anyone else it is ignored.", show: (v) => !!v["doh.listen"] },
      ] },
    ],
    extra: ["Addresses for clients"],
  },
  access: {
    title: "Access & limits",
    sections: [
      { title: "Access control", fields: [
        { key: "server.mode", label: "Access mode", type: "select", options: [["public", "Public: any client, rate-limited"], ["private", "Private: allowed client networks only"]], help: "Private mode answers nobody outside the allowed client networks, not even with an error." },
        { key: "access.allow", label: "Allowed client networks", type: "list", help: "Addresses or networks (CIDR), one per line.", show: (v) => v["server.mode"] === "private" },
        { key: "access.deny", label: "Denied clients", type: "list", help: "Addresses or networks that never get a response, in either mode, such as 203.0.113.7 or 198.51.100.0/24. One per line." },
      ] },
      { title: "Abuse protection", fields: [
        { key: "limits.rrl_rate", label: "Response rate limiting (RRL)", type: "number", help: "Identical responses per second to one network over UDP (responses for nonexistent names count together); prevents use of this server in reflection attacks. Clients at private and link-local addresses are not limited: responses to them cannot reach anyone on the internet. 0: off." },
        { key: "limits.rrl_slip", adv: true, label: "RRL slip", type: "number", help: "Of the responses over the limit, every Nth is sent truncated so legitimate clients retry over TCP (0: drop all).", show: (v) => v["limits.rrl_rate"] > 0 },
        { key: "server.cookies", label: "DNS Cookies (client side)", type: "bool", help: "Clients that return a valid server cookie prove their address and are exempt from response rate limiting (RFC 7873). Nodes sharing one address need the same secrets/cookie-secret file. Authoritative-side cookies are under DNS & upstreams." },
        { key: "limits.block_any", label: "Refuse ANY queries", type: "bool", help: "ANY queries are mostly used for amplification attacks; legitimate software does not need them." },
      ] },
      { title: "Rate & connection limits", fields: [
        { key: "limits.client_qps", label: "Per-client rate limit", type: "number", help: "Queries per second from one IP address (0: no limit). Mobile clients behind carrier-grade NAT often share one address." },
        { key: "limits.prefix_qps", label: "Per-network rate limit", type: "number", help: "Queries per second from one IPv4 /24 or IPv6 /48 (0: no limit)." },
        { key: "limits.global_qps", label: "Server-wide rate limit", type: "number", help: "Queries per second in total (0: no limit)." },
        { key: "limits.client_burst", adv: true, label: "Per-client burst", type: "number", help: "Queries allowed in a short burst above the per-client rate." },
        { key: "limits.prefix_burst", adv: true, label: "Per-network burst", type: "number", help: "Queries allowed in a short burst above the per-network rate." },
        { key: "server.proxy_protocol", adv: true, label: "PROXY protocol sources", type: "list", help: "Load balancers that send the PROXY protocol header, one per line (such as 10.0.0.5/32), so client IP addresses are preserved. Required from them. Not for DoQ or HTTP/3." },
        { key: "limits.tcp_connections", adv: true, label: "Maximum TCP connections", type: "number", help: "Open TCP, DoT, and DoH connections at most; each phone using DoT keeps one open. About 25 KB of memory each." },
        { key: "limits.client_connections", adv: true, label: "Connections per client", type: "number", help: "Open connections from one IPv4 address or IPv6 /56 at most, across every protocol (0: no limit)." },
        { key: "limits.quic_connections", adv: true, label: "Maximum QUIC connections", type: "number", help: "Open DoQ and HTTP/3 connections at most. About 70 KB of memory each." },
        { key: "limits.tcp_pipeline", adv: true, label: "Pipelined queries per connection", type: "number", help: "Queries processed concurrently on one TCP or DoT connection. A DoQ or HTTP/3 connection, like DoH over HTTP/2, may have 250 in flight." },
        { key: "limits.tcp_idle_timeout", adv: true, label: "Idle connection timeout", type: "text", help: "Such as 10s; applies to QUIC connections too." },
        { key: "limits.udp_max_size", adv: true, label: "Maximum UDP response size", type: "number", help: "Bytes (512 to 4096). Larger responses are truncated so clients retry over TCP; 1232 avoids IP fragmentation." },
        { key: "limits.upstream_concurrency", adv: true, label: "Outstanding upstream queries", type: "number", help: "Queries waiting on upstream resolvers or authoritative name servers at most." },
        { key: "limits.zone_concurrency", adv: true, label: "Outstanding queries per zone", type: "number", help: "Queries waiting on one zone\u2019s authoritative name servers at most, so a slow or attacked zone cannot hold up the rest." },
      ] },
    ],
  },
  alerts: {
    title: "Alerts",
    alerts: true,
    sections: [
      { title: "Notifications", fields: [
        { key: "alerts.enabled", label: "Alerts", type: "bool", help: "Notify the destinations above when a condition fires and again when it resolves. Off: nothing is evaluated or sent." },
        { key: "alerts.repeat", label: "Repeat interval", type: "text", help: "While a condition persists, notify again this often, such as 4h (0s: once).", show: (v) => v["alerts.enabled"] },
        { key: "alerts.nodes", label: "Cluster-wide alerts", type: "bool", help: "This primary also sends its followers\u2019 alerts and reports a node that stops reporting in. Off: each node\u2019s alerts appear only on that node.", show: (v) => v["alerts.enabled"] && state.cluster && state.cluster.role === "primary" },
      ] },
      { title: "Alert conditions", fields: [
        { key: "alerts.upstream_down_for", label: "Resolution down for", type: "text", help: "Every upstream resolver failing or, with recursion, no authoritative name server responding (or DNS interception detected). Critical. Such as 30s.", show: (v) => v["alerts.enabled"] },
        { key: "alerts.upstream_failing_for", label: "Upstream resolver failing for", type: "text", help: "At least half of one upstream resolver\u2019s queries fail while others respond. Such as 5m.", show: (v) => v["alerts.enabled"] && !v["recursion.enabled"] },
        { key: "alerts.servfail_ratio", label: "SERVFAIL ratio", type: "number", help: "Alert when this share of responses over five minutes is SERVFAIL, such as 0.05 for 5% (0: off). DNSSEC validation failures are counted separately.", show: (v) => v["alerts.enabled"] },
        { key: "alerts.servfail_min_queries", adv: true, label: "SERVFAIL minimum volume", type: "number", help: "Responses within five minutes before the ratio counts, so a quiet server does not alert on a handful.", show: (v) => v["alerts.enabled"] },
        { key: "alerts.servfail_for", adv: true, label: "SERVFAIL duration", type: "text", help: "How long the ratio must stay above the threshold.", show: (v) => v["alerts.enabled"] },
        { key: "alerts.latency_p95", label: "p95 response time", type: "text", help: "Alert when the 95th-percentile response time of uncached queries over five minutes exceeds this threshold, such as 500ms (0s: off). The percentile is estimated from response-time buckets.", show: (v) => v["alerts.enabled"] },
        { key: "alerts.latency_min_queries", adv: true, label: "p95 minimum volume", type: "number", help: "Uncached queries within five minutes before the threshold counts.", show: (v) => v["alerts.enabled"] },
        { key: "alerts.latency_for", adv: true, label: "p95 duration", type: "text", help: "How long the threshold must be exceeded.", show: (v) => v["alerts.enabled"] },
        { key: "alerts.dnssec_failures", label: "DNSSEC validation failures", type: "number", help: "Validation failures within five minutes that trigger an alert naming the domains (0: off).", show: (v) => v["alerts.enabled"] && v["recursion.enabled"] && v["recursion.dnssec"] },
        { key: "alerts.cert_warn_days", label: "Certificate expiration warning", type: "number", help: "Days before the certificate expires (0: off). Renewal failures are always reported.", show: (v) => v["alerts.enabled"] && v["tls.certificate"] !== "off" },
        { key: "alerts.cert_critical_days", adv: true, label: "Certificate expiration critical", type: "number", help: "Days before expiration when the alert becomes critical.", show: (v) => v["alerts.enabled"] && v["tls.certificate"] !== "off" },
      ] },
    ],
  },
  logs: {
    title: "Logs & statistics",
    sections: [
      { title: "Statistics", action: ["Clear statistics", async () => { await api("POST", "/stats/clear"); toast("Statistics cleared"); }], fields: [
        { key: "stats.retention", label: "Statistics retention", type: "select", options: [["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"]], help: "Held in memory only, so a restart clears them: counts, response times, and domain rankings, never client IP addresses." },
        { key: "stats.domain_lists", label: "Domain lists", type: "bool", help: "Top Domains and Not Found on the overview: names and counts only, in memory. A public server lists a domain once 5 networks have asked for it within an hour." },
        { key: "stats.per_client", label: "Per-client statistics (private mode)", type: "bool", help: "Each device\u2019s queries and blocked lookups, on the Clients page. In memory only; never on a public server." },
      ] },
      { title: "Query archive", fields: [
        { key: "log.query_days", label: "Archived query retention", type: "days", choices: QUERY_DAYS, help: "Every query is written to disk (data_dir/querylog, one file per UTC day, compressed after the day) for audit and incident response. Turning off query archiving deletes the archived files. The public status page shows that it is on." },
        { key: "log.query_full_ip", label: "Archive full client IP addresses", type: "bool", help: "Normally the last part is masked (203.0.113.x). Full addresses identify the client.", show: (v) => v["log.query_days"] > 0 },
      ] },
      { title: "dnstap export", fields: [
        { key: "dnstap.target", label: "Collector address", type: "text", placeholder: "unix:/run/vector/dnstap.sock", help: "Every query and response as dnstap to a collector such as Vector, dnscollector, or a SIEM: unix:/path/to/socket (under /run, not /tmp: the service has a private /tmp) or tcp:host:port. Empty: off. Export never delays a response; while the collector is unavailable, messages are dropped and counted. The public status page shows that it is on." },
        { key: "dnstap.queries", label: "Client queries", type: "bool", help: "Export each query as received (CLIENT_QUERY).", show: (v) => !!v["dnstap.target"] },
        { key: "dnstap.responses", label: "Client responses", type: "bool", help: "Export each response as sent (CLIENT_RESPONSE), with the response time.", show: (v) => !!v["dnstap.target"] },
        { key: "dnstap.full_ip", label: "Full client IP addresses", type: "bool", help: "Normally only the network is exported (203.0.113.0, 2001:db8:1::).", show: (v) => !!v["dnstap.target"] },
      ] },
    ],
    extra: ["Clear statistics"],
  },
  admin: {
    title: "Admin",
    sections: [
      { title: "Admin & metrics listeners", fields: [
        { key: "admin.listen", label: "Admin listener", type: "text", help: "127.0.0.1:7000: through an SSH tunnel only (most secure). :7000: also from other hosts, with a password: from allowed networks in private mode, over HTTPS only on a public resolver." },
        { key: "metrics.listen", label: "Metrics listener", type: "text", help: "Prometheus metrics and the health check endpoint. Keep it on a private address." },
      ] },
      { title: "Host-only settings", note: "These decide where data is stored, which commands run, and where queries are sent from, so they can be changed only in the host configuration file (below, or on the host). Each node keeps its own.", fields: [
        { key: "server.data_dir", label: "Data directory", type: "info", mono: true, help: "The cache file, query archive, newly observed domain hashes, and secrets are stored here. Takes effect after a restart." },
        { key: "cluster.role", label: "Cluster role", type: "info", fmt: (v, all) => v ? (v === "primary" ? "Primary" : "Follower") + (all["cluster.name"] ? " \u00b7 " + all["cluster.name"] : "") : "On its own", link: ["Nodes", "#/nodes"], help: "Several DNSNova nodes sharing one configuration ([cluster])." },
        { key: "anycast.enabled", label: "Anycast", type: "info", fmt: (v) => v ? "On" : "Off", link: ["Nodes", "#/nodes"], help: "Announce this node\u2019s service address by BGP and withdraw it while the node is unhealthy ([anycast]). Runs the commands set in the file." },
        { key: "locality.exits", label: "Private locality exits", type: "info", fmt: (v) => v.length ? v.map((x) => x.split(/\s+/)[0]).join(", ") : "None", link: ["Private locality", "#/locality"], help: "Where queries for distant clients are sent from ([locality]). Turned on and off under DNS & upstreams \u203a Answer location." },
      ] },
    ],
    extra: ["Password", "Two-step verification", "Configuration history", "Edit the configuration file"],
  },
};

const PAGES_BY_ROUTE = {
  overview, upstreams: upstreamsPage, querylog: queryLogPage, clients: clientsPage, newdomains: newDomainsPage, nodes: nodesPage, dnssec: dnssecPage, locality: localityPage, "tools/trace": tracePage, "tools/lookup": lookupPage, "tools/guide": guidePage,
  "settings/dns": (m) => settingsPage(m, "dns"),
  "settings/encryption": (m) => settingsPage(m, "encryption"),
  "settings/filter": (m) => settingsPage(m, "filter"),
  "settings/access": (m) => settingsPage(m, "access"),
  "settings/alerts": (m) => settingsPage(m, "alerts"),
  "settings/logs": (m) => settingsPage(m, "logs"),
  "settings/admin": (m) => settingsPage(m, "admin"),
};

async function settingsPage(main, id) {
  const page = SETTINGS[id];
  // this visit: a response or an Apply that comes back after the user
  // left draws and registers nothing
  const nav = state.nav, here = route();
  const current = () => state.nav === nav;
  const focus = focusParam(location.hash);
  if (focus) {
    state.focusKey = focus;
    history.replaceState(null, "", "#/" + route()); // once: not again after Apply reloads the page
  }
  main.classList.add("narrow");
  main.append(pageHead(page.title, "Settings"));
  if (state.cluster && state.cluster.role === "follower") {
    main.append(h("p", { class: "notice warn" }, "This node follows ", h("strong", null, state.cluster.primary_name || state.cluster.primary),
      ": settings are changed there and reach this node within seconds. Settings for this node only (its addresses, for example) go in its own configuration file. See ", h("a", { href: "#/nodes" }, "Nodes"), "."));
  }
  const holder = h("div", { style: { display: "flex", flexDirection: "column", gap: "18px" } }, h("p", { class: "muted" }, "Loading…"));
  main.append(holder);
  let cfg;
  try {
    cfg = await api("GET", "/config");
    if (!current()) return;
  } catch (e) {
    if (!current()) return;
    if (e.status !== 401) fill(holder, errorBox(e));
    return;
  }
  const cur = Object.fromEntries(cfg.settings.map((x) => [x.key, x.value]));
  // forced: fields shown on request (a search result, a link) although
  // other settings make them have no effect; they stay shown, with a note
  const form = { hash: cfg.hash, cur, val: { ...cur }, rows: {}, problems: {}, invalid: {}, forced: new Set() };
  const follower = state.cluster && state.cluster.role === "follower";
  const parts = [];
  if (page.certificate) parts.push(await certificateCard());
  if (page.filterStatus) parts.push(await filterCard(), whyCard());
  const alertParts = page.alerts ? await alertCards(nav) : null;
  if (!current()) return;
  if (alertParts) parts.push(alertParts.status, alertParts.history, alertParts.destinations);
  const sectionCards = [], advFolds = [];
  for (const sec of page.sections) {
    const card = h("section", { class: "card pad0", "aria-label": sec.title },
      h("div", { class: "pagehead", style: { margin: "12px 0 4px" } }, h("h2", null, sec.title),
        sec.action ? h("button", { type: "button", class: "btn small", onclick: async () => { try { await sec.action[1](); } catch (e) { toast(e.message, "err"); } } }, sec.action[0]) : null),
      sec.note ? h("p", { class: "small muted", style: { margin: "0 0 4px" } }, sec.note) : null);
    // rarely changed settings fold away under "Advanced", whose line names
    // them with their values, so nothing is hidden behind it
    const advNames = h("span", { class: "advnames" });
    const adv = h("details", { class: "adv" }, h("summary", null, h("span", { class: "advlabel" }, "Advanced"), advNames));
    for (const f of sec.fields) {
      const row = fieldRow(f, form, () => { refresh(); });
      form.rows[f.key] = { f, row };
      (f.adv ? adv : card).append(row.el);
    }
    if (sec.fields.some((f) => f.adv)) {
      card.append(adv);
      advFolds.push([adv, advNames, sec.fields.filter((f) => f.adv)]);
    }
    sectionCards.push([card, sec]);
    parts.push(card);
  }
  // a follower's settings come from the primary: shown, not edited here
  // (refresh keeps every control disabled)
  if (follower) for (const [card] of sectionCards) card.classList.add("readonly");
  if (id === "encryption") parts.push(clientAddresses(cur));
  const review = h("section", { class: "review", "aria-live": "polite", "aria-label": "Changes" });
  parts.push(review);
  const file = id === "admin" ? fileCard(cfg.hash) : null;
  if (id === "admin") parts.push(...accountCards(), historyCard(), file);
  fill(holder, ...parts);

  let previewSeq = 0;
  const refresh = () => {
    const visible = (f) => !f.show || f.show(form.val) || form.forced.has(f.key);
    for (const { f, row } of Object.values(form.rows)) {
      row.el.hidden = !visible(f);
      const idle = form.forced.has(f.key) && f.show && !f.show(form.val);
      let note = row.el.querySelector(".condnote");
      if (idle && !note) (row.el.querySelector(".text") || row.el).append(note = h("p", { class: "condnote" }, "No effect with the other settings on this page as they are now."));
      if (note) note.hidden = !idle;
      row.sync();
      if (follower) for (const c of row.el.querySelectorAll("input,select,textarea,button")) c.disabled = true;
    }
    // a section whose fields are all hidden is hidden too
    for (const [card, sec] of sectionCards) card.hidden = !sec.fields.some(visible);
    for (const [adv, names, fields] of advFolds) {
      const shown = fields.filter(visible);
      adv.hidden = !shown.length;
      names.textContent = advSummary(shown, form.val);
    }
    drawReview();
  };
  const changed = () => changedValues(form.cur, form.val);
  const drawReview = async () => {
    const seq = ++previewSeq;
    const set = changed();
    const n = Object.keys(set).length;
    const inv = form.invalid || {};
    const invKeys = Object.keys(inv);
    const hasDraft = n > 0 || invKeys.length > 0;
    const discard = h("button", { type: "button", class: "btn", disabled: !hasDraft, onclick: () => { form.val = { ...form.cur }; form.problems = {}; if (form.invalid) form.invalid = {}; Object.values(form.rows).forEach((r) => r.row.reset()); refresh(); } }, "Discard");
    // while the preview is checked the button says so instead of looking
    // faded, which read as "cannot be pressed"
    const apply = h("button", { type: "button", class: "btn primary busy", disabled: true }, "Checking…");
    const list = h("div");
    review.className = "review" + (hasDraft ? " dirty" : "");
    review.hidden = !hasDraft;
    fill(review, h("div", { class: "head" }, h("h2", null, invKeys.length ? "Fix invalid inputs before applying" : n ? `${n} change${n === 1 ? "" : "s"} to apply` : "No unsaved changes"), discard, apply), list,
      h("div", { class: "small muted" }, "Applies without a restart. The previous settings are kept in Admin › Configuration history."));
    if (invKeys.length) {
      setProblems(Object.fromEntries(invKeys.map((k) => [k, [inv[k]]])));
      apply.classList.remove("busy");
      apply.textContent = "Apply";
      apply.title = "Fix the problems shown first";
      return;
    }
    if (!n) { setProblems({}); return; }
    await new Promise((r) => setTimeout(r, 250)); // typing: check once it pauses
    if (!current() || seq !== previewSeq) return;
    try {
      const p = await api("POST", "/config/preview", { hash: form.hash, set });
      if (!current() || seq !== previewSeq) return;
      setProblems({});
      const m = p.changes.length;
      review.querySelector("h2").textContent = `${m} change${m === 1 ? "" : "s"} to apply`;
      fill(list, changeList(p.changes, labelOf), p.warnings.length ? h("ul", { class: "small warn", style: { margin: 0 } }, p.warnings.map((x) => h("li", null, x))) : null,
        p.restart_required.length ? h("p", { class: "small warn" }, "Takes effect after a restart: " + p.restart_required.join(", ")) : null);
      apply.disabled = false;
      apply.classList.remove("busy");
      apply.textContent = "Apply";
      apply.onclick = async () => {
        apply.disabled = true;
        try {
          const r = await api("PATCH", "/config", { hash: form.hash, set });
          toast(`Saved ${r.changes.length} change${r.changes.length === 1 ? "" : "s"}`);
          if (!current()) return; // saved; the page now open is another
          if (JSON.stringify(changed()) === JSON.stringify(set) && !(file && file.dirty())) return state.reloadPage();
          // edited while it was applied (or raw file editor has unsaved text):
          // what was applied is now current, later edits stay unsaved
          form.cur = { ...form.cur, ...set };
          form.hash = r.hash;
          refresh();
          if (file && file.dirty()) toast("Saved settings. Your unsaved edits in the configuration file editor were kept.");
        } catch (e) {
          if (!current()) return toast(e.message, "err");
          showApplyError(e, list);
          apply.disabled = false;
        }
      };
    } catch (e) {
      if (!current() || seq !== previewSeq) return;
      apply.classList.remove("busy");
      apply.textContent = "Apply";
      apply.title = "Fix the problems shown first";
      showApplyError(e, list);
    }
  };
  const showApplyError = (e, list) => {
    const probs = {};
    for (const p of e.data.problems || []) if (p.key) (probs[p.key] ||= []).push(p.message);
    setProblems(probs);
    if (e.status === 409 && e.data.follower) {
      fill(list, h("p", { class: "notice warn" }, "This node follows ", h("strong", null, (state.cluster && (state.cluster.primary_name || state.cluster.primary)) || "a cluster primary"),
        ": change these settings there. Settings for this node only go in its own configuration file."));
    } else if (e.status === 409) {
      fill(list, h("p", { class: "notice warn" }, "The configuration was changed elsewhere since this page was opened. ",
        h("button", { type: "button", class: "btn small", onclick: () => { if (!changed() || !Object.keys(changed()).length || confirm("Reload the current configuration and discard your unsaved changes?")) state.reloadPage(); } }, "Reload")));
    } else {
      fill(list, problemsBox(e, labelOf));
    }
  };
  const setProblems = (probs) => {
    for (const [k, { row }] of Object.entries(form.rows)) {
      row.problem(probs[k]);
      if (probs[k]) row.el.closest("details")?.setAttribute("open", ""); // show a problem in Advanced
    }
  };
  const labelOf = (k) => form.rows[k]?.f.changeLabel || form.rows[k]?.f.label || k;
  refresh();
  const focusOn = (key) => {
    if (form.rows[key]) {
      const el = form.rows[key].row.el;
      form.forced.add(key); // shown on request, in a section otherwise hidden too
      refresh();
      el.closest("details")?.setAttribute("open", "");
      el.scrollIntoView({ block: "center" });
      el.classList.remove("flash");
      void el.offsetWidth; // restart the highlight
      el.classList.add("flash");
      el.querySelector("input,select,textarea,button")?.focus({ preventScroll: true });
      return;
    }
    const card = [...main.querySelectorAll("[data-focus]")].find((e) => e.dataset.focus === key);
    if (card) {
      card.querySelector("details:not([open])")?.setAttribute("open", ""); // what was asked for, shown
      card.scrollIntoView({ block: "center" });
      card.classList.add("flash");
    }
  };
  if (state.focusKey) focusOn(state.focusKey);
  state.focusKey = null;
  state.settingsView = {
    route: here,
    title: page.title,
    focus: focusOn,
    formDirty: () => Object.keys(changed()).length + Object.keys(form.invalid || {}).length,
    dirty: () => Object.keys(changed()).length + Object.keys(form.invalid || {}).length + (file && file.dirty() ? 1 : 0),
  };
}

// advSummary names the settings folded under "Advanced", with their values
// when set: "Minimum TTL 0s · Maximum TTL 24h · Own root servers · 1 more".
function advSummary(fields, val, n = 3) {
  const parts = fields.slice(0, n).map((f) => { const v = shortValue(f, val[f.key]); return v ? `${f.label} ${v}` : f.label; });
  if (fields.length > n) parts.push(`${fields.length - n} more`);
  return parts.join(" \u00b7 ");
}

// shortValue: a setting's value in a few characters.
function shortValue(f, v) {
  if (f.type === "bool") return v ? "on" : "off";
  if (Array.isArray(v)) return v.length === 0 ? "" : v.length === 1 ? clip(String(v[0]), 22) : `(${v.length})`;
  if (v === "" || v === null || v === undefined) return "";
  if (f.type === "select") {
    const o = (f.options || []).find(([x]) => x === v);
    return o ? clip(o[1], 22) : String(v);
  }
  return clip(String(v), 22);
}

function clip(t, n) {
  return t.length > n ? t.slice(0, n - 1) + "\u2026" : t;
}

function fieldRow(f, form, onchange) {
  const id = "f-" + f.key.replace(/\./g, "-");
  const prob = h("div", { class: "problem", id: id + "-err" });
  // f.then may adjust other fields after this one changes
  const set = (v) => { form.val[f.key] = v; if (f.then) f.then(form.val); onchange(); };
  let ctl, below = null, sync = () => {}, reset;
  const v = form.val[f.key];
  switch (f.type) {
    case "bool": {
      ctl = h("button", { type: "button", class: "switch", role: "switch", id, "aria-checked": String(!!v), "aria-label": f.label, onclick: () => set(!form.val[f.key]) });
      sync = () => ctl.setAttribute("aria-checked", String(!!form.val[f.key]));
      reset = sync;
      break;
    }
    case "listen": {
      const sw = h("button", { type: "button", class: "switch", role: "switch", id, "aria-label": f.label });
      const addrs = h("div", { class: "small muted mono addrlist" });
      const ta = h("textarea", { "aria-label": f.label + " addresses" });
      ta.value = v.join("\n");
      ta.addEventListener("input", () => set(lines(ta.value)));
      sw.addEventListener("click", () => {
        if (form.val[f.key].length) set([]);
        else {
          // the plain DNS addresses, except this machine's own (127.0.0.1 keeps
          // plain DNS local; encrypted DNS still has to be reachable)
          const hosts = (form.val["server.listen"] || []).map(hostOf).filter((x) => x && !/^(127\.|::1$|localhost$)/.test(x));
          set((hosts.length ? hosts : ["0.0.0.0"]).map((x) => withPort(x, f.port)));
          ta.value = form.val[f.key].join("\n");
        }
      });
      sync = () => {
        const on = form.val[f.key].length > 0;
        sw.setAttribute("aria-checked", String(on));
        addrs.replaceChildren(...form.val[f.key].map((a) => h("div", null, a)));
        addrs.hidden = !on;
        if (document.activeElement !== ta) ta.value = form.val[f.key].join("\n");
      };
      reset = sync;
      // the switch beside the label; the addresses, one to a line, under
      // both with the row's whole width (IPv6 addresses are long)
      ctl = sw;
      below = h("div", { class: "listenaddrs" }, addrs, h("details", null, h("summary", null, "Addresses"), ta), prob);
      break;
    }
    case "select": {
      ctl = h("select", { id, onchange: () => set(ctl.value) }, f.options.map(([val, label]) => h("option", { value: val }, label)));
      if (!f.options.some(([val]) => val === v)) ctl.append(h("option", { value: v }, v));
      ctl.value = v;
      reset = () => { ctl.value = form.val[f.key]; };
      sync = () => { if (ctl.value !== form.val[f.key]) ctl.value = form.val[f.key]; };
      break;
    }
    case "list": {
      ctl = h("textarea", { id, spellcheck: "false", placeholder: f.placeholder || null });
      ctl.value = v.join("\n");
      ctl.addEventListener("input", () => set(lines(ctl.value)));
      reset = () => { ctl.value = form.val[f.key].join("\n"); };
      break;
    }
    case "groups": {
      ctl = groupsEditor(id, v, set);
      reset = () => ctl.load(form.val[f.key]);
      break;
    }
    case "days": {
      // the usual lengths, or "Custom…" with a number of days of one's own
      const sel = h("select", { id }, f.choices.map(([d, t]) => h("option", { value: String(d) }, t)), h("option", { value: "custom" }, "Custom…"));
      const num = h("input", { type: "number", min: "0", step: "1", inputmode: "numeric", "aria-label": f.label + " (days)", style: { maxWidth: "110px" } });
      const own = h("div", { style: { display: "flex", alignItems: "center", gap: "6px" } }, num, h("span", { class: "small muted" }, "days"));
      let custom = daysChoice(v, f.choices) === "custom";
      const draw = () => {
        const d = form.val[f.key];
        sel.value = custom ? "custom" : String(d);
        own.hidden = !custom;
        if (custom && document.activeElement !== num) num.value = d || "";
      };
      sel.addEventListener("change", () => {
        custom = sel.value === "custom";
        if (custom) {
          draw();
          if (!/^\d+$/.test(num.value)) {
            if (form.invalid) form.invalid[f.key] = "Enter a whole number of days (0 or more).";
            onchange();
          }
          num.focus();
        } else {
          if (form.invalid) delete form.invalid[f.key];
          set(Number(sel.value));
        }
      });
      num.addEventListener("input", () => {
        if (/^\d+$/.test(num.value)) {
          if (form.invalid) delete form.invalid[f.key];
          set(Number(num.value));
        } else {
          if (form.invalid) form.invalid[f.key] = "Enter a whole number of days (0 or more).";
          onchange();
        }
      });
      sync = draw;
      reset = () => { if (form.invalid) delete form.invalid[f.key]; custom = daysChoice(form.val[f.key], f.choices) === "custom"; draw(); };
      draw();
      ctl = h("div", { style: { display: "flex", flexDirection: "column", gap: "6px", width: "100%" } }, sel, own);
      break;
    }
    case "where": {
      // three ways to place answers, as one choice: off, one network
      // (ecs.address), or private locality (locality.enabled, whose exits
      // are in the configuration file)
      const exits = form.cur["locality.exits"] || [];
      const radios = {};
      const privNote = h("span", { class: "small" });
      const choice = (m, title, desc, extra) => {
        const r = h("input", { type: "radio", name: id, value: m });
        r.addEventListener("change", () => pick(m));
        radios[m] = r;
        return h("label", { class: "wopt" }, r, h("span", { class: "ctext" }, h("strong", null, title), h("span", { class: "small muted" }, desc), extra || null));
      };
      const pick = (m) => {
        form.val["@where"] = m;
        form.val["locality.enabled"] = m === "private";
        // EDNS Client Subnet: each client's own network, unless one for
        // all was chosen (now, or before)
        const fixed = m === "ecs" && (form.val["@ecs"] === "fixed" || (!form.cur["ecs.client_networks"] && !!form.cur["ecs.address"]));
        form.val["ecs.client_networks"] = m === "ecs" && !fixed;
        form.val["ecs.address"] = fixed ? form.val["ecs.address"] || form.cur["ecs.address"] || "" : "";
        if (fixed) form.val["@ecs"] = "fixed";
        onchange();
      };
      ctl = h("div", { class: "wopts", role: "radiogroup", id, "aria-label": f.label },
        choice("off", "This server\u2019s location", "Default. Nothing about clients is sent. Best when clients are near this server."),
        choice("ecs", "Each client\u2019s network (EDNS Client Subnet)", "Authoritative name servers answer for a network sent with each query, the standard way (RFC 7871): each client\u2019s own, or one you choose."),
        choice("private", "Each client\u2019s location (private locality)", "Location-dependent names are also resolved as seen from the clients\u2019 locations, through exits, and each client gets the response for its own location. No client\u2019s address or network is sent.", privNote));
      sync = () => {
        const mode = whereMode(form.val);
        for (const [m, r] of Object.entries(radios)) r.checked = m === mode;
        const noRec = !form.val["recursion.enabled"];
        radios.private.disabled = mode !== "private" && (noRec || !exits.length);
        const names = exits.map((x) => x.split(/\s+/)[0]).join(", ");
        const howto = h("a", { href: PROJECT + "/blob/main/docs/private-locality.md", target: "_blank", rel: "noopener noreferrer" }, "how to set them up");
        if (!exits.length) fill(privNote, "Requires exits, configured in the host configuration file: relays near your clients, or networks that represent their locations (", howto, ").", noRec ? " Also requires recursive resolution." : "");
        else if (noRec) fill(privNote, `${exits.length} exit${exits.length === 1 ? "" : "s"} configured (${names}). Requires recursive resolution.`);
        else fill(privNote, `${exits.length} exit${exits.length === 1 ? "" : "s"}: ${names}. `, h("a", { href: "#/locality" }, mode === "private" ? "View exit status" : "About private locality"), ".");
      };
      reset = sync;
      break;
    }
    case "ecsmode": {
      // with EDNS Client Subnet: each client's own network
      // (ecs.client_networks), or one for all (ecs.address)
      const radios = {};
      const ownDesc = h("span", { class: "small muted" });
      const choice = (m, title, desc) => {
        const r = h("input", { type: "radio", name: id, value: m });
        r.addEventListener("change", () => pick(m));
        radios[m] = r;
        return h("label", { class: "wopt" }, r, h("span", { class: "ctext" }, h("strong", null, title), desc));
      };
      const pick = (m) => {
        form.val["@ecs"] = m;
        form.val["ecs.client_networks"] = m === "own";
        form.val["ecs.address"] = m === "fixed" ? form.val["ecs.address"] || form.cur["ecs.address"] || "" : "";
        onchange();
        if (m === "fixed") setTimeout(() => document.getElementById("f-ecs-address")?.focus(), 0);
      };
      ctl = h("div", { class: "wopts", role: "radiogroup", id, "aria-label": f.label },
        choice("own", "Each client\u2019s own network", ownDesc),
        choice("fixed", "One network for all clients", h("span", { class: "small muted" }, "A network you choose, such as where most clients are. Clients\u2019 addresses and networks are never sent.")));
      sync = () => {
        const mode = ecsMode(form.val);
        for (const [m, r] of Object.entries(radios)) r.checked = m === mode;
        const b4 = form.val["ecs.ipv4_prefix"] || 24, b6 = form.val["ecs.ipv6_prefix"] || 56;
        const to = form.val["recursion.enabled"] ? "authoritative name servers" : "upstream resolvers";
        fill(ownDesc, `Each client gets the response for its own network. Its network (IPv4 /${b4}, IPv6 /${b6}), never its full address, is sent to ${to}, which see it. Clients on private networks, and queries that ask for none, send none.`);
      };
      reset = sync;
      break;
    }
    case "info": {
      // set in the configuration file only: shown, not changed here
      const all = form.val;
      ctl = h("div", { class: "info" }, h("span", { class: f.mono ? "mono" : null, id }, f.fmt ? f.fmt(v, all) : Array.isArray(v) ? v.join(", ") || "none" : String(v) || "\u2013"),
        f.link ? h("a", { class: "btn small", href: f.link[1] }, f.link[0]) : null);
      reset = () => {};
      break;
    }
    case "number": {
      ctl = h("input", { type: "number", id, value: v, step: "any", inputmode: "decimal" });
      ctl.addEventListener("input", () => {
        const raw = ctl.value.trim();
        if (raw !== "" && Number.isFinite(Number(raw))) {
          if (form.invalid) delete form.invalid[f.key];
          set(Number(raw));
        } else {
          if (form.invalid) form.invalid[f.key] = "Enter a valid number.";
          onchange();
        }
      });
      reset = () => { if (form.invalid) delete form.invalid[f.key]; ctl.value = form.val[f.key]; };
      break;
    }
    default: {
      ctl = h("input", { type: "text", id, value: v, class: /listen|file|path|domains|address/.test(f.key) ? "mono" : null, spellcheck: "false", placeholder: f.placeholder || null });
      ctl.addEventListener("input", () => set(ctl.value));
      reset = () => { ctl.value = form.val[f.key]; };
    }
  }
  const inline = f.type === "bool" || f.type === "listen";
  const wide = f.type === "groups" || f.type === "where" || f.type === "ecsmode";
  const labelEl = ["bool", "listen", "where", "ecsmode", "info"].includes(f.type) ? h("span", { class: "label", id: id + "-l" }, f.label) : h("label", { for: id }, f.label);
  // a switch keeps its column narrow: its problem goes under the help
  // (listeners: under the addresses)
  const el = h("div", { class: "field" + (inline ? " inline" : "") + (wide ? " wide" : "") + (below ? " below" : ""), "data-key": f.key },
    h("div", { class: "text" }, labelEl, h("div", { class: "help", id: id + "-h" }, f.help), f.type === "bool" ? prob : null),
    h("div", { class: "ctl" }, ctl, inline ? null : prob), below);
  // the control described by the help and the problem ("where": the group)
  const target = ctl.matches?.("input,select,textarea,button,[role=radiogroup]") ? ctl : ctl.querySelector("button") || ctl.querySelector("select") || ctl;
  target.setAttribute("aria-describedby", id + "-h " + id + "-err");
  return {
    el, sync, reset,
    problem(msgs) {
      prob.textContent = (msgs || []).join(" ");
      target.setAttribute("aria-invalid", String(!!(msgs && msgs.length)));
    },
  };
}

// ---------- client groups ----------

// parseGroup reads one clients.groups entry: "name networks... [filter|nofilter] [block=a,b] [allow=c]".
function parseGroup(line) {
  const g = { name: "", nets: [], filter: "", block: [], allow: [] };
  const words = line.trim().split(/\s+/);
  g.name = words.shift() || "";
  for (const w of words) {
    const lw = w.toLowerCase();
    if (lw === "filter") g.filter = "on";
    else if (lw === "nofilter") g.filter = "off";
    else if (lw.startsWith("block=")) g.block.push(...w.slice(6).split(",").filter(Boolean));
    else if (lw.startsWith("allow=")) g.allow.push(...w.slice(6).split(",").filter(Boolean));
    else g.nets.push(w);
  }
  return g;
}

function groupLine(g) {
  const words = [g.name.trim(), ...g.nets];
  if (g.filter === "on") words.push("filter");
  if (g.filter === "off") words.push("nofilter");
  if (g.block.length) words.push("block=" + g.block.join(","));
  if (g.allow.length) words.push("allow=" + g.allow.join(","));
  return words.filter(Boolean).join(" ");
}

// groupsEditor edits clients.groups as cards; set receives the lines.
function groupsEditor(id, value, set) {
  const box = h("div", { class: "groups", id, role: "group" });
  let groups = [];
  const words = (s) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  const emit = () => set(groups.map(groupLine).filter(Boolean));
  const draw = () => {
    const cards = groups.map((g, i) => {
      const name = h("input", { type: "text", value: g.name, "aria-label": "Group name", placeholder: "finance", spellcheck: "false", class: "mono" });
      const nets = h("textarea", { "aria-label": "Networks", placeholder: "10.1.0.0/24\n10.1.1.5", spellcheck: "false", class: "mono" });
      nets.value = g.nets.join("\n");
      const filt = h("select", { "aria-label": "Filtering" }, [["", "As the address they use decides"], ["on", "Always filtered"], ["off", "Never filtered"]].map(([v, t]) => h("option", { value: v }, t)));
      filt.value = g.filter;
      const block = h("textarea", { "aria-label": "Blocked for this group", placeholder: "facebook.com\ntiktok.com", spellcheck: "false", class: "mono" });
      block.value = g.block.join("\n");
      const allow = h("textarea", { "aria-label": "Never blocked for this group", placeholder: "ads.partner.example", spellcheck: "false", class: "mono" });
      allow.value = g.allow.join("\n");
      name.addEventListener("input", () => { g.name = name.value.trim(); emit(); });
      nets.addEventListener("input", () => { g.nets = words(nets.value); emit(); });
      filt.addEventListener("change", () => { g.filter = filt.value; emit(); });
      block.addEventListener("input", () => { g.block = words(block.value); emit(); });
      allow.addEventListener("input", () => { g.allow = words(allow.value); emit(); });
      const lab = (t, el, hint) => h("label", { class: "gfield" }, h("span", { class: "small" }, t), el, hint ? h("span", { class: "small muted" }, hint) : null);
      return h("div", { class: "gcard" },
        h("div", { class: "ghead" }, lab("Name", name),
          h("button", { type: "button", class: "btn small danger", onclick: () => { groups.splice(i, 1); emit(); draw(); } }, "Remove")),
        h("div", { class: "ggrid" },
          lab("Networks or addresses", nets, "One per line. A device in several groups belongs to the narrowest."),
          lab("Filtering", filt, "Whether the block lists apply."),
          lab("Blocked for this group", block, "Domains, with everything under them; whatever the lists say."),
          lab("Never blocked for this group", allow, "Exempt from the lists and the rules above.")));
    });
    fill(box, ...cards,
      groups.length ? null : h("p", { class: "small muted", style: { margin: 0 } }, "No groups: every device is treated alike."),
      h("button", { type: "button", class: "btn small", onclick: () => { groups.push({ name: "", nets: [], filter: "", block: [], allow: [] }); draw(); box.querySelector(".gcard:last-of-type input")?.focus(); } }, "Add a group"));
  };
  box.load = (lines) => { groups = (lines || []).map(parseGroup); draw(); };
  box.load(value);
  return box;
}

// The label a setting has in the interface, for change lists.
function labelFor(key) {
  for (const page of Object.values(SETTINGS)) for (const sec of page.sections) for (const f of sec.fields) if (f.key === key) return f.label;
  return key;
}

const RETENTION_HOURS = { "24h": 24, "7d": 168, "30d": 720 };

// CHANGE_NOTES: what a change does beyond its value, said before it is
// applied (files deleted, what stays as it was).
const CHANGE_NOTES = {
  "log.query_days": (from, to) => from > 0 && !to ? "Deletes every archived query file."
    : from > to && to > 0 ? `Deletes the archived query files older than ${to} ${to === 1 ? "day" : "days"}.` : null,
  "log.query_full_ip": (from, to) => from && !to ? "Applies to queries archived from now on; files written until now keep full addresses until they are deleted." : null,
  "stats.retention": (from, to) => (RETENTION_HOURS[to] || 0) < (RETENTION_HOURS[from] || 0) ? "Drops the overview history older than that." : null,
  "stats.domain_lists": (from, to) => from && !to ? "Clears Top Domains and Not Found now; turned back on, they start empty." : null,
  "stats.per_client": (from, to) => from && !to ? "Clears per-client statistics from memory immediately." : null,
};

function changeList(changes, labelOf = labelFor) {
  return h("ul", { class: "changes" }, changes.map((c) => {
    const note = CHANGE_NOTES[c.key] && CHANGE_NOTES[c.key](c.from, c.to);
    return h("li", null,
      h("span", { class: "k" }, labelOf(c.key)), h("span", { class: "from" }, fmt.value(c.from)), h("span", { class: "muted", "aria-label": "changes to" }, "→"), h("span", { class: "to" }, fmt.value(c.to)),
      note ? h("span", { class: "note small warn" }, note) : null);
  }));
}

function problemsBox(e, labelOf = labelFor) {
  const probs = e.data?.problems || [];
  return h("div", { class: "notice err", role: "alert" }, h("strong", null, e.message),
    probs.length ? h("ul", { style: { margin: "6px 0 0" } }, probs.map((p) => h("li", null, (p.key ? labelOf(p.key) + ": " : "") + p.message + (p.line ? ` (line ${p.line})` : "")))) : null);
}

async function certificateCard() {
  const st = state.status || await api("GET", "/status");
  const c = st.certificate;
  const days = c.not_after ? Math.floor((new Date(c.not_after) - Date.now()) / 86400e3) : null;
  let line;
  if (c.ready) line = h("span", { class: days > 14 ? "ok" : "warn", style: { fontWeight: 600 } }, `Valid for ${days} more days`);
  else if (c.mode && c.mode !== "off") line = h("span", { class: "warn", style: { fontWeight: 600 } }, c.next_attempt ? "Pending issuance; next attempt " + fmt.time(c.next_attempt, "full") : "Not issued yet");
  else line = h("span", { class: "muted" }, "No certificate");
  return h("section", { class: "card", "aria-label": "Certificate status" },
    h("div", { class: "pagehead" }, h("h2", null, "Certificate status"), line),
    c.ready ? h("div", { class: "small muted" }, (c.names || []).join(", "), c.issuer ? " · " + c.issuer : "") : null,
    c.last_error ? h("p", { class: "small err", style: { margin: 0 } }, c.last_error) : null);
}

async function filterCard() {
  const st = (await api("GET", "/status")).filter;
  const head = st.enabled
    ? h("span", { class: "ok", style: { fontWeight: 600 } }, `${st.rules.toLocaleString()} rules in force`)
    : h("span", { class: "muted" }, "Off");
  const short = (src) => src.replace(/^https?:\/\//, "").replace(/^raw\.githubusercontent\.com\//, "");
  return h("section", { class: "card", "aria-label": "Filter status" },
    h("div", { class: "pagehead" }, h("h2", null, "Filter status"), head),
    st.enabled && (st.lists || []).length ? h("div", { class: "lists" }, st.lists.map((l) => h("div", { class: "listrow" },
      h("div", { class: "mono small ellipsis", title: l.source }, short(l.source)),
      h("div", { class: "small " + (l.error ? "warn" : "muted") },
        l.rules ? `${l.rules.toLocaleString()} rules` : "Not downloaded yet",
        l.updated ? " · updated " + fmt.time(l.updated, "full") : "",
        l.error ? " · " + l.error : "")))) : null,
    st.enabled ? null : h("p", { class: "small muted", style: { margin: 0 } }, "Enable it below. The standard endpoints are unaffected."));
}

// whyCard answers "which list blocks this?" for one domain.
function whyCard() {
  const name = h("input", { type: "text", class: "mono", placeholder: "ads.example.com", "aria-label": "Domain to check", spellcheck: "false", autocapitalize: "off" });
  name.style.maxWidth = "none";
  const out = h("div", { "aria-live": "polite" });
  const btn = h("button", { type: "submit", class: "btn" }, "Check filter decision");
  const short = (src) => src === "filter.block" ? "Custom rules › Blocklist" : src === "filter.allow" ? "Custom rules › Allowlist" : src.replace(/^https?:\/\//, "").replace(/^raw\.githubusercontent\.com\//, "");
  const items = (srcs) => h("ul", { class: "small", style: { margin: "4px 0 0", paddingLeft: "18px" } }, srcs.map((s) => h("li", { class: "mono ellipsis", title: s }, short(s))));
  return h("section", { class: "card", "aria-label": "Test a filtering rule" },
    h("h2", null, "Test a filtering rule"),
    h("p", { class: "small muted", style: { marginTop: 0 } }, "Which blocklists block a domain, and which rules allow it. Applies to filtered endpoints and to client groups that filter."),
    h("form", {
      class: "row", style: { alignItems: "center" }, onsubmit: async (ev) => {
        ev.preventDefault();
        if (!name.value.trim()) return;
        btn.disabled = true;
        fill(out, h("p", { class: "small muted" }, "Checking…"));
        try {
          const r = await api("POST", "/filter/why", { name: name.value });
          const d = name.value.trim().toLowerCase().replace(/\.$/, "");
          if (!r.enabled) fill(out, h("p", { class: "small muted" }, "Filtering is off."));
          else fill(out,
            h("p", { style: { margin: "8px 0 0" } }, h("strong", { class: r.blocked ? "warn" : "ok" }, r.blocked ? "Blocked" : "Not blocked"), " on the filtered service"),
            r.blocked_by.length ? h("div", { class: "small", style: { marginTop: "8px" } }, r.blocked ? "Blocked by" : "In the block rules of", items(r.blocked_by)) : null,
            r.allowed_by.length ? h("div", { class: "small", style: { marginTop: "8px" } }, "Let through by", items(r.allowed_by)) : null,
            r.blocked ? h("p", { style: { margin: "10px 0 0" } }, h("button", { type: "button", class: "btn small", onclick: async () => { try { await allowDomain(d); } catch (e) { toast(e.message, "err"); } } }, "Never block " + d)) : null);
        } catch (e) { fill(out, errorBox(e)); }
        btn.disabled = false;
      },
    }, h("div", { style: { flex: "1 1 220px" } }, name), btn), out);
}

// allowDomain adds a name to filter.allow (from the query log).
// blockDomain adds a name to filter.block (from the new domains page).
async function blockDomain(name) {
  const cfg = await api("GET", "/config");
  const cur = (cfg.settings.find((x) => x.key === "filter.block") || {}).value || [];
  if (cur.includes(name)) { toast(`${name} is already blocked`); return; }
  await api("PATCH", "/config", { hash: cfg.hash, set: { "filter.block": [...cur, name] } });
  toast(`${name} is blocked where filtering applies`);
}

async function allowDomain(name) {
  const cfg = await api("GET", "/config");
  const cur = (cfg.settings.find((x) => x.key === "filter.allow") || {}).value || [];
  if (cur.includes(name)) { toast(`${name} is already allowed`); return; }
  await api("PATCH", "/config", { hash: cfg.hash, set: { "filter.allow": [...cur, name] } });
  toast(`${name} will no longer be blocked`);
}

// allowPrivate adds a name to local.allow_private (from the query log): a
// public name the administrator gave a device on this network.
async function allowPrivate(name) {
  name = name.replace(/\.$/, "");
  const cfg = await api("GET", "/config");
  const cur = (cfg.settings.find((x) => x.key === "local.allow_private") || {}).value || [];
  if (cur.includes(name)) { toast(`${name} is already allowed`); return; }
  await api("PATCH", "/config", { hash: cfg.hash, set: { "local.allow_private": [...cur, name] } });
  toast(`${name} may now point into this network`);
}

// clientAddresses lists the addresses clients use, as the server works them
// out for the status page and the setup guide (ports other than the
// standard ones, DoH behind a reverse proxy): one source for all of them.
function clientAddresses(cur) {
  const box = h("div", { style: { display: "flex", flexDirection: "column", gap: "10px" } }, h("p", { class: "muted small", style: { margin: 0 } }, "Loading…"));
  (async () => {
    try {
      const info = await api("GET", "/guide");
      const rows = [];
      if (info.dot) rows.push(["DNS over TLS", info.dot]);
      if (info.doq) rows.push(["DNS over QUIC", info.doq]);
      if (info.doh) rows.push(["DNS over HTTPS", info.doh]);
      if (info.doh && cur["status.enabled"]) rows.push(["Status page", new URL(info.doh).origin + "/"]);
      fill(box, rows.length ? [rows.map(([k, v]) => h("div", { class: "copyrow" }, h("span", { class: "k" }, k), h("code", null, v), h("button", { type: "button", class: "btn small", onclick: () => copy(v) }, "Copy"))),
        info.encrypted ? null : h("p", { class: "small muted", style: { margin: 0 } }, "They work once the certificate is ready."),
        h("p", { class: "small muted", style: { margin: 0 } }, "Steps for each kind of device: ", h("a", { href: "#/tools/guide" }, "Setup guide"), ".")]
        : h("p", { class: "empty small", style: { margin: 0 } }, "Set a domain and turn on a protocol to get addresses for your devices."));
    } catch (e) { if (e.status !== 401) fill(box, errorBox(e)); }
  })();
  return h("section", { class: "card", "aria-label": "Addresses for clients" }, h("h2", null, "Addresses for clients"), box);
}

// ---------- admin page: account, history, file ----------

// ---------- alerts ----------

const DESTINATIONS = [
  { id: "telegram", name: "Telegram", fields: [["token", "Bot token", "123456789:AA…", true], ["chat_id", "Chat ID", "-1001234567890 or @channel"]],
    help: "Make a bot with @BotFather and add it to the chat or channel. The chat ID of a group starts with -100." },
  { id: "discord", name: "Discord", fields: [["url", "Webhook URL", "https://discord.com/api/webhooks/…", true]],
    help: "Channel settings › Integrations › Webhooks › New Webhook › Copy Webhook URL." },
  { id: "slack", name: "Slack", fields: [["url", "Webhook URL", "https://hooks.slack.com/services/…", true]],
    help: "An Incoming Webhook of a Slack app, for the channel to post in." },
  { id: "webhook", name: "Webhook (JSON)", fields: [["url", "URL", "https://alerts.example.com/dnsnova", true], ["secret", "Signing secret (optional)", "a long random string", true]],
    help: "Each alert is POSTed as JSON (docs/alerts.md). With a secret, X-DNSNova-Signature carries its HMAC-SHA256 for the receiver to verify. For PagerDuty, Opsgenie, ntfy, n8n or your own." },
  { id: "heartbeat", name: "Heartbeat", fields: [["url", "Check URL", "https://hc-ping.com/…", true]],
    help: "Requested every minute while alerts are on. A monitor such as Healthchecks.io or Uptime Kuma alerts you when the requests stop, which covers the one problem this server cannot report: being down." },
];

const SEVERITY = { critical: ["err", "Critical"], warning: ["warn", "Warning"] };

// checkedLine says when the alert checks last ran: with no active alerts,
// a check that stopped running would look the same as a quiet server.
// active: alerts are listed above, so only when the checks ran is said.
function checkedLine(a, active) {
  const pill = ([cls, label]) => h("span", { class: "state " + cls }, h("span", { class: "dot " + cls }), label);
  const every = a.every || 30;
  const age = a.checked ? (Date.now() - new Date(a.checked).getTime()) / 1000 : 0;
  if (a.checked && age > 3 * every) return [pill(["warn", "Checks are not running"]), h("span", { class: "muted small" }, " · last checked " + fmt.ago(a.checked) + (active ? "; the alerts above may be out of date" : ""))];
  if (active) return [h("span", { class: "muted small" }, a.checked ? `Last checked ${fmt.ago(a.checked)}, every ${every} seconds.` : `First check within ${every} seconds.`)];
  if (!a.checked) return [pill(["idle", "No active alerts"]), h("span", { class: "muted small" }, ` · first check within ${every} seconds`)];
  return [pill(["ok", "No active alerts"]), h("span", { class: "muted small" }, ` · last checked ${fmt.ago(a.checked)}, every ${every} seconds`)];
}

async function alertCards(nav = state.nav) {
  const statusBody = h("div", null, h("p", { class: "muted" }, "Loading…"));
  const destBody = h("div");
  const histBody = h("div");
  const pill = ([cls, label]) => h("span", { class: "state " + cls }, h("span", { class: "dot " + cls }), label);
  let a;
  let lastTest = null; // the last test notification's results, kept across reloads of this card
  const draw = () => {
    const follower = a.role === "follower";
    // what is wrong now
    fill(statusBody,
      !a.enabled ? h("p", { class: "muted", style: { margin: 0 } }, "Alerts are off. Set up a destination, then turn on ", h("strong", null, "Send alerts"), " below.")
        : !a.active.length ? h("p", { style: { margin: 0 } }, ...checkedLine(a))
          : h("div", { class: "tablewrap" }, h("table", { class: "stack" },
            h("thead", null, h("tr", null, ["State", "Problem", "Node", "Since"].map((t) => h("th", { scope: "col" }, t)))),
            h("tbody", null, a.active.map((x) => h("tr", null,
              h("td", { "data-label": "State" }, x.firing ? pill(SEVERITY[x.severity] || SEVERITY.warning) : pill(["idle", "Pending"])),
              h("td", { class: "head", style: { whiteSpace: "normal" } }, h("div", { style: { textAlign: "left" } }, x.summary, (x.details || []).map((d) => h("div", { class: "small muted", style: { fontWeight: 400 } }, d)))),
              h("td", { class: "muted", "data-label": "Node" }, x.node),
              h("td", { class: "muted", "data-label": "Since" }, fmt.ago(x.since))))))),
      a.enabled && a.active.some((x) => !x.firing) ? h("p", { class: "small muted" }, "Pending: seen, but not for as long as its setting below asks yet.") : null,
      a.enabled && a.active.length ? h("p", { class: "small", style: { margin: 0 } }, ...checkedLine(a, true)) : null);

    // where alerts go
    const configured = DESTINATIONS.filter((d) => d.id !== "heartbeat" && a.destinations[d.id] && a.destinations[d.id].set).length;
    const testOut = h("div", { class: "small", "aria-live": "polite" });
    const showTest = () => lastTest && fill(testOut, lastTest.error ? h("span", { class: "err" }, lastTest.error)
      : [Object.entries(lastTest.results).map(([ch, res]) => h("div", null, h("strong", null, ch + ": "), res === "ok" ? h("span", { class: "ok" }, "delivered") : h("span", { class: "err" }, res))),
        h("div", { class: "muted" }, "Sent " + fmt.ago(lastTest.at))]);
    showTest();
    const test = h("button", { type: "button", class: "btn small", disabled: follower || !a.enabled || !configured, onclick: async () => {
      test.disabled = true;
      fill(testOut, h("span", { class: "muted" }, "Sending…"));
      try {
        const r = await api("POST", "/alerts/test");
        lastTest = { at: new Date().toISOString(), results: r.results };
        showTest();
        load(); // the history: the test is listed there too
      } catch (e) { lastTest = { at: new Date().toISOString(), error: e.message }; showTest(); }
      test.disabled = false;
    } }, "Send test notification");
    test.title = follower ? "The primary sends this node's alerts" : !configured ? "Set up a destination first" : !a.enabled ? "Turn on Send alerts first" : "";
    const rows = DESTINATIONS.filter((d) => !follower || d.id === "heartbeat").map((d) => {
      const cur = a.destinations[d.id] || {};
      const row = h("div", { class: "dest" });
      const show = () => fill(row,
        h("div", { class: "row", style: { alignItems: "center", justifyContent: "space-between", gap: "8px" } },
          h("div", null, h("strong", null, d.name), " ", cur.set ? h("span", { class: "small mono muted" }, cur.hint || "set") : h("span", { class: "small muted" }, "not set up")),
          h("div", { class: "row", style: { gap: "6px" } },
            h("button", { type: "button", class: "btn small", onclick: edit }, cur.set ? "Replace…" : "Set up…"),
            cur.set ? h("button", { type: "button", class: "btn small", onclick: async () => {
              try { a = await api("PUT", "/alerts/destinations/" + d.id, {}); toast(d.name + " removed"); draw(); } catch (e) { toast(e.message, "err"); }
            } }, "Remove") : null)));
      const edit = () => {
        const inputs = d.fields.map(([k, label, ph, secret]) => [k, label, h("input", { type: secret ? "password" : "text", class: "mono", placeholder: ph, autocomplete: "off", spellcheck: "false", "aria-label": label })]);
        const err = h("p", { class: "err small", role: "alert" });
        fill(row, h("form", { class: "signin", style: { maxWidth: "none" }, onsubmit: async (ev) => {
          ev.preventDefault();
          err.textContent = "";
          try {
            a = await api("PUT", "/alerts/destinations/" + d.id, Object.fromEntries(inputs.map(([k, , el]) => [k, el.value.trim()])));
            toast(d.name + " saved");
            draw();
          } catch (e) { err.textContent = e.message; }
        } }, h("strong", null, d.name), h("p", { class: "small muted", style: { margin: 0 } }, d.help),
          inputs.map(([, label, el]) => h("label", null, label, el)), err,
          h("div", { class: "row", style: { gap: "6px" } }, h("button", { type: "submit", class: "btn small primary" }, "Save"), h("button", { type: "button", class: "btn small", onclick: show }, "Cancel"))));
        inputs[0][2].focus();
      };
      show();
      return row;
    });
    fill(destBody,
      follower ? h("p", { class: "notice small" }, "This node is a cluster follower: its alerts go to ", h("strong", null, (state.cluster && state.cluster.primary_name) || "the primary"), ", which sends them for every node. Only its heartbeat is set here.") : null,
      h("div", { class: "dests" }, rows),
      follower ? null : h("div", { class: "row", style: { alignItems: "center", gap: "10px" } }, test, testOut),
      h("p", { class: "small muted" }, "Addresses and tokens are kept in secrets/alerts.json on this server, readable by DNSNova only, and never shown again once saved. Alerts carry no client addresses."));

    fill(histBody, a.history.length ? h("div", { class: "tablewrap" }, h("table", { class: "stack" },
      h("thead", null, h("tr", null, ["Sent", "Alert", "Delivery"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", null, a.history.map((n) => h("tr", null,
        h("td", { class: "muted", "data-label": "Sent" }, fmt.ago(n.time)),
        h("td", { class: "head", style: { whiteSpace: "normal" } }, h("div", { style: { textAlign: "left" } },
          h("span", { class: n.status === "resolved" ? "ok" : n.status === "test" ? "" : n.severity === "critical" ? "err" : "warn" }, { reminder: "Still: ", resolved: "Resolved: ", firing: n.severity === "critical" ? "Critical: " : "Warning: " }[n.status] || ""),
          n.summary, n.node && n.node !== n.server ? h("span", { class: "muted small" }, " · " + n.node) : null)),
        h("td", { "data-label": "Delivery", class: "small" }, Object.entries(n.results).map(([ch, res]) => h("div", null, ch + ": ", res === "ok" ? h("span", { class: "ok" }, "ok") : h("span", { class: "err" }, res)))))))))
      : h("p", { class: "muted", style: { margin: 0 } }, "Nothing sent since the server started."));
  };
  const load = async () => {
    try { a = await api("GET", "/alerts"); draw(); } catch (e) { if (e.status !== 401) fill(statusBody, errorBox(e)); }
  };
  await load();
  pageTimer(() => { if (!destBody.querySelector("input")) load(); }, 15000, nav);
  return {
    status: h("section", { class: "card", "aria-label": "Now" }, h("h2", null, "Now"), statusBody),
    destinations: h("section", { class: "card", "aria-label": "Destinations" }, h("h2", null, "Destinations"), destBody),
    history: h("section", { class: "card", "aria-label": "Sent" }, h("h2", null, "Sent"), histBody),
  };
}

function accountCards() {
  const cur = h("input", { type: "password", autocomplete: "current-password" });
  const nw = h("input", { type: "password", autocomplete: "new-password" });
  const nw2 = h("input", { type: "password", autocomplete: "new-password" });
  const perr = h("p", { class: "err small", role: "alert" });
  const pw = h("section", { class: "card", "aria-label": "Password", "data-focus": "account" }, h("h2", null, "Password"),
    h("form", {
      class: "signin", style: { maxWidth: "440px" }, onsubmit: async (ev) => {
        ev.preventDefault();
        perr.textContent = "";
        if (nw.value !== nw2.value) { perr.textContent = "The new passwords do not match."; return; }
        try {
          await api("POST", "/account/password", { current: cur.value, new: nw.value });
          toast("Password changed; other sessions were logged out");
          cur.value = nw.value = nw2.value = "";
        } catch (e) { perr.textContent = e.message; }
      },
    }, h("label", null, "Current password", cur), h("label", null, "New password (at least 10 characters)", nw), h("label", null, "New password again", nw2), perr,
      h("div", null, h("button", { type: "submit", class: "btn" }, "Change password"))));

  const totpBody = h("div", { style: { display: "flex", flexDirection: "column", gap: "10px" } });
  const drawTOTP = () => {
    const on = state.session.totp;
    const err = h("p", { class: "err small", role: "alert" });
    if (on) {
      const p = h("input", { type: "password", autocomplete: "current-password", "aria-label": "Password" });
      fill(totpBody, h("p", { style: { margin: 0 } }, h("strong", { class: "ok" }, "On."), " Signing in asks for a code from your authenticator app."),
        h("form", {
          class: "row", style: { alignItems: "center" }, onsubmit: async (ev) => {
            ev.preventDefault();
            try { await api("DELETE", "/account/totp", { password: p.value }); state.session.totp = false; toast("Two-step verification is off"); drawTOTP(); } catch (e) { err.textContent = e.message; }
          },
        }, h("div", { style: { flex: "1 1 220px" } }, p), h("button", { type: "submit", class: "btn danger" }, "Turn off")), err);
    } else {
      fill(totpBody, h("p", { style: { margin: 0 } }, "Off. With it on, signing in also asks for a 6-digit code from an app such as 1Password, Google Authenticator or Authy."),
        h("div", null, h("button", {
          type: "button", class: "btn", onclick: async () => {
            try {
              const r = await api("POST", "/account/totp");
              const code = h("input", { type: "text", inputmode: "numeric", autocomplete: "one-time-code", "aria-label": "Code from the app" });
              fill(totpBody, 
                h("p", { style: { margin: 0 } }, "Add this key to your authenticator app (choose “enter a setup key”), then type the code it shows."),
                h("div", { class: "copyrow" }, h("span", { class: "k" }, "Setup key"), h("code", null, r.secret.replace(/(.{4})/g, "$1 ").trim()), h("button", { type: "button", class: "btn small", onclick: () => copy(r.secret) }, "Copy")),
                h("div", { class: "copyrow" }, h("span", { class: "k" }, "Or this link"), h("code", { class: "small" }, r.uri), h("button", { type: "button", class: "btn small", onclick: () => copy(r.uri) }, "Copy")),
                h("form", {
                  class: "row", style: { alignItems: "center" }, onsubmit: async (ev) => {
                    ev.preventDefault();
                    try { await api("POST", "/account/totp/confirm", { code: code.value }); state.session.totp = true; toast("Two-step verification is on"); drawTOTP(); } catch (e) { err.textContent = e.message; }
                  },
                }, h("div", { style: { flex: "1 1 160px" } }, code), h("button", { type: "submit", class: "btn primary" }, "Turn on")), err);
              code.focus();
            } catch (e) { err.textContent = e.message; totpBody.append(err); }
          },
        }, "Set up two-step verification")));
    }
  };
  drawTOTP();
  return [pw, h("section", { class: "card", "aria-label": "Two-step verification" }, h("h2", null, "Two-step verification"), totpBody)];
}

function diffView(diff) {
  const pre = h("pre", { class: "diff" });
  let last = 0;
  for (const d of diff) {
    const n = d.new || d.old;
    if (last && n > last + 1) pre.append(h("span", { class: "gap" }, "  ⋯\n"));
    last = d.new || last;
    pre.append(h("span", { class: d.op === "+" ? "add" : d.op === "-" ? "del" : "" }, `${d.op} ${d.text}\n`));
  }
  return diff.length ? pre : h("p", { class: "empty small" }, "Identical to the current file.");
}

// followerNote: a change refused because this node follows a primary.
const followerNote = () => h("p", { class: "notice warn small" }, "This node follows ",
  h("strong", null, (state.cluster && (state.cluster.primary_name || state.cluster.primary)) || "a cluster primary"),
  ": change the configuration there. Settings for this node only go in its own configuration file.");

function historyCard() {
  const nav = state.nav;
  const body = h("div", null, h("p", { class: "muted small" }, "Loading…"));
  const clear = h("div");
  const card = h("section", { class: "card", "aria-label": "Configuration history" }, h("h2", null, "Configuration history"),
    h("p", { class: "muted small", style: { margin: 0 } }, "The last 10 versions of the file, saved before each change."), body, clear);
  // Delete all, after a second click: a key or webhook address taken out of
  // the settings otherwise stays in these versions.
  const drawClear = (n) => {
    if (!n) { fill(clear); return; }
    fill(clear, h("button", {
      type: "button", class: "btn small danger", onclick: () => fill(clear,
        h("p", { class: "small", style: { margin: "0 0 8px" } }, `Delete the ${n === 1 ? "saved version" : n + " saved versions"}? They can no longer be restored. The current settings stay as they are.`),
        h("div", { class: "row" },
          h("button", {
            type: "button", class: "btn small danger", onclick: async () => {
              try { await api("DELETE", "/config/history"); toast("Saved versions deleted"); load(); } catch (e) { toast(e.message, "err"); }
            },
          }, "Delete saved versions"),
          h("button", { type: "button", class: "btn small", onclick: () => drawClear(n) }, "Cancel"))),
    }, "Delete configuration history"));
  };
  const load = async () => {
    try {
      const { versions } = await api("GET", "/config/history");
      drawClear(versions.length);
      if (!versions.length) { fill(body, h("p", { class: "empty small" }, "No earlier versions yet.")); return; }
      fill(body, h("ul", { class: "list" }, versions.map((v) => {
        const out = h("div", { style: { width: "100%" } });
        const li = h("li", { style: { flexWrap: "wrap" } }, h("span", { class: "grow" }, fmt.time(v.saved, "full"), " ", h("span", { class: "small muted" }, fmt.ago(v.saved))),
          h("button", {
            type: "button", class: "btn small", onclick: async () => {
              if (out.childNodes.length) { fill(out, ); return; }
              try {
                const r = await api("GET", "/config/history/" + encodeURIComponent(v.name));
                const restore = h("button", {
                  type: "button", class: "btn small primary", onclick: async () => {
                    if (state.settingsView && state.settingsView.dirty() && !confirm("Restore this configuration version and discard your unsaved edits on this page?")) return;
                    try {
                      await api("POST", "/config/history/" + encodeURIComponent(v.name) + "/restore", { hash: r.hash });
                      toast("Restored the version from " + fmt.time(v.saved, "full"));
                      state.reloadPage(nav);
                    } catch (e) {
                      if (e.status === 409 && e.data.follower) { fill(out, followerNote()); return; }
                      if (e.status !== 409) { out.append(problemsBox(e)); return; }
                      // changed since the diff was shown: show the new one
                      fill(out, h("p", { class: "notice warn small" }, "The configuration changed after these differences were shown. Review them again before restoring."));
                      setTimeout(() => { fill(out); li.querySelector("button").click(); }, 0);
                    }
                  },
                }, "Restore this version");
                fill(out, h("p", { class: "small muted" }, "Restoring changes the current file like this:"), diffView(r.diff), h("div", null, restore));
              } catch (e) { fill(out, errorBox(e)); }
            },
          }, "Changes"), out);
        return li;
      })));
    } catch (e) { if (e.status !== 401) fill(body, errorBox(e)); }
  };
  load();
  return card;
}

function fileCard(hash) {
  const nav = state.nav;
  const ta = h("textarea", { class: "file", spellcheck: "false", "aria-label": "Configuration file" });
  const out = h("div");
  let base = hash, loaded = null, busy = false;
  const check = h("button", { type: "button", class: "btn", onclick: () => send(true) }, "Check");
  const save = h("button", { type: "button", class: "btn primary", onclick: () => send(false) }, "Save");
  const lock = (on) => {
    busy = on;
    ta.readOnly = check.disabled = save.disabled = on || loaded === null;
  };
  lock(false);
  ta.addEventListener("input", () => fill(out));
  const load = async () => {
    if (busy) return;
    lock(true);
    try {
      const r = await api("GET", "/config/file");
      ta.value = loaded = r.content;
      base = r.hash;
      fill(out);
    } catch (e) { fill(out, errorBox(e)); }
    finally { lock(false); }
  };
  const send = async (preview) => {
    if (busy || loaded === null) return;
    if (!preview && state.settingsView && state.settingsView.formDirty && state.settingsView.formDirty() && !confirm("Save the configuration file and discard your unsaved changes in the settings form above?")) return;
    lock(true);
    try {
      const r = await api("PUT", "/config/file", { hash: base, content: ta.value, preview });
      if (preview) {
        fill(out, r.changes.length ? changeList(r.changes) : h("p", { class: "small muted" }, "No setting changes."), diffView(r.diff));
      } else {
        toast("Saved");
        loaded = ta.value;
        state.reloadPage(nav);
      }
    } catch (e) {
      fill(out, e.status === 409 && e.data.follower ? followerNote() : e.status === 409 ? h("p", { class: "notice warn" }, "The file was changed elsewhere. ", h("button", { type: "button", class: "btn small", onclick: () => load() }, "Load the current file")) : problemsBox(e));
    } finally { lock(false); }
  };
  const det = h("details", { ontoggle: () => { if (det.open && loaded === null) load(); } },
    h("summary", null, "Show the file"),
    h("div", { style: { display: "flex", flexDirection: "column", gap: "10px", marginTop: "10px" } }, ta,
      h("div", { class: "row" }, check, save), out));
  const card = h("section", { class: "card", "aria-label": "Edit the configuration file", "data-focus": "file" }, h("h2", null, "Edit the configuration file"),
    h("p", { class: "muted small", style: { margin: 0 } }, "The whole file, comments included. Every setting is explained in dnsnova.example.toml."), det);
  // edited and not saved: counted with the page's unsaved changes
  card.dirty = () => loaded !== null && ta.value !== loaded;
  return card;
}

boot();
