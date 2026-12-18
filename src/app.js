// Web Admin Ruang SPJ (oleh Mahe Studio).
// Keamanan: TIDAK ada password/PIN bawaan dan tidak ada yang ditampilkan di
// halaman login. Password + secret sesi + private key lisensi hanya dari env
// server. Session cookie httpOnly bertanda tangan HMAC, login dibatasi laju.
import express from "express";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PILIHAN, KUOTA_PROMO, DEVICE_RE, privateKeyStatus, mintToken } from "./license.js";
import { listLicenses, insertLicense, storageMode } from "./db.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(express.urlencoded({ extended: false, limit: "64kb" }));
app.use((req, res, next) => {
  res.set({
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
  });
  next();
});

// ---------- konfigurasi dari env ----------
const adminPassword = () => process.env.RUANGSPJ_ADMIN_PASSWORD || "";
const adminPasswordHash = () => process.env.RUANGSPJ_ADMIN_PASSWORD_HASH || "";
const sessionSecret = () => process.env.RUANGSPJ_SESSION_SECRET || "";
const configured = () => Boolean((adminPassword() || adminPasswordHash()) && sessionSecret().length >= 16);

function timingSafeEqualStr(a, b) {
  const ha = crypto.createHash("sha256").update(String(a)).digest();
  const hb = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}
function checkPassword(input) {
  const hash = adminPasswordHash();
  if (hash) {
    const m = /^scrypt\$([A-Za-z0-9_-]+)\$([A-Za-z0-9_-]+)$/.exec(hash.trim());
    if (!m) return false;
    try {
      const expected = Buffer.from(m[2], "base64url");
      const actual = crypto.scryptSync(String(input), Buffer.from(m[1], "base64url"), expected.length);
      return crypto.timingSafeEqual(actual, expected);
    } catch { return false; }
  }
  return Boolean(adminPassword()) && timingSafeEqualStr(input, adminPassword());
}

// ---------- sesi ----------
const COOKIE = "rspj_admin";
const SESSION_MS = 12 * 60 * 60 * 1000;
function signSession(exp) {
  const body = Buffer.from(JSON.stringify({ exp })).toString("base64url");
  const sig = crypto.createHmac("sha256", sessionSecret()).update(body).digest("base64url");
  return `${body}.${sig}`;
}
function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
function isLoggedIn(req) {
  if (!configured()) return false;
  const v = parseCookies(req)[COOKIE] || "";
  const [body, sig] = v.split(".");
  if (!body || !sig) return false;
  const expected = crypto.createHmac("sha256", sessionSecret()).update(body).digest("base64url");
  if (!timingSafeEqualStr(sig, expected)) return false;
  try { return JSON.parse(Buffer.from(body, "base64url").toString()).exp > Date.now(); }
  catch { return false; }
}
function csrfToken(req) {
  return crypto.createHmac("sha256", sessionSecret()).update("csrf:" + (parseCookies(req)[COOKIE] || "")).digest("base64url");
}
function checkCsrf(req) {
  return timingSafeEqualStr(req.body?._csrf || "", csrfToken(req));
}
function cookieAttrs(req) {
  const secure = req.secure || req.headers["x-forwarded-proto"] === "https" || process.env.NODE_ENV === "production";
  return `Path=/; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
}

// ---------- rate limit login (per IP, di memori instance) ----------
const loginFails = new Map(); // ip -> {count, firstAt, lockedUntil}
const MAX_FAILS = 5, WINDOW_MS = 15 * 60 * 1000;
function loginLocked(ip) {
  const r = loginFails.get(ip);
  return r && r.lockedUntil > Date.now() ? Math.ceil((r.lockedUntil - Date.now()) / 60000) : 0;
}
function recordFail(ip) {
  const now = Date.now();
  let r = loginFails.get(ip);
  if (!r || now - r.firstAt > WINDOW_MS) r = { count: 0, firstAt: now, lockedUntil: 0 };
  r.count += 1;
  if (r.count >= MAX_FAILS) r.lockedUntil = now + WINDOW_MS;
  loginFails.set(ip, r);
}

// ---------- tampilan ----------
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const rupiah = (n) => "Rp" + Number(n || 0).toLocaleString("id-ID");
const tgl = (iso) => new Date(iso).toLocaleString("id-ID", { timeZone: "Asia/Jakarta", dateStyle: "medium", timeStyle: "short" }) + " WIB";
const tglExp = (exp) => new Date(exp * 1000).toLocaleDateString("id-ID", { timeZone: "Asia/Jakarta", dateStyle: "long" });

function layout(title, body) {
  return `<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} — Ruang SPJ Admin</title>
<style>
:root{--navy:#0b2a4a;--teal:#0e7c7b;--gold:#c9a227;--bg:#f4f7f9;--card:#fff;--ink:#16232e;--muted:#5b6b78;--bad:#b3261e;--ok:#137333}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--ink)}
header{background:linear-gradient(135deg,var(--navy),var(--teal));color:#fff;padding:14px 18px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}
header img{width:44px;height:44px;border-radius:10px;background:#fff;object-fit:cover}
header h1{font-size:19px;margin:0}header small{opacity:.85;display:block;font-size:12px}
header form{margin-left:auto}main{max-width:1080px;margin:0 auto;padding:18px 14px 48px}
.card{background:var(--card);border:1px solid #dde5ea;border-radius:14px;padding:18px;margin:0 0 16px;box-shadow:0 1px 3px rgba(11,42,74,.06)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stat{background:var(--card);border:1px solid #dde5ea;border-top:4px solid var(--teal);border-radius:12px;padding:14px}
.stat b{font-size:24px;display:block;color:var(--navy)}.stat span{color:var(--muted);font-size:13px}
label{display:block;font-weight:600;font-size:14px;margin:12px 0 5px}
input,select,textarea{width:100%;padding:11px;border:1px solid #c4d0d9;border-radius:9px;font:inherit;background:#fff}
textarea{resize:vertical}.grid{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}
@media(max-width:640px){.grid{grid-template-columns:1fr}}
button,.btn{display:inline-block;background:var(--teal);color:#fff;border:0;border-radius:9px;padding:11px 18px;font:inherit;font-weight:700;cursor:pointer;text-decoration:none;margin:6px 6px 0 0}
button.ghost,.btn.ghost{background:#e8eff3;color:var(--navy)}button.danger{background:var(--bad)}
.alert{border-radius:10px;padding:12px 14px;margin:0 0 14px;font-size:14px}
.alert.bad{background:#fdecea;color:var(--bad);border:1px solid #f3c2bf}
.alert.warn{background:#fff7e0;color:#7a5b00;border:1px solid #ecd28a}
.alert.ok{background:#e6f4ea;color:var(--ok);border:1px solid #b7dfc2}
table{width:100%;border-collapse:collapse;font-size:13.5px}th,td{text-align:left;padding:9px 8px;border-bottom:1px solid #e3eaef;vertical-align:top}
th{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.tablewrap{overflow-x:auto}.pill{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;font-weight:700}
.pill.on{background:#e6f4ea;color:var(--ok)}.pill.off{background:#fdecea;color:var(--bad)}
.mono{font-family:ui-monospace,Consolas,monospace;word-break:break-all}
.small{color:var(--muted);font-size:13px}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:end}.row>*{flex:1}
h2{margin:4px 0 10px;color:var(--navy);font-size:18px}
</style></head><body>
<header><img src="/logo-ruang-spj.png" alt="Logo Ruang SPJ"><div><h1>Ruang SPJ — Web Admin</h1><small>oleh Mahe Studio</small></div>
${body.includes("<!--logout-->") ? "" : ""}</header><main>${body}</main>
<script>
document.querySelectorAll("[data-copy]").forEach(function(b){b.addEventListener("click",async function(){
  var el=document.getElementById(b.getAttribute("data-copy"));var txt=el.value!==undefined?el.value:el.textContent;
  try{await navigator.clipboard.writeText(txt);b.textContent="Tersalin ✓";}catch(e){el.select&&el.select();document.execCommand("copy");b.textContent="Tersalin ✓";}
  setTimeout(function(){b.textContent=b.getAttribute("data-label")},2000);});});
var pilihan=document.getElementById("pilihan"),nominal=document.getElementById("nominal");
if(pilihan&&nominal){pilihan.addEventListener("change",function(){nominal.value=pilihan.selectedOptions[0].dataset.nominal;});}
</script></body></html>`;
}

function setupPage() {
  return layout("Pengaturan awal", `<section class="card"><h2>Pengaturan awal belum lengkap</h2>
  <p>Web admin ini belum bisa dipakai karena <b>Environment Variable</b> di server (Vercel) belum diisi.
  Tidak ada password bawaan — Anda yang menentukan sendiri lewat env berikut:</p>
  <ul>
    <li><code>RUANGSPJ_ADMIN_PASSWORD</code> <i>atau</i> <code>RUANGSPJ_ADMIN_PASSWORD_HASH</code> — password login admin.</li>
    <li><code>RUANGSPJ_SESSION_SECRET</code> — teks acak panjang (minimal 16 karakter) untuk menandatangani cookie sesi.</li>
    <li><code>RUANGSPJ_LICENSE_PRIVATE_KEY_PEM</code> — private key Ed25519 penerbit lisensi (PEM utuh atau base64-nya).</li>
    <li><code>DATABASE_URL</code> — Postgres (Neon/Supabase) agar buku log tidak hilang. Wajib di produksi.</li>
  </ul>
  <p class="small">Isi di Vercel: Project → Settings → Environment Variables, lalu Redeploy. Panduan lengkap ada di README proyek. Jangan pernah membagikan nilai env ini ke siapa pun.</p></section>`);
}

function loginPage(error = "") {
  return layout("Login", `<section class="card" style="max-width:420px;margin:32px auto"><h2>Login Admin</h2>
  ${error ? `<div class="alert bad">${esc(error)}</div>` : ""}
  <form method="post" action="/login">
    <label for="password">Password admin</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
    <button type="submit" style="width:100%;margin-top:16px">Masuk</button>
  </form></section>`);
}

function waMessage(row) {
  return `Assalamu'alaikum, terima kasih sudah membeli lisensi Ruang SPJ untuk ${row.school_name}.

Berikut token lisensi Anda (paket ${PILIHAN[row.pilihan]?.label || row.paket}, berlaku sampai ${tglExp(row.exp)}):

${row.token}

Cara aktivasi:
1. Buka aplikasi Ruang SPJ.
2. Masuk ke menu Lisensi.
3. Tempel token di atas, lalu tekan Aktifkan.

Catatan: token ini hanya berlaku untuk perangkat yang terdaftar (${row.devices.join(", ")}). Jangan dibagikan ke sekolah/perangkat lain. Bila ganti perangkat, hubungi kami untuk diterbitkan ulang.

— Mahe Studio`;
}

// ---------- rute ----------
app.get("/logo-ruang-spj.png", (req, res) => {
  const f = path.join(__dirname, "..", "public", "logo-ruang-spj.png");
  if (fs.existsSync(f)) res.type("png").send(fs.readFileSync(f));
  else res.status(404).end();
});
app.get("/healthz", (req, res) => res.json({ ok: true }));

app.get("/", (req, res) => res.redirect(configured() ? (isLoggedIn(req) ? "/dashboard" : "/login") : "/setup"));
app.get("/setup", (req, res) => (configured() ? res.redirect("/login") : res.send(setupPage())));
app.get("/login", (req, res) => {
  if (!configured()) return res.send(setupPage());
  if (isLoggedIn(req)) return res.redirect("/dashboard");
  res.send(loginPage());
});
app.post("/login", (req, res) => {
  if (!configured()) return res.status(503).send(setupPage());
  const ip = req.ip || "unknown";
  const locked = loginLocked(ip);
  if (locked) return res.status(429).send(loginPage(`Terlalu banyak percobaan gagal. Coba lagi dalam ${locked} menit.`));
  if (!checkPassword(req.body?.password || "")) {
    recordFail(ip);
    return res.status(401).send(loginPage("Password salah."));
  }
  loginFails.delete(ip);
  const exp = Date.now() + SESSION_MS;
  res.set("Set-Cookie", `${COOKIE}=${signSession(exp)}; ${cookieAttrs(req)}; Max-Age=${SESSION_MS / 1000}`);
  res.redirect("/dashboard");
});
app.post("/logout", (req, res) => {
  res.set("Set-Cookie", `${COOKIE}=; ${cookieAttrs(req)}; Max-Age=0`);
  res.redirect("/login");
});

function requireLogin(req, res, next) {
  if (!configured()) return res.status(503).send(setupPage());
  if (!isLoggedIn(req)) {
    if (req.accepts(["html", "json"]) === "json" && req.method !== "GET") return res.status(401).json({ error: "Belum login." });
    return res.redirect("/login");
  }
  next();
}

app.get("/dashboard", requireLogin, async (req, res, next) => {
  try {
    const rows = await listLicenses();
    const now = Math.floor(Date.now() / 1000);
    const aktif = rows.filter((r) => r.exp > now).length;
    const promoTerpakai = rows.filter((r) => r.pilihan === "promo" && !/terbit ulang/i.test(r.note)).length;
    const promoSisa = Math.max(0, KUOTA_PROMO - promoTerpakai);
    const pendapatan = rows.reduce((s, r) => s + r.nominal, 0);
    const q = String(req.query.q || "").trim().toLowerCase();
    const shown = q ? rows.filter((r) => r.school_name.toLowerCase().includes(q) || r.npsn.includes(q) || r.buyer_name.toLowerCase().includes(q)) : rows;
    const ulang = rows.find((r) => r.id === req.query.ulang);
    const key = privateKeyStatus();
    const csrf = csrfToken(req);
    const v = (field) => esc(ulang ? ulang[field] : "");

    const form = `<section class="card" id="terbitkan"><h2>${ulang ? "Terbitkan Ulang Lisensi" : "Terbitkan Lisensi Baru"}</h2>
    ${ulang ? `<div class="alert warn">Form terisi dari penerbitan sebelumnya untuk <b>${esc(ulang.school_name)}</b> (NPSN ${esc(ulang.npsn)}). Ubah Kode Perangkat bila pembeli ganti perangkat. Penerbitan ini dicatat sebagai baris baru dengan catatan “terbit ulang”.</div>` : ""}
    ${key.ok ? "" : `<div class="alert bad"><b>Private key lisensi belum terpasang.</b> Isi env <code>RUANGSPJ_LICENSE_PRIVATE_KEY_PEM</code> di server (Vercel → Settings → Environment Variables) lalu Redeploy. Selama belum terpasang, tombol terbitkan akan menolak — token tidak bisa dibuat.</div>`}
    ${storageMode() !== "postgres" ? `<div class="alert warn">Mode penyimpanan lokal (JSON). Di Vercel/produksi <b>wajib</b> isi <code>DATABASE_URL</code> Postgres agar buku log tidak hilang saat serverless restart.</div>` : ""}
    <form method="post" action="/terbitkan">
      <input type="hidden" name="_csrf" value="${csrf}">
      ${ulang ? `<input type="hidden" name="terbit_ulang" value="1">` : ""}
      <div class="grid">
        <div><label>Nama pembeli</label><input name="buyer_name" required value="${v("buyer_name")}" placeholder="mis. Bu Sari"></div>
        <div><label>Nama sekolah</label><input name="school_name" required value="${v("school_name")}" placeholder="mis. SDN 1 Sukamaju"></div>
        <div><label>NPSN (8 digit)</label><input name="npsn" required inputmode="numeric" pattern="[0-9]{8}" value="${v("npsn")}" placeholder="20104567"></div>
        <div><label>Nomor WhatsApp pembeli</label><input name="wa" inputmode="tel" value="${v("wa")}" placeholder="08xxxxxxxxxx"></div>
        <div><label>Kode Perangkat 1 *</label><input name="device1" required pattern="RSPJ-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}" value="${ulang ? esc(ulang.devices[0] || "") : ""}" placeholder="RSPJ-XXXX-XXXX"></div>
        <div><label>Kode Perangkat 2 (opsional)</label><input name="device2" pattern="RSPJ-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}" value="${ulang ? esc(ulang.devices[1] || "") : ""}" placeholder="RSPJ-XXXX-XXXX"></div>
        <div><label>Paket / durasi</label><select id="pilihan" name="pilihan">
          ${Object.entries(PILIHAN).map(([k, p]) => `<option value="${k}" data-nominal="${p.nominal}" ${ulang?.pilihan === k ? "selected" : ""}>${p.label} — ${rupiah(p.nominal)}${k === "promo" ? ` (sisa kuota ${promoSisa})` : ""}</option>`).join("")}
        </select></div>
        <div><label>Nominal dibayar (Rp, bisa diubah)</label><input id="nominal" name="nominal" type="number" min="0" step="1" required value="${ulang ? ulang.nominal : PILIHAN.promo.nominal}"></div>
      </div>
      <button type="submit">Terbitkan Token</button>
    </form></section>`;

    const logRows = shown.map((r) => `<tr>
      <td>${esc(tgl(r.created_at))}</td><td>${esc(r.buyer_name)}</td><td>${esc(r.school_name)}</td>
      <td>${esc(r.npsn)}</td><td class="mono">${esc(r.devices.join(", "))}</td>
      <td>${esc(PILIHAN[r.pilihan]?.label || r.paket)}${r.note ? `<br><span class="small">${esc(r.note)}</span>` : ""}</td>
      <td>${rupiah(r.nominal)}</td><td>${esc(tglExp(r.exp))}</td>
      <td><span class="pill ${r.exp > now ? "on" : "off"}">${r.exp > now ? "Aktif" : "Kedaluwarsa"}</span></td>
      <td><a class="btn ghost" style="padding:6px 10px" href="/dashboard?ulang=${encodeURIComponent(r.id)}#terbitkan">Terbitkan ulang</a></td></tr>`).join("");

    res.send(layout("Dashboard", `
    <form method="post" action="/logout" style="text-align:right;margin-bottom:12px"><button class="ghost" type="submit">Keluar</button></form>
    <div class="stats">
      <div class="stat"><b>${rows.length}</b><span>Total lisensi diterbitkan</span></div>
      <div class="stat"><b>${aktif}</b><span>Lisensi aktif</span></div>
      <div class="stat"><b>${promoSisa} / ${KUOTA_PROMO}</b><span>Kuota promo tersisa</span></div>
      <div class="stat"><b>${rupiah(pendapatan)}</b><span>Total pendapatan tercatat</span></div>
    </div>
    <div style="height:16px"></div>
    ${form}
    <section class="card"><h2>Buku Log Penerbitan</h2>
      <form method="get" action="/dashboard"><div class="row">
        <div><label>Cari sekolah / NPSN / pembeli</label><input name="q" value="${esc(req.query.q || "")}" placeholder="Ketik lalu tekan Cari"></div>
        <div style="flex:0"><button type="submit">Cari</button></div>
        <div style="flex:0"><a class="btn ghost" href="/laporan.csv">Unduh Laporan CSV</a></div>
      </div></form>
      <div class="tablewrap"><table><thead><tr><th>Waktu</th><th>Pembeli</th><th>Sekolah</th><th>NPSN</th><th>Perangkat</th><th>Paket</th><th>Nominal</th><th>Kedaluwarsa</th><th>Status</th><th></th></tr></thead>
      <tbody>${logRows || `<tr><td colspan="10" class="small">Belum ada penerbitan${q ? " yang cocok dengan pencarian" : ""}.</td></tr>`}</tbody></table></div>
    </section>`));
  } catch (e) { next(e); }
});

app.post("/terbitkan", requireLogin, async (req, res, next) => {
  try {
    if (!checkCsrf(req)) return res.status(403).send(layout("Ditolak", `<section class="card"><div class="alert bad">Sesi/form tidak valid. Muat ulang dashboard lalu coba lagi.</div><a class="btn" href="/dashboard">Ke Dashboard</a></section>`));
    const b = req.body || {};
    const fail = (msg) => res.status(422).send(layout("Tidak bisa menerbitkan", `<section class="card"><div class="alert bad">${esc(msg)}</div><a class="btn" href="/dashboard">Kembali ke Dashboard</a></section>`));

    const key = privateKeyStatus();
    if (!key.ok) return fail(key.alasan === "belum-diset"
      ? "Private key lisensi belum terpasang di server (env RUANGSPJ_LICENSE_PRIVATE_KEY_PEM kosong). Token TIDAK diterbitkan. Isi env tersebut di Vercel lalu Redeploy."
      : "Private key lisensi di env RUANGSPJ_LICENSE_PRIVATE_KEY_PEM tidak valid (harus PEM Ed25519 utuh atau base64-nya). Token TIDAK diterbitkan.");

    const buyer = String(b.buyer_name || "").trim();
    const school = String(b.school_name || "").trim();
    const npsn = String(b.npsn || "").trim();
    const wa = String(b.wa || "").trim();
    const dev1 = String(b.device1 || "").trim().toUpperCase();
    const dev2 = String(b.device2 || "").trim().toUpperCase();
    const pilihanKey = String(b.pilihan || "");
    const pilihan = PILIHAN[pilihanKey];
    const nominal = Number(b.nominal);
    const terbitUlang = b.terbit_ulang === "1";

    if (!buyer) return fail("Nama pembeli wajib diisi.");
    if (!school) return fail("Nama sekolah wajib diisi.");
    if (!/^\d{8}$/.test(npsn)) return fail("NPSN harus tepat 8 digit angka.");
    if (!DEVICE_RE.test(dev1)) return fail("Kode Perangkat 1 tidak valid. Formatnya RSPJ-XXXX-XXXX (4 karakter, tanda hubung, 4 karakter).");
    if (dev2 && !DEVICE_RE.test(dev2)) return fail("Kode Perangkat 2 tidak valid. Formatnya RSPJ-XXXX-XXXX, atau kosongkan bila hanya satu perangkat.");
    if (dev2 && dev2 === dev1) return fail("Kode Perangkat 1 dan 2 sama — isi perangkat kedua yang berbeda atau kosongkan.");
    if (!pilihan) return fail("Pilihan paket tidak dikenal.");
    if (!Number.isFinite(nominal) || nominal < 0 || !Number.isInteger(nominal)) return fail("Nominal harus angka bulat Rp0 atau lebih.");
    if (wa && !/^[+0-9][0-9\s-]{7,17}$/.test(wa)) return fail("Nomor WhatsApp tidak valid.");

    if (pilihanKey === "promo" && !terbitUlang) {
      const rows = await listLicenses();
      const terpakai = rows.filter((r) => r.pilihan === "promo" && !/terbit ulang/i.test(r.note)).length;
      if (terpakai >= KUOTA_PROMO) return fail(`Kuota promo ${KUOTA_PROMO} pembeli pertama sudah habis. Pilih paket Standar/Lengkap 365 hari.`);
    }

    const dev = dev2 ? [dev1, dev2] : [dev1];
    const { token, payload } = mintToken({ npsn, paket: pilihan.paket, hari: pilihan.hari, dev, privateKeyPem: key.pem });
    const row = await insertLicense({
      buyer_name: buyer, school_name: school, npsn, devices: dev,
      pilihan: pilihanKey, paket: pilihan.paket, hari: pilihan.hari,
      nominal, wa, note: terbitUlang ? "terbit ulang" : "",
      iat: payload.iat, exp: payload.exp, token,
    });
    const pesan = waMessage(row);
    const waDigits = wa.replace(/\D/g, "").replace(/^0/, "62");
    if (req.accepts(["html", "json"]) === "json") return res.json({ ok: true, token, payload, pesan_wa: pesan, log: row });
    res.send(layout("Token Terbit", `<section class="card">
      <div class="alert ok"><b>Token berhasil diterbitkan</b> untuk ${esc(school)} (NPSN ${esc(npsn)}), paket ${esc(pilihan.label)}, berlaku sampai ${esc(tglExp(payload.exp))}. Sudah tercatat di buku log.</div>
      <label>Token lisensi</label>
      <textarea id="token" rows="4" readonly class="mono">${esc(token)}</textarea>
      <button type="button" data-copy="token" data-label="Salin Token">Salin Token</button>
      <label>Pesan WhatsApp siap kirim</label>
      <textarea id="pesanwa" rows="14" readonly>${esc(pesan)}</textarea>
      <button type="button" data-copy="pesanwa" data-label="Salin Pesan WhatsApp">Salin Pesan WhatsApp</button>
      ${waDigits ? `<a class="btn ghost" target="_blank" rel="noopener" href="https://wa.me/${waDigits}?text=${encodeURIComponent(pesan)}">Buka WhatsApp Pembeli</a>` : ""}
      <a class="btn ghost" href="/dashboard">Kembali ke Dashboard</a>
    </section>`));
  } catch (e) { next(e); }
});

app.get("/laporan.csv", requireLogin, async (req, res, next) => {
  try {
    const rows = await listLicenses();
    const now = Math.floor(Date.now() / 1000);
    const cell = (v) => {
      let s = String(v ?? "");
      if (/^[=+\-@]/.test(s)) s = "'" + s; // cegah formula injection di spreadsheet
      return `"${s.replace(/"/g, '""')}"`;
    };
    const lines = [["waktu", "pembeli", "sekolah", "npsn", "perangkat", "paket", "pilihan", "hari", "nominal_rp", "wa", "catatan", "kedaluwarsa", "status", "token"].join(",")];
    for (const r of rows) lines.push([
      r.created_at, r.buyer_name, r.school_name, r.npsn, r.devices.join(" "), r.paket,
      PILIHAN[r.pilihan]?.label || r.pilihan, r.hari, r.nominal, r.wa, r.note,
      new Date(r.exp * 1000).toISOString(), r.exp > now ? "aktif" : "kedaluwarsa", r.token,
    ].map(cell).join(","));
    res.set({ "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": 'attachment; filename="laporan-ruang-spj.csv"' });
    res.send("\uFEFF" + lines.join("\r\n"));
  } catch (e) { next(e); }
});

app.use((req, res) => res.status(404).send(layout("Tidak ditemukan", `<section class="card"><h2>Halaman tidak ditemukan</h2><a class="btn" href="/">Ke Beranda</a></section>`)));
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send(layout("Kesalahan server", `<section class="card"><div class="alert bad">Terjadi kesalahan di server. Periksa env (terutama DATABASE_URL) dan log deployment, lalu coba lagi.</div><a class="btn" href="/">Ke Beranda</a></section>`));
});

export default app;
