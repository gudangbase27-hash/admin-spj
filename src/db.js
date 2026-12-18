// Penyimpanan buku log penerbitan.
// Produksi (Vercel): DATABASE_URL Postgres (Neon/Supabase) — WAJIB, karena
// filesystem serverless tidak permanen; tanpa itu log bisa hilang.
// Lokal/dev: berkas JSON di data/log.json (atau RUANGSPJ_DATA_FILE).
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const usePg = Boolean((process.env.DATABASE_URL || "").trim());
let pool = null;
let tableReady = null;

async function getPool() {
  if (!pool) {
    const { default: pg } = await import("pg");
    pool = new pg.Pool({
      connectionString: process.env.DATABASE_URL,
      // Neon/Supabase mewajibkan SSL; sertifikat mereka valid untuk CA publik.
      ssl: /localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL) ? false : { rejectUnauthorized: true },
      max: 3,
    });
  }
  if (!tableReady) {
    tableReady = pool.query(`
      CREATE TABLE IF NOT EXISTS ruangspj_licenses (
        id TEXT PRIMARY KEY,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        buyer_name TEXT NOT NULL DEFAULT '',
        school_name TEXT NOT NULL DEFAULT '',
        npsn TEXT NOT NULL,
        devices JSONB NOT NULL DEFAULT '[]',
        pilihan TEXT NOT NULL,
        paket TEXT NOT NULL,
        hari INTEGER NOT NULL,
        nominal BIGINT NOT NULL DEFAULT 0,
        wa TEXT NOT NULL DEFAULT '',
        note TEXT NOT NULL DEFAULT '',
        iat BIGINT NOT NULL,
        exp BIGINT NOT NULL,
        token TEXT NOT NULL
      )`);
  }
  await tableReady;
  return pool;
}

function dataFile() {
  return process.env.RUANGSPJ_DATA_FILE || path.join(process.cwd(), "data", "log.json");
}
function readLocal() {
  try {
    const rows = JSON.parse(fs.readFileSync(dataFile(), "utf8"));
    return Array.isArray(rows) ? rows : [];
  } catch { return []; }
}
function writeLocal(rows) {
  const f = dataFile();
  fs.mkdirSync(path.dirname(f), { recursive: true });
  const tmp = f + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(rows, null, 2));
  fs.renameSync(tmp, f);
}

function normalize(r) {
  return {
    id: r.id,
    created_at: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
    buyer_name: r.buyer_name || "", school_name: r.school_name || "",
    npsn: String(r.npsn), devices: Array.isArray(r.devices) ? r.devices : JSON.parse(r.devices || "[]"),
    pilihan: r.pilihan, paket: r.paket, hari: Number(r.hari),
    nominal: Number(r.nominal), wa: r.wa || "", note: r.note || "",
    iat: Number(r.iat), exp: Number(r.exp), token: r.token,
  };
}

export const storageMode = () => (usePg ? "postgres" : "lokal-json");

export async function listLicenses() {
  if (usePg) {
    const p = await getPool();
    const { rows } = await p.query("SELECT * FROM ruangspj_licenses ORDER BY created_at DESC, id DESC");
    return rows.map(normalize);
  }
  return readLocal().map(normalize).sort((a, b) => b.created_at.localeCompare(a.created_at));
}

export async function insertLicense(row) {
  const full = { id: crypto.randomUUID(), created_at: new Date().toISOString(), ...row };
  if (usePg) {
    const p = await getPool();
    await p.query(
      `INSERT INTO ruangspj_licenses
       (id, created_at, buyer_name, school_name, npsn, devices, pilihan, paket, hari, nominal, wa, note, iat, exp, token)
       VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
      [full.id, full.created_at, full.buyer_name, full.school_name, full.npsn,
       JSON.stringify(full.devices), full.pilihan, full.paket, full.hari, full.nominal,
       full.wa, full.note, full.iat, full.exp, full.token],
    );
  } else {
    const rows = readLocal();
    rows.push(full);
    writeLocal(rows);
  }
  return normalize(full);
}
