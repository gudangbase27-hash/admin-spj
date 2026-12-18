// Penerbitan token lisensi Ruang SPJ — format PERSIS aplikasi
// (mahe-spj-studio/src/license.js) + field dev[] sesuai kontrak:
//   <base64url(payload JSON)>.<base64url(tanda tangan Ed25519)>
//   payload { iss, app, npsn, paket, iat, exp, dev: ["RSPJ-XXXX-XXXX"] }
// Private key HANYA dari env server saat runtime; tidak pernah ada di kode.
import crypto from "node:crypto";

export const DEVICE_RE = /^RSPJ-[A-Z0-9]{4}-[A-Z0-9]{4}$/;

export const PILIHAN = {
  promo:   { label: "Promo Lengkap 180 hari", paket: "lengkap", hari: 180, nominal: 100000 },
  standar: { label: "Standar 365 hari",       paket: "standar", hari: 365, nominal: 399000 },
  lengkap: { label: "Lengkap 365 hari",       paket: "lengkap", hari: 365, nominal: 699000 },
};
export const KUOTA_PROMO = 10;

// Terima PEM utuh, PEM dengan \n literal (umum saat ditempel di panel env),
// atau base64 dari PEM utuh.
export function parsePrivateKeyEnv(raw) {
  if (!raw || !String(raw).trim()) return null;
  let s = String(raw).trim();
  if (!s.includes("BEGIN")) {
    try { s = Buffer.from(s, "base64").toString("utf8").trim(); } catch { return null; }
  }
  s = s.replace(/\\n/g, "\n");
  if (!s.includes("BEGIN") || !s.includes("PRIVATE KEY")) return null;
  try {
    const pub = crypto.createPublicKey(s);
    if (pub.asymmetricKeyType !== "ed25519") return null;
    // Opsional: kunci sidik jari public key agar kunci salah tidak terpakai.
    const expected = (process.env.RUANGSPJ_LICENSE_PUBLIC_KEY_FINGERPRINT || "").trim().toLowerCase();
    if (expected) {
      const fp = crypto.createHash("sha256").update(pub.export({ type: "spki", format: "der" })).digest("hex");
      if (fp !== expected) return null;
    }
    return s;
  } catch { return null; }
}

export function privateKeyStatus() {
  const raw = process.env.RUANGSPJ_LICENSE_PRIVATE_KEY_PEM;
  if (!raw || !String(raw).trim()) return { ok: false, alasan: "belum-diset" };
  const pem = parsePrivateKeyEnv(raw);
  if (!pem) return { ok: false, alasan: "tidak-valid" };
  return { ok: true, pem };
}

export function mintToken({ npsn, paket, hari, dev, privateKeyPem }) {
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iss: "Mahe Studio",
    app: "mahe-spj-studio",
    npsn: String(npsn),
    paket: String(paket),
    iat: now,
    exp: now + Math.max(1, Number(hari)) * 24 * 60 * 60,
    dev: [...dev],
  };
  const payloadPart = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = crypto.sign(null, Buffer.from(payloadPart), privateKeyPem);
  return { token: `${payloadPart}.${signature.toString("base64url")}`, payload };
}
