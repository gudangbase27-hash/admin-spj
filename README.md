# Ruang SPJ — Web Admin (oleh Mahe Studio)

Web admin untuk menerbitkan token lisensi Ruang SPJ setelah pembeli membayar:
login admin, dashboard statistik, form terbitkan + salin pesan WhatsApp,
buku log penerbitan, pencarian, terbitkan ulang, dan unduh laporan CSV.

Token yang diterbitkan berformat sama dengan aplikasi:
`<base64url(payload)>.<base64url(tanda tangan Ed25519)>`, payload
`{iss:"Mahe Studio", app:"mahe-spj-studio", npsn, paket, iat, exp, dev:["RSPJ-XXXX-XXXX"]}`.
Paket `standar`/`lengkap`; promo = `lengkap` 180 hari Rp100.000 (10 pembeli pertama).

**Keamanan:** tidak ada password/PIN bawaan dan tidak ada yang ditampilkan di
halaman login. Password, secret sesi, dan private key hanya dibaca dari
Environment Variable server. Jangan pernah menaruh private key di kode/ZIP/repo,
dan jangan membagikan nilai env ke siapa pun.

## Deploy ke Vercel (langkah demi langkah)

### 1. Buat database Postgres gratis (WAJIB untuk produksi)
Buku log harus tersimpan di Postgres. Tanpa `DATABASE_URL`, aplikasi memakai
file JSON lokal — di Vercel (serverless) file itu **tidak permanen** dan log
bisa hilang. Pilih salah satu:

- **Neon** (neon.tech): daftar → Create project → salin *connection string*
  (bentuknya `postgresql://user:password@host/dbname?sslmode=require`).
- **Supabase** (supabase.com): New project → Settings → Database →
  Connection string (URI). Gunakan yang mode *Session/Transaction pooler*
  bila tersedia.

Tabel `ruangspj_licenses` dibuat otomatis saat pertama kali aplikasi jalan;
tidak perlu membuat tabel manual.

### 2. Import proyek ke Vercel
- Cara ZIP: ekstrak `RuangSPJ-WebAdmin.zip`, lalu di vercel.com → **Add New →
  Project** → import folder/repo hasil ekstrak (atau unggah lewat Vercel CLI:
  `vercel deploy --prod` dari dalam folder proyek).
- Framework preset: **Other**. Build command: kosong. Output directory: kosong.
  `vercel.json` yang disertakan sudah mengarahkan semua rute ke `api/index.js`,
  dan Vercel menjalankan `npm install` otomatis (dependensi: `express`, `pg`).

### 3. Isi Environment Variables
Di Vercel: Project → **Settings → Environment Variables** (centang Production),
isi semua berikut, lalu **Redeploy**:

| Nama env | Cara isi | Wajib? |
|---|---|---|
| `RUANGSPJ_ADMIN_PASSWORD` | Password login admin pilihan Anda sendiri, panjang & unik (jangan sama dengan password lain). | Salah satu dari dua baris ini |
| `RUANGSPJ_ADMIN_PASSWORD_HASH` | Alternatif lebih aman: hash scrypt dari `npm run hash-password` (jalankan lokal, tempel hasilnya). Bila ini terisi, password polos diabaikan. | Salah satu dari dua baris ini |
| `RUANGSPJ_SESSION_SECRET` | Teks acak panjang, minimal 16 karakter (mis. hasil password generator 40+ karakter). Dipakai menandatangani cookie sesi. Menggantinya = semua sesi login gugur. | Ya |
| `RUANGSPJ_LICENSE_PRIVATE_KEY_PEM` | Private key Ed25519 produksi Mahe Studio: tempel PEM utuh (`-----BEGIN PRIVATE KEY-----` … `-----END PRIVATE KEY-----`). Boleh juga `\n` literal satu baris, atau base64 dari PEM utuh. **Ini kunci penerbit — siapa pun yang memegangnya bisa membuat lisensi. Jangan bagikan, jangan taruh di chat/ZIP/repo.** | Ya (tanpa ini penerbitan ditolak dengan peringatan jelas) |
| `DATABASE_URL` | Connection string Postgres dari langkah 1. | **Ya di produksi** |
| `RUANGSPJ_LICENSE_PUBLIC_KEY_FINGERPRINT` | Opsional: SHA-256 hex fingerprint public key aplikasi, agar server menolak bila private key yang dipasang bukan pasangan aplikasi. | Tidak |

Bila password/secret belum diisi, situs menampilkan halaman *Pengaturan awal*
yang menjelaskan env yang kurang (tanpa membocorkan nilai apa pun).

### 4. Login pertama
Buka domain Vercel proyek → diarahkan ke halaman login → masukkan password
admin dari env. Sesi berlaku 12 jam (cookie httpOnly). Login salah 5 kali
dalam 15 menit dari IP yang sama akan dikunci sementara (rate limit).

### 5. Menerbitkan lisensi untuk pembeli
1. Pembeli membayar dan mengirim **NPSN** + **Kode Perangkat** dari aplikasi
   Ruang SPJ-nya (format `RSPJ-XXXX-XXXX`, maksimal 2 perangkat).
2. Di dashboard, isi form *Terbitkan Lisensi Baru*: nama pembeli, nama
   sekolah, NPSN (8 digit), Kode Perangkat 1 (+2 bila ada), paket
   (Promo Lengkap 180 hari Rp100.000 / Standar 365 hari / Lengkap 365 hari —
   nominal terisi otomatis dan bisa diubah), nomor WA pembeli.
3. Tekan **Terbitkan Token**. Token tampil; gunakan **Salin Pesan WhatsApp**
   untuk menyalin pesan siap kirim (berisi token + langkah aktivasi:
   buka Ruang SPJ → menu Lisensi → tempel token → Aktifkan), atau tombol
   **Buka WhatsApp Pembeli** bila nomor WA diisi.
4. Penerbitan otomatis tercatat di buku log; dashboard (total, aktif, sisa
   kuota promo dari 10, total pendapatan) ikut berubah. Promo otomatis
   ditolak bila kuota 10 sudah habis.
5. Pembeli ganti perangkat: di buku log tekan **Terbitkan ulang** pada baris
   lama, ganti Kode Perangkat, terbitkan — tercatat sebagai baris baru
   ber-catatan “terbit ulang” dan tidak memakan kuota promo lagi.

### 6. Backup buku log
- Unduh **Laporan CSV** dari dashboard secara berkala dan simpan di tempat aman
  (CSV berisi token — perlakukan sebagai data sensitif).
- Database Neon/Supabase juga punya fitur backup/branch di panel mereka;
  aktifkan sesuai paket yang dipakai.

## Menjalankan lokal (dev/test)
```bash
npm install
RUANGSPJ_ADMIN_PASSWORD='password-pilihan-anda' \
RUANGSPJ_SESSION_SECRET='teks-acak-panjang-minimal-16' \
RUANGSPJ_LICENSE_PRIVATE_KEY_PEM="$(cat /path/ke/private-key.pem)" \
npm start
# buka http://localhost:3000
```
Tanpa `DATABASE_URL`, log tersimpan di `data/log.json` (hanya untuk lokal).
Path file bisa diubah dengan env `RUANGSPJ_DATA_FILE`.

## Struktur
- `api/index.js` — entry serverless Vercel.
- `server.js` — menjalankan lokal.
- `src/app.js` — rute, login/sesi, dashboard, form, log, CSV.
- `src/license.js` — penerbitan token Ed25519 (format sama dengan aplikasi).
- `src/db.js` — Postgres (`DATABASE_URL`) atau JSON lokal; skema otomatis.
- `scripts/hash-password.js` — membuat hash password admin.
- `public/logo-ruang-spj.png` — logo.
