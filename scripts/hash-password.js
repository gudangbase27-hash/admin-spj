#!/usr/bin/env node
// Buat hash scrypt untuk RUANGSPJ_ADMIN_PASSWORD_HASH (alternatif password polos di env).
// Pakai: node scripts/hash-password.js   (password diminta, tidak ditampilkan)
import crypto from "node:crypto";
import readline from "node:readline";

const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
rl.question("Password admin baru: ", (pw) => {
  rl.close();
  if (!pw || pw.length < 10) { console.error("Password minimal 10 karakter."); process.exit(1); }
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, 64);
  console.log(`scrypt$${salt.toString("base64url")}$${hash.toString("base64url")}`);
  console.error("Tempel baris di atas sebagai nilai RUANGSPJ_ADMIN_PASSWORD_HASH di Vercel. Jangan bagikan.");
});
