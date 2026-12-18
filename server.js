// Menjalankan lokal: npm start  (di Vercel yang dipakai api/index.js)
import app from "./src/app.js";
const port = Number(process.env.PORT || 3000);
app.listen(port, () => console.log(`Ruang SPJ Admin jalan di http://localhost:${port}`));
