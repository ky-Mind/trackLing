<p align="center">
  <img src="docs/img/banner.jpg" alt="LokasiBareng — berbagi lokasi berbasis izin" width="100%">
</p>

<p align="center">
  <a href="https://tracker.xianzing.my.id"><img src="https://img.shields.io/badge/Coba%20sekarang-tracker.xianzing.my.id-3b82f6?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Coba sekarang"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Cloudflare%20Workers-F38020?logo=cloudflare&logoColor=white" alt="Cloudflare Workers">
  <img src="https://img.shields.io/badge/D1-SQLite-003B57?logo=cloudflare&logoColor=white" alt="D1">
  <img src="https://img.shields.io/badge/Leaflet-199900?logo=leaflet&logoColor=white" alt="Leaflet">
  <img src="https://img.shields.io/badge/Node.js-5FA04E?logo=node.js&logoColor=white" alt="Node.js">
  <img src="https://img.shields.io/badge/lisensi-MIT-5c8a45" alt="MIT">
</p>

**LokasiBareng** membuat **link check-in lokasi berbasis izin**. Kamu buat link, kirim ke seseorang (WA/Telegram/QR), dia membukanya, **melihat siapa yang minta dan alasannya**, lalu **memilih sendiri** menekan "Bagikan lokasi saya". Lokasi GPS-nya masuk ke dashboard dan peta kamu, dan dia bisa berhenti kapan saja.

Ini **bukan** alat mata-mata:

- Halaman penerima terus terang: ia menyebut lokasi, siapa yang minta, alasannya, dan baru meminta izin GPS browser setelah penerima menekan tombol.
- Tidak bisa melacak dari nomor/email — kolom itu cuma penanda link, bukan sumber lokasi.
- Browser selalu meminta izin GPS ke penerima; kalau ditolak, tidak ada yang terkirim.
- Penerima selalu tahu dan bisa menarik izin kapan saja.

## Sekilas

<p align="center">
  <img src="docs/img/penerima.png" width="300" alt="Halaman penerima: siapa yang minta, alasannya, lalu pilih berbagi atau tolak">
</p>

<p align="center"><sub>Yang dilihat penerima sebelum memutuskan. Nama & alasan hanya contoh.</sub></p>

## Fitur

- **Dashboard responsif** (desktop & mobile) dengan peta live.
- **Buat link** dengan penanda, alasan, catatan pribadi, warna, mode, dan masa berlaku.
- **Mode:** *Live* (lokasi diperbarui real-time) atau *Sekali kirim*.
- **Masa berlaku:** 1 / 6 / 24 jam / tanpa batas; bisa diperpanjang atau dimatikan kapan saja.
- **Bagikan:** QR code, tombol WhatsApp & Telegram, salin link sekali tap.
- **Riwayat & rute:** tiap titik disimpan; "Lihat rute" menggambar garis pergerakan di peta.
- **Kelola kontak:** daftar bisa dicari, tiap kontak punya warna & catatan.
- **Tema terang/gelap.**

## Cara pakai

**Langsung di browser:** buka <https://tracker.xianzing.my.id>, masuk dengan password dashboard, buat link, lalu kirim ke orangnya.

**Jalankan sendiri (versi Node):**

```bash
git clone https://github.com/ky-Mind/trackLing.git
cd trackLing
node server.js            # buka http://localhost:3000
```

Tidak perlu `npm install` — hanya modul bawaan Node.js. Ganti port: `PORT=8080 node server.js`.

### GPS & HTTPS

Browser hanya mengizinkan GPS akurat di `localhost` atau situs **HTTPS**. Supaya orang lain bisa membuka link dari HP mereka, taruh di belakang HTTPS, misalnya:

```bash
cloudflared tunnel --url http://localhost:3000
```

Dari URL `https://…` itu, link `/t/xxxx` bisa meminta GPS di HP penerima.

### Password dashboard

Dashboard dilindungi password; halaman penerima (`/t/xxx`) tetap terbuka.

- Password dibaca dari env `LB_PASSWORD` → file `password.txt` → kalau belum ada, dibuat acak otomatis dan dicetak di konsol saat start.
- Ganti password: `LB_PASSWORD="rahasiaku" node server.js`, atau edit `password.txt` lalu restart.

## Produksi: Cloudflare Workers + D1

Versi live di **https://tracker.xianzing.my.id** berjalan di Cloudflare Workers + database D1 — tanpa server yang menyala terus. Sumbernya: `src/worker.js`, config `wrangler.toml`, skema `schema.sql`.

```bash
npm i -g wrangler        # atau: npx wrangler@4 <perintah>
wrangler login
wrangler d1 create lokasibareng          # salin database_id ke wrangler.toml
wrangler d1 execute lokasibareng --remote --file=schema.sql
wrangler secret put LB_PASSWORD          # password dashboard
wrangler secret put SESSION_SECRET       # WAJIB, min. 16 karakter (openssl rand -hex 32)
wrangler secret put LB_ALLOWED_EMAILS    # email yang boleh login Google, dipisah koma
wrangler deploy
```

> Tanpa `SESSION_SECRET` (atau kurang dari 16 karakter) login dimatikan (503). Halaman penerima `/t/xxx` tetap jalan. Custom domain dipasang lewat dashboard: Workers & Pages → worker → **Domains** → Add.

### Perlindungan bawaan

- **Rate limit login:** maksimal 5 password salah per IP per 15 menit, lalu 429 (tabel D1 `login_fails`).
- **Titik lokasi:** maksimal 1000 per link (terlama dibuang); halaman penerima mengirim paling sering 1 titik per 5 detik.
- **Menutup halaman penerima** hanya *menjeda* live (`/pause`); izin baru dicabut saat penerima menekan "Berhenti berbagi lokasi" (`/stop`).

## API

| Method | Path | Guna |
|---|---|---|
| POST | `/api/requests` | buat `{label,reason,note,color,mode,ttlMinutes}` → `{id,expiresAt}` |
| GET | `/api/requests` | daftar + lokasi terakhir + `serverTime` |
| GET | `/api/requests/:id` atau `/trail` | detail + seluruh titik (trail) |
| GET | `/api/requests/:id/info` | info untuk halaman penerima (+status) |
| POST | `/api/requests/:id/location` | penerima kirim `{lat,lng,accuracy,live}` |
| POST | `/api/requests/:id/stop` | penerima tarik izin |
| POST | `/api/requests/:id/pause` | halaman penerima ditutup → live berhenti, link tetap aktif |
| PATCH | `/api/requests/:id` | edit `{note,color,active,label,ttlMinutes}` |
| DELETE | `/api/requests/:id` | hapus |

Status link: `waiting`, `live`, `shared`, `done` (sekali-pakai selesai), `expired`, `inactive`, `revoked`.

## Struktur

- `src/worker.js` — versi produksi (Cloudflare Worker + D1)
- `server.js` — versi Node mandiri (opsional), menyimpan ke `data.json`
- `public/dashboard.html` — dashboard kamu
- `public/track.html` — halaman izin yang dilihat penerima
- `public/login.html` — login dashboard
- `schema.sql` — skema database D1

---

<p align="center"><sub>Dibuat oleh <a href="https://github.com/ky-Mind">ky-Mind</a> · <a href="https://kymind.web.id">kymind.web.id</a></sub></p>

## Lisensi

Dirilis di bawah lisensi [MIT](LICENSE) © 2026 ky-Mind. Bebas dipakai, diubah, dan disebarkan selama tetap menyertakan pemberitahuan hak cipta ini.
