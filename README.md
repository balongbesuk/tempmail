# TempMail Pribadi

Temp mail **self-host** untuk dipakai sendiri: satu alamat acak aktif di domain
kamu (mis. `a1b2c3d4e5@contoh.com`), terima email saja (tanpa kirim keluar),
inbox web berpassword, alamat dan email otomatis terhapus setelah 24 jam.
Membuat alamat baru menghapus alamat lama beserta emailnya.

Cocok untuk pendaftaran sekali pakai yang tidak penting. **Jangan** pakai
untuk akun penting (bank, email utama, pemulihan akun) — alamatnya hilang
dalam 24 jam dan email yang sudah terhapus tidak bisa dikembalikan.

## Fitur

- Satu alamat acak aktif; alamat baru menghapus alamat lama + emailnya.
- Inbox ala email biasa: daftar ringkas, ketuk untuk buka isi, pencarian,
  badge belum dibaca, tombol Refresh + auto-refresh 15 detik.
- Isi email HTML ditampilkan sebagai teks bersih (tidak dieksekusi, gambar
  eksternal tidak dimuat); kode OTP/verifikasi terdeteksi dengan tombol salin.
- Lampiran tampil nama/ukuran, unduh hanya dengan klik sadar; lampiran
  berbahaya (exe, script, HTML/SVG, Office bermakro, dll) diblokir total.
- Link mencurigakan ditandai dan dimintai konfirmasi sebelum dibuka.
- Mode terang/gelap ikon matahari/bulan, mobile friendly.
- Zero-dependency Node.js — tidak ada `npm install`, tidak ada database
  eksternal (data JSON lokal), tidak ada server SMTP/port mail yang dibuka.

## Arsitektur

```text
Pengirim → Cloudflare Email Routing catch-all @contoh.com
        → Worker (email-worker.js, raw base64, maks 1 MB)
        → POST https://tempmail.contoh.com/webhook/email (X-Webhook-Secret)
        → server.js (Node) → data/mail.json
        → inbox web berpassword di 127.0.0.1:8790 (di belakang HTTPS)
```

Hanya alamat yang terdaftar (dibuat di UI, umur <24 jam) yang disimpan;
email ke alamat lain ditolak. Email terlalu besar / inbox penuh ditandai
placeholder di inbox, tidak hilang diam-diam.

## Syarat

1. **Domain di Cloudflare** (DNS dikelola Cloudflare) untuk Email Routing.
2. **VPS/server** dengan Node.js (versi LTS) dan PM2.
3. **HTTPS untuk inbox**, misalnya subdomain `tempmail.contoh.com` lewat
   Cloudflare Tunnel atau reverse proxy ke `127.0.0.1:8790`. Jangan membuka
   port 8790 langsung ke internet.

> ⚠️ **Perhatian catch-all:** Email Routing catch-all menerima email untuk
> *semua* alamat di domain yang tidak punya aturan lain. Email ke alamat yang
> tidak terdaftar di TempMail akan dibuang. Kalau domainmu sudah dipakai
> email sungguhan, pastikan aturan alamat aslimu dibuat lebih dulu, atau
> pakai domain khusus untuk TempMail.

## Instalasi

### 1. Ambil kode dan isi konfigurasi

```bash
git clone https://github.com/balongbesuk/tempmail.git
cd tempmail
cp ecosystem.config.cjs.example ecosystem.config.cjs
```

Edit `ecosystem.config.cjs` dengan nilai milikmu sendiri:

- `DOMAIN` — domain alamat temp mail, mis. `contoh.com` (apex, bukan
  subdomain; catch-all Email Routing hanya bekerja di apex).
- `ACCESS_PASSWORD` — password login inbox, minimal 12 karakter.
- `SESSION_SECRET` dan `WEBHOOK_SECRET` — string acak minimal 32 karakter,
  mis. hasil `openssl rand -hex 32`. Server **menolak jalan** bila masih
  placeholder contoh atau terlalu pendek. `WEBHOOK_SECRET` yang sama nanti
  dipasang di Worker.
- `DATA_DIR` — folder data, mis. `./data` atau path absolut di servermu.

Semua secret hanya dari environment — jangan commit nilai aslinya
(`ecosystem.config.cjs`, `data/`, dan `.env*` sudah di `.gitignore`).
Amankan file konfigurasi: `chmod 600 ecosystem.config.cjs`.

### 2. Jalankan server

```bash
pm2 start ecosystem.config.cjs
pm2 save
pm2 startup   # jalankan perintah yang ditampilkan, agar hidup lagi sesudah reboot
curl http://127.0.0.1:8790/health   # harus menjawab: ok
```

Lalu arahkan HTTPS-mu (Cloudflare Tunnel / reverse proxy) dari
`tempmail.contoh.com` ke `http://127.0.0.1:8790`, dan pastikan
`https://tempmail.contoh.com/health` menjawab `ok`.

### 3. Buat Worker relay di Cloudflare

1. Cloudflare Dashboard → **Workers & Pages → Create → Worker**, beri nama
   mis. `tempmail-relay`.
2. Ganti isi script-nya dengan isi `email-worker.js` apa adanya.
3. Di **Settings → Variables and Secrets**, tambah variabel `WEBHOOK_URL`
   = `https://tempmail.contoh.com/webhook/email` (domainmu sendiri) dan
   secret `WEBHOOK_SECRET` dengan nilai yang **sama persis** seperti di
   `ecosystem.config.cjs`.
4. Deploy Worker-nya.

### 4. Aktifkan Email Routing + catch-all

1. Cloudflare Dashboard → domainmu → **Email → Email Routing** → aktifkan
   (Cloudflare menambahkan record MX yang diperlukan).
2. Di **Routing rules**, aktifkan **Catch-all address** → action
   **Send to a Worker** → pilih Worker `tempmail-relay`.
3. Simpan.

### 5. Verifikasi

1. Buka `https://tempmail.contoh.com`, login dengan `ACCESS_PASSWORD`.
2. Buat alamat baru, salin alamatnya.
3. Kirim email uji dari mailbox luar (mis. Gmail) ke alamat itu.
4. Email harus muncul di inbox (auto-refresh 15 detik, atau tekan Refresh),
   isinya tampil bersih, dan lampiran biasa bisa diunduh dengan klik sadar.

## Batas kapasitas

- Email maks **1 MB**; lebih besar ditolak pengirimnya.
- Lampiran maks **10 file**, **512 KB** per file, **768 KB** total; lebih
  besar tidak disimpan. Lampiran berbahaya tidak disimpan sama sekali.
- Maks **100 email** per alamat; alamat + email terhapus setelah **24 jam**.

## Keamanan

- Inbox berpassword dengan batas percobaan login; webhook hanya menerima
  kiriman ber-`WEBHOOK_SECRET` yang benar.
- Isi HTML email tidak pernah dieksekusi; hanya link http/https yang bisa
  diklik, dengan peringatan untuk link mencurigakan.
- Lampiran "aman" (PDF/ZIP/DOCX) tetap bisa berbahaya — unduh hanya dari
  pengirim yang kamu harapkan dan pindai sebelum membuka.
- Ganti `ACCESS_PASSWORD` berkala; jangan bagikan akses inbox ke orang lain.
  Ini alat pribadi satu pengguna, bukan layanan temp mail publik.

## Tanggung jawab pemakai

Kamu menjalankan TempMail ini di server dan domainmu sendiri, jadi
penyalahgunaan (mis. pendaftaran akun palsu/massal) adalah tanggung jawabmu
dan bisa berakibat domainmu diblokir penyedia lain atau Cloudflare. Pakai
sewajarnya untuk kebutuhan pribadi.

## Troubleshooting

- Server langsung berhenti: baca log `pm2 logs tempmail` — konfigurasi
  placeholder/secret pendek ditolak dengan pesan jelas.
- Email tidak masuk: cek catch-all Email Routing menunjuk Worker, variabel
  `WEBHOOK_URL` benar, dan `WEBHOOK_SECRET` Worker = server.
- Sesudah update, sesi login lama tidak berlaku; login ulang.

## Uninstall

1. **Matikan catch-all Email Routing dulu** (Email → Email Routing →
   Routing rules → Catch-all → nonaktifkan). Langkah ini wajib: catch-all
   yang tertinggal menelan semua email domainmu.
2. Hapus Worker relay dan aturan Email Routing bila tidak dipakai lagi.
3. `pm2 delete tempmail && pm2 save`, hapus folder aplikasi + `data/`.
4. Hapus subdomain/tunnel `tempmail.contoh.com`.

## Update

```bash
git pull
pm2 restart tempmail
```

Kalau `email-worker.js` ikut berubah, deploy ulang isinya ke Worker yang sama
dan **pertahankan secret `WEBHOOK_SECRET` lama** (jangan buat/ganti secret
kecuali memang mau rotasi, dan ganti di kedua sisi sekaligus).
Tes lokal: `node test-ponytail.js`.
