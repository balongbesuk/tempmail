# TempMail Pribadi

Temp mail pribadi: satu alamat acak aktif `@galaxynet.my.id`, terima email saja
(tanpa kirim keluar), inbox web berpassword, alamat dan email otomatis terhapus
setelah 24 jam. Buat alamat baru menghapus alamat lama + emailnya.

## Arsitektur

```text
Pengirim → Cloudflare Email Routing catch-all @galaxynet.my.id
        → Worker tempmail-relay (email-worker.js, raw base64, maks 1 MB)
        → POST https://tempmail.galaxynet.my.id/webhook/email (X-Webhook-Secret)
        → server.js (zero-dependency Node) → data/mail.json
        → inbox web berpassword di 127.0.0.1:8790 (di belakang tunnel HTTPS)
```

Hanya alamat terdaftar (dibuat di UI, umur <24 jam) yang disimpan; alamat lain
dibuang diam-diam. Tidak ada server SMTP lokal dan tidak ada port mail yang
dibuka di VPS. Isi HTML email ditampilkan sebagai teks bersih (tidak dieksekusi),
lampiran berbahaya dibuang datanya dan tidak bisa diunduh.

## Jalan lokal

```bash
ACCESS_PASSWORD='ganti-sendiri' SESSION_SECRET='ganti-sendiri' \
WEBHOOK_SECRET='ganti-sendiri' DOMAIN=galaxynet.my.id WEB_PORT=8790 \
DATA_DIR=./data node server.js
```

Semua secret hanya dari environment — jangan commit nilai aslinya
(`.webhook-secret`, `ecosystem.config.cjs`, dan `data/` sudah di `.gitignore`).

## Deploy update

- VPS: upload `server.js` + `deploy-ui.sh` ke `/www/wwwroot/tempmail/`, lalu
  `bash deploy-ui.sh` sebagai root (restart PM2 `tempmail` saja; password,
  webhook secret, dan relay tidak diubah).
- Worker: deploy `email-worker.js` ke Worker `tempmail-relay` di Cloudflare
  (secret `WEBHOOK_SECRET` tetap yang lama). Server menerima `rawB64` baru
  maupun `raw` string lama, jadi urutan deploy VPS/Worker bebas.
- Tes: `node test-ponytail.js`
