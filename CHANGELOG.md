# Changelog

## 2026-12-27 — Perbaikan lima temuan besar review Goldfish

- Konfigurasi fail-closed: `DOMAIN` wajib tanpa default pribadi, placeholder
  contoh dan secret pendek ditolak saat startup.
- Sesi login token acak dengan kedaluwarsa di server + tombol Keluar;
  cookie lama tidak berlaku lagi sesudah update.
- Konfirmasi sebelum alamat baru (menyebut alamat + jumlah email) dan sebelum
  hapus pesan; alamat kedaluwarsa tidak ditampilkan, ada keterangan
  "berlaku sampai".
- Domain pribadi tidak lagi hardcoded: Worker memakai variabel `WEBHOOK_URL`,
  contoh konfigurasi memakai `contoh.com`; README ada Uninstall (matikan
  catch-all dulu), Troubleshooting, dan `pm2 startup`. Script operasional
  pribadi dihapus dari repo.
- Email tidak hilang diam-diam: penolakan inbox penuh/terlalu besar jadi
  placeholder, lampiran ke-11 ditandai, inbox menampilkan 100 email,
  fetch UI cek status + timeout.
- CSRF token + cek Origin untuk alamat baru/hapus/keluar, batas login per-IP,
  perbandingan password aman untuk non-ASCII, label pengirim
  terverifikasi/tidak dari Authentication-Results.
