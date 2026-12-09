# Link & QR X-Ray

Alat pendeteksi link phishing dan QR code berbahaya yang berjalan 100% di browser, tanpa server.

**Demo:** 

## Latar Belakang

Penipuan lewat link dan file di WhatsApp marak di Indonesia, mulai dari APK "undangan pernikahan", "foto paket", "surat tilang", sampai link palsu yang mencatut nama bank. Banyak korban tertipu karena orang awam tidak bisa membaca struktur URL: di `klikbca-verifikasi.login-user.xyz`, yang terlihat adalah "klikbca", padahal pemilik aslinya adalah `login-user.xyz`.

Link & QR X-Ray membantu pengguna memeriksa link dan QR code **sebelum diklik**, dengan penjelasan dalam bahasa Indonesia yang mudah dipahami.

## Fitur

- **Cek link**: tempel URL, langsung dianalisis.
- **Cek QR code**: upload, drag & drop, atau Ctrl+V gambar QR. Dibaca secara lokal dengan jsQR.
- **Skor risiko 0-100** dengan status AMAN, MENCURIGAKAN, atau BAHAYA TINGGI.
- **Anatomi URL**: memecah link menjadi protokol, subdomain, domain asli, TLD, path, dan query, supaya terlihat siapa pemilik link sebenarnya.
- **Temuan & peringatan** dengan penjelasan untuk orang awam.
- **Salin laporan / bagikan ke WhatsApp**, dengan link yang sudah "dijinakkan" (`hxxp`, `[.]`) agar tidak bisa terklik.

## Aturan Deteksi

| Pola | Poin Risiko |
|---|---|
| Ekstensi file berbahaya (`.apk`, `.exe`, `.bat`, `.scr`, `.zip`, dll.) | +50 (langsung Bahaya Tinggi) |
| Karakter `@` untuk menyamarkan host | +45 |
| Impersonasi merek (BCA, BRI, Mandiri, DANA, Shopee, dll.) di luar domain resmi | +45 |
| Alamat IP sebagai host | +40 |
| Punycode `xn--` (homograph attack) | +35 |
| TLD yang sering disalahgunakan (`.xyz`, `.top`, `.click`, dll.) | +25 |
| Tanpa HTTPS | +20 |
| URL shortener (`bit.ly`, `s.id`, `t.co`, dll.) | +20 |
| Subdomain berlapis (lebih dari 3 titik) | +15 |
| Kata pancingan, port tidak biasa, URL sangat panjang | +10 |
| Skema `javascript:`, `data:`, `vbscript:`, `file:` | Langsung Bahaya |

Status: **0-24** Aman, **25-59** Mencurigakan, **60-100** Bahaya Tinggi.

## Keamanan

- **Privat**: semua analisis berjalan di browser, tidak ada data yang dikirim ke server mana pun.
- **Anti-XSS**: semua input ditampilkan dengan `textContent`, tidak pernah dijalankan sebagai kode.
- **Content Security Policy** ketat, tanpa inline script.
- **Security headers** lewat `netlify.toml` Netlify: anti-clickjacking, HSTS, nosniff, Permissions-Policy.
- Link **tidak pernah dibuka otomatis**.
- Validasi input: panjang maksimal 2048 karakter, upload hanya gambar maksimal 5 MB.

## Tech Stack

- HTML5
- Tailwind CSS (CDN)
- Vanilla JavaScript
- [jsQR](https://github.com/cozmo/jsQR) 1.4.0
- Netlify (hosting)

## Struktur Project

```
link-qr-xray/
├── index.html     # Tampilan
├── app.js         # Mesin analisis & logika UI
├── netlify.toml   # Konfigurasi Netlify & security headers
├── .gitignore
└── README.md
```

## Menjalankan di Lokal

Tidak perlu instalasi. Clone repo, lalu buka `index.html` di browser.

```bash
git clone https://github.com/Muhammad-Alfikrah/link-qr-xray.git
```

## Batasan

Deteksi bersifat **heuristik** (berbasis pola), jadi bisa ada link berbahaya yang lolos atau link aman yang ditandai. Gunakan sebagai alat bantu waspada, bukan jaminan 100%. Kalau ragu, jangan klik.