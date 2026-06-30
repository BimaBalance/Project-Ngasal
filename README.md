## 📌 DISCLAIMER & PERINGATAN HUKUM

⚠️ **Penting untuk dibaca sebelum menggunakan koleksi tools ini.**

1. Tools ini dibuat semata-mata untuk tujuan edukasi, penelitian keamanan, dan pengujian di lingkungan yang telah mendapatkan izin tertulis dari pemilik sistem.

2. Penggunaan tanpa izin terhadap sistem, jaringan, atau data orang lain adalah tindakan melanggar hukum dan dapat dikenai sanksi pidana sesuai dengan:
   - Undang-Undang No. 11 Tahun 2008 tentang Informasi dan Transaksi Elektronik (UU ITE) sebagaimana telah diubah dengan UU No. 19 Tahun 2016 dan UU No. 1 Tahun 2024.
   - Pasal 30–35 UU ITE mengatur tentang akses ilegal, intersepsi, dan perubahan data tanpa hak.
   - Pasal 363 KUHP tentang pencurian dengan pemberatan (jika menyebabkan kerugian materil).
   - Peraturan Pemerintah No. 71 Tahun 2019 tentang Penyelenggaraan Sistem dan Transaksi Elektronik.
   - Undang-Undang No. 27 Tahun 2022 tentang Perlindungan Data Pribadi (PDP).

3. Pengembang (Bima Balance & Tim Ikan Julung Julung) TIDAK BERTANGGUNG JAWAB atas:
   - Penyalahgunaan tools ini oleh pihak ketiga.
   - Kerusakan, kehilangan data, atau konsekuensi hukum yang timbul dari penggunaan tools ini di luar ketentuan yang telah disebutkan.

4. Dengan mengunduh, menyalin, atau menggunakan tools ini, Anda dianggap telah memahami dan menyetujui seluruh isi disclaimer ini serta berkomitmen untuk menggunakan tools ini secara bertanggung jawab dan sesuai hukum yang berlaku.

5. Laporkan kerentanan yang ditemukan kepada pemilik sistem melalui saluran yang bertanggung jawab (responsible disclosure). Jangan mempublikasikan atau mengeksploitasi tanpa izin.

6. Tools ini tidak diperuntukkan bagi:  
   - Pelaku kejahatan siber (cybercriminal).  
   - Pihak yang berniat merusak, mencuri, atau mengganggu sistem orang lain.  
   - Penggunaan untuk aktivitas yang melanggar hukum di negara manapun.

---

## 📜 LISENSI

**MIT License** — Anda diperbolehkan untuk menggunakan, menyalin, memodifikasi, menggabungkan, menerbitkan, mendistribusikan, mensublisensikan, dan menjual salinan perangkat lunak ini, dengan syarat:

- Sertakan pemberitahuan hak cipta dan izin ini di semua salinan atau bagian penting dari perangkat lunak.
- Pengembang tidak bertanggung jawab atas segala klaim, kerusakan, atau kewajiban lainnya yang timbul dari penggunaan perangkat lunak ini.

---

## 🔥 DAFTAR TOOLS

### 1. XSS SEARCHING — ALL PARAMETERS EDITION

**Deskripsi:**  
Tools advanced XSS discovery engine dengan real-time stream processing, DOM-based detection, blind XSS support, dan 13 payload sources. Dirancang untuk menemukan Cross-Site Scripting (XSS) vulnerabilities dengan cepat dan akurat.

**Fitur Unggulan:**  
- Real-time stream processing (gau, wayback)  
- Test SEMUA parameter tanpa whitelist  
- DOM-based XSS detection (document.write, eval, innerHTML, event handler)  
- Blind XSS support (collaborator)  
- 13 payload sources (SecLists, PayloadBox, Swisskyrepo, HackVault, dll)  
- Adaptive rate limiting & proxy support  
- HTML, JSON, CSV, TXT reports

**Cara Pakai:**  
```bash
python3 xsssearch.py
```

Contoh Output:

```
[VULN] !! REFLECTED XSS: https://target.com/?q=<script>alert(1)</script>
[VULN] !! DOM XSS: https://target.com/?q=document.write('<script>alert(1)</script>')
```

---

2. SQLI SEARCHING — FALSE POSITIVE KILLER

Deskripsi:
SQL Injection Hunter dengan real-time stream processing, structural similarity check, out-of-band detection, dan full database dump. Didesain untuk menemukan SQLi vulnerabilities dengan false positive yang sangat minim.

Fitur Unggulan:

· Real-time stream processing
· Test SEMUA parameter + JSON body injection
· Out-of-band detection (DNS/HTTP callback via LOAD_FILE, xp_cmdshell)
· Full auto dump (database, tables, columns, data via binary search)
· Structural similarity check (minim false positive)
· Confidence score 0-100%
· 10 payload sources
· Adaptive rate limiting & proxy support
· HTML, JSON, CSV, TXT reports

Cara Pakai:

```bash
python3 sqlsearch.py
```

Pilih mode: 1 (Detect only) atau 2 (Detect + full dump)

Contoh Output:

```
[VULN] !! SQLi FOUND: https://target.com/?id=1' AND SLEEP(5)-- - (confidence: 90%)
[INFO] Database: mydb
[INFO] Tables: users, posts, comments
```

---

3. DIRECT LEAK — ULTIMATE EDITION

Deskripsi:
Directory listing hunter dengan real-time stream processing, auth bypass, S3 bucket detection, dan recursive scanning. Didesain untuk menemukan direktori terbuka dan misconfigurasi keamanan.

Fitur Unggulan:

· Real-time stream processing
· Auth bypass (15 default credentials)
· S3 bucket detection
· Recursive scanning (depth 2)
· 5 wordlist sources (SecLists)
· Adaptive rate limiting & proxy support
· HTML, JSON, CSV, TXT reports

Cara Pakai:

```bash
python3 direct.py
```

Contoh Output:

```
[VULN] !! DIRECTORY LISTING: https://target.com/admin/
[VULN] !! AUTH BYPASS: https://target.com/backup/ (creds=admin:admin)
[VULN] !! S3 BUCKET LISTING: https://target.com.s3.amazonaws.com/
```

---

✨ FITUR UMUM (SEMUA TOOLS)

Fitur Keterangan
Real-time Stream Processing Crawl dan testing berjalan bersamaan, tanpa nunggu proses selesai.
Test SEMUA Parameter Tidak ada whitelist, semua parameter (?id=, ?q=, ?binder=, dll.) akan diuji.
Adaptive Rate Limiting Kecepatan request menyesuaikan secara otomatis dengan respons server (429, 503).
Proxy Support Dukungan penuh untuk proxy (Burp/ZAP) untuk debugging.
Multi-Format Reports Hasil scan tersedia dalam format HTML (profesional), JSON, CSV, dan TXT.
Multi-Threaded Pemrosesan paralel untuk kecepatan maksimal.
Circuit Breaker Otomatis melewati host yang sering error dan akan reset secara periodik.
Error Handling Robust Tidak akan crash meskipun target mengalami error.
Checkpoint Proses dapat dilanjutkan jika terputus (kecuali untuk tools XSS).
Wordlist Otomatis Semua wordlist dan payload selalu diperbarui dari sumber raw GitHub.

---

🚀 INSTALASI & CARA PAKAI

📦 Instalasi (Untuk Semua Tools)

```bash
git clone https://github.com/BimaBalance/Project-Ngasal.git
cd Project-Ngasal
pip install requests tqdm
```

▶️ Cara Menjalankan

```bash
python3 xsssearch.py   # XSS Scanner
python3 sqlsearch.py   # SQLi Scanner
python3 direct.py      # Directory Leak Scanner
```

⚙️ Panduan Prompt Interaktif

Saat menjalankan tools, Anda akan diminta mengisi beberapa opsi:

· Domain Target : Masukkan domain yang akan di-scan (contoh: example.com).
· Proxy (Opsional) : Alamat proxy untuk Burp/ZAP (contoh: http://127.0.0.1:8080).
· Collaborator URL (Opsional) : Untuk Blind XSS atau OOB SQLi (contoh: http://collab.example.com).
· Header Auth (Opsional) : Header autentikasi (contoh: Authorization: Bearer token).
· Mode SQLi (khusus sqlsearch.py) : Pilih 1 (deteksi cepat) atau 2 (deteksi + full dump).

---

📂 STRUKTUR OUTPUT

Semua tools menghasilkan laporan dalam 4 format:

· *_report.html : Laporan HTML profesional dengan styling
· *_report.json : Data mentah dalam format JSON
· *_report.csv : Format spreadsheet (Excel-friendly)
· *_report.txt : Ringkasan teks polos

---

🔗 KREDIT & KONTAK

· Developer : Bima Balance
· Tim : Ikan Julung Julung
· License : MIT

📸 Instagram : @BimaKeseimbangan
💬 Telegram : @BimaBalance

<div align="center">
  <a href="https://instagram.com/BimaKeseimbangan">
    <img src="https://img.shields.io/badge/Instagram-%40BimaKeseimbangan-E4405F?style=for-the-badge&logo=instagram&logoColor=white">
  </a>
  <a href="https://t.me/BimaBalance">
    <img src="https://img.shields.io/badge/Telegram-%40BimaBalance-26A5E4?style=for-the-badge&logo=telegram&logoColor=white">
  </a>
</div>

---

⚠️ PERINGATAN AKHIR

"Dengan kekuatan besar, datanglah tanggung jawab yang besar."
— Uncle Ben (Spider-Man)

Gunakan tools ini dengan bijak. Jangan jadi sampah masyarakat digital.
Jika Anda tidak yakin, JANGAN GUNAKAN.

---

© 2026 Bima Balance & Tim Ikan Julung Julung
Hak Cipta Dilindungi Undang-Undang.
