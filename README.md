# WinGuard Auditor v3

Alat audit keamanan, *persistence hunting*, monitoring jaringan, audit firewall, audit akun lokal, dan remediasi karantina Windows berbasis GUI (`CustomTkinter`).

## Fitur Utama
- **Dashboard Progres 0%-100%** dengan pembaruan daftar *publisher* online/offline.
- **Startup & Persistence + Whitelist** (Registry Run/RunOnce, Winlogon, IFEO, Startup Folder, Scheduled Tasks, Services, WMI).
- **Inspektor File & VirusTotal** (Authenticode Signature, SHA-256, VirusTotal API v3 & Web, Ekstraktor String).
- **Monitor Koneksi Jaringan** (TCP aktif, AbuseIPDB, dan Kill PID).
- **Firewall, Audit Akun, File `hosts`, & Karantina Defender** lengkap dengan ekspor laporan HTML/CSV.

## Penggunaan Cepat (.exe)
1. Buka tab **Releases** (atau **Actions** - unduh *Artifact*) untuk mengunduh `WinGuardAuditorV3.exe`.
2. Verifikasi integritas file memakai `SHA256SUMS.txt`.
3. Jalankan `WinGuardAuditorV3.exe` dengan hak akses Administrator (UAC).

## Menjalankan dari Kode Sumber
```powershell
pip install -r requirements.txt
python .\winguard_auditorv3.py
```
