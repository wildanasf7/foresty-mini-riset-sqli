# Deteksi Forensik GET SQL Injection pada Extended Access Log Berbasis Go

PoC (Proof of Concept) riset kualifikasi **FORESTY Mini Riset Level 2 (Digital Forensics)** oleh **Muhamad Wildan Assafari (103032500060)**, S-1 Teknologi Informasi, Telkom University.

Repositori ini berisi analyzer log forensik berbasis Go dan testbed HTTP lokal (127.0.0.1) untuk menguji deteksi serangan obfuscated GET-based SQL Injection secara offline dengan pendekatan ablation study 3 mode (baseline, normalize, full).

## Struktur Proyek
- cmd/analyzer/: CLI analyzer log forensik & runner benchmark 3 mode (baseline, normalize, full), stress-test, sensitivitas parameter, dan uji kecepatan
- cmd/testbed/: Server HTTP testbed lokal terisolasi (127.0.0.1) yang mencatat extended access log ($request_time / rt=...)
- internal/logparser/: Parser baris extended access log bergaya Nginx
- internal/normalizer/: Normalisasi berlapis (URL decoding rekursif, penghapusan komentar inline & MySQL executable comment /\*!...\*/, lowercase, dan pembersihan karakter kontrol)
- internal/detector/: Mesin deteksi 3 mode untuk ablation study beserta korelasi sliding window per-IP untuk time-based blind SQLi
- scripts/run_experiment.py: Generator trafik HTTP lokal terisolasi dan pelabel ground truth otomatis
- data/: Sampel extended access log (access_extended.log, stress_test.log) dan berkas ground truth (ground_truth.csv, stress_truth.csv)
- results/: Keluaran benchmark (benchmark_summary.json, category_breakdown.csv, sensitivity_sweep.csv)

## Cara Menjalankan Ulang (PowerShell)

1. Run seluruh unit test:
```powershell
go test -v ./...
```

2. Build binary testbed dan analyzer:
```powershell
go build -o bin/testbed.exe ./cmd/testbed
go build -o bin/analyzer.exe ./cmd/analyzer
```

3. Run eksperimen HTTP lokal (692 GET utama + 12 GET stress-test):
```powershell
python scripts/run_experiment.py
```

4. Run benchmark ablation study, audit batas gagal, uji sensitivitas, dan uji kecepatan 100.000 baris:
```powershell
.\bin\analyzer.exe -log data/access_extended.log -truth data/ground_truth.csv -stress-log data/stress_test.log -stress-truth data/stress_truth.csv -benchmark
```

5. Lihat daftar temuan forensik pada mode full:
```powershell
.\bin\analyzer.exe -log data/access_extended.log -mode full -show-alerts 5
```
