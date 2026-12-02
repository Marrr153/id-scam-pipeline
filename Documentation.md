# Dokumentasi `id-scam-pipeline`

`id-scam-pipeline` adalah pipeline *passive discovery*, verifikasi berbasis *sandbox* browser, deduplikasi, klasifikasi AI, dan *human-in-the-loop review* untuk mendeteksi dan melaporkan situs web ilegal Indonesia (judi online, pinjol ilegal, phishing, dan scam digital) secara aman, legal, dan presisi tinggi.

---

## Daftar Isi

1. [Arsitektur Pipeline](#1-arsitektur-pipeline)
2. [Alur Status URL (Status Flow & State Machine)](#2-alur-status-url-status-flow--state-machine)
3. [Struktur Proyek](#3-struktur-proyek)
4. [Persiapan & Konfigurasi](#4-persiapan--konfigurasi)
5. [Cara Menjalankan Aplikasi](#5-cara-menjalankan-aplikasi)
6. [Panduan Penggunaan Dashboard](#6-panduan-penggunaan-dashboard)
7. [Referensi CLI Worker & API](#7-referensi-cli-worker--api)
8. [Pengujian & Batasan Keamanan](#8-pengujian--batasan-keamanan)

---

## 1. Arsitektur Pipeline

```text
[1. Discovery]      Passive feeds (CT Logs Cloudflare/DigiCert, crt.sh, OpenPhish, PhishingDB, DNS Pivot, Input Manual)
        |
        v
[2. Normalizer]     Normalisasi URL 1:1 sesuai aturan imphnen.dev -> Supabase PostgreSQL (UNIQUE dedupe)
        |
        v
[3. Verifier]       Docker + Playwright Chromium (non-root, read-only rootfs, no download, timeout 15s)
        |           Menyimpan clean_text (<= 2000 karakter) & screenshot JPEG (<= 150 KB) ke Supabase Storage
        v
[4. AI Triage]      Klasifikasi DeepSeek API atau Web-Chat fallback (kategori, confidence, catatan <= 140 karakter)
        |           + DNS Pivot otomatis untuk temuan ilegal dengan confidence >= 0.90
        v
[5. Review UI]      Dashboard FastAPI untuk reviewer (lock anti-bentrok, shortcut A/N/X, Copy Next 20 Links, Auto Submit)
```

---

## 2. Alur Status URL (Status Flow & State Machine)

Setiap URL yang masuk ke tabel `urls` di Supabase bergerak melalui alur status terstruktur agar tidak ada duplikasi pelaporan dan setiap tahap dapat dipantau dengan jelas.

### Diagram Alur Status

```mermaid
flowchart TD
    NEW["new\n(Baru masuk & dinormalisasi)"] --> VERIFYING["verifying\n(Sedang dicek browser)"]
    NEW -->|Langsung oleh worker/API| VERIFIED
    NEW -->|Timeout / Error / Trust+| DEAD

    VERIFYING --> VERIFIED["verified\n(Situs hidup + screenshot tersimpan)"]
    VERIFYING --> DEAD["dead_or_blocked\n(Mati / HTTP error / Trust+ / timeout)"]

    VERIFIED --> TRIAGED["triaged / ai_scored\n(Sudah diklasifikasi AI)"]
    VERIFIED -->|Review manual tanpa AI| APPROVED
    VERIFIED -->|Review manual tanpa AI| SKIPPED

    TRIAGED -->|Approve: A / N / Full Auto| APPROVED["approved\n(Siap di-export ke batch)"]
    TRIAGED -->|Skip: X| SKIPPED["skipped\n(Bukan target / dilewati)"]

    APPROVED -->|Cek Ulang Approved gagal| DEAD
    APPROVED -->|Copy Next 20 Links / Auto Submit| EXPORTED["exported\n(Sudah masuk batch, belum submitted)"]

    EXPORTED -->|Tandai Submitted / Auto Submit OK| SUBMITTED["submitted\n(Sudah dikirim ke portal target)"]
    EXPORTED -->|Duplikat di portal / Claimed External| CLAIMED["claimed_external\n(Sudah dilaporkan pihak lain)"]

    SUBMITTED --> VALID["valid\n(Diterima juri)"]
    SUBMITTED --> CLAIMED
    SUBMITTED --> REJECTED["rejected\n(Ditolak juri)"]
```

### Daftar & Penjelasan Lengkap Setiap Status

| Status | Tahap | Keterangan | Transisi Berikutnya |
| :--- | :--- | :--- | :--- |
| `new` | Ingestion / Discovery | URL baru masuk dari CT logs, public feeds, DNS pivot, atau input manual setelah dinormalisasi dan dideduplikasi (`UNIQUE normalized_url`). | `verifying`, `verified`, `dead_or_blocked` |
| `verifying` | Verifikasi | Status transisi sesuai state machine SRS saat URL sedang dibuka di browser sandbox. | `verified`, `dead_or_blocked` |
| `verified` | Verifikasi | Situs berhasil diakses (hidup), `final_normalized_url`, `page_title`, `clean_text`, dan screenshot JPEG tersimpan. Sudah bisa langsung direview manual jika AI nonaktif. | `triaged` / `ai_scored`, `approved`, `skipped` |
| `dead_or_blocked` | Verifikasi / Re-verify | Situs mati, DNS/koneksi gagal, timeout, redirect tidak valid, atau sudah terblokir (misalnya Internet Positif / Trust+). | *(Status akhir)* |
| `triaged` / `ai_scored` | AI Triage | URL sudah diklasifikasi AI (`ai_category`, `ai_confidence`, `ai_note`). Worker & endpoint triage menulis `triaged`; review queue membaca `ai_scored`, `triaged`, dan `verified`. | `approved`, `skipped` |
| `approved` | Human Review / Full Auto | URL disetujui sebagai situs ilegal dan siap masuk batch export (`batch_id IS NULL`). Bisa dicek ulang sebelum hari-H lewat fitur **Cek Ulang Approved**. | `exported`, `dead_or_blocked` |
| `skipped` | Human Review | URL dilewati oleh reviewer (misalnya situs legal, *parked*, atau tidak meyakinkan). | *(Status akhir)* |
| `exported` | Batch Export | URL sudah diklaim secara atomik ke dalam sebuah batch (`batch_id` terisi, maks 20 URL per batch) dan siap disubmit ke portal, **tetapi belum ditandai submitted**. | `submitted`, `claimed_external` |
| `submitted` | Pelaporan | URL/batch sudah disubmit ke portal target (baik manual lewat tombol **Tandai Submitted** maupun otomatis via Playwright **Auto Submit**). | `valid`, `claimed_external`, `rejected` |
| `claimed_external` | Pelaporan | URL terdeteksi sudah dilaporkan pihak lain / duplikat di portal target. | *(Status akhir)* |
| `valid` | Evaluasi Juri | Laporan dinyatakan valid oleh juri (status SRS). | *(Status akhir)* |
| `rejected` | Evaluasi Juri | Laporan ditolak oleh juri setelah `submitted` (status SRS). | *(Status akhir)* |

### Aturan Penting pada Alur Status

1. **Antrean Review (`REVIEWABLE_STATUSES`)**: Dashboard menampilkan URL dengan status `ai_scored`, `triaged`, dan `verified`, diurutkan dari `ai_confidence` tertinggi.
2. **Reviewer Lock (Anti-Bentrok)**: Saat reviewer membuka item di Review Queue, fungsi database `claim_url_for_review` mengunci baris tersebut (`locked_by`, `locked_at`) selama **5 menit** (`LOCK_TTL_SECONDS = 300`) menggunakan `FOR UPDATE SKIP LOCKED` agar beberapa reviewer tidak mereview URL yang sama bersamaan.
3. **Atomic Batch Export**: Fungsi database `export_next_batch` mengklaim maksimal **20 URL** berstatus `approved` dengan `batch_id IS NULL` dalam satu transaksi, membuat record di tabel `batches`, lalu mengubah statusnya menjadi `exported`. Link yang diekspor memprioritaskan `final_normalized_url` (jika terjadi redirect) agar sesuai tujuan akhir situs.
4. **Status Terkunci Keras (`HARD_BLOCKED_STATUSES`)**: Status `dead_or_blocked`, `skipped`, `exported`, `submitted`, `claimed_external`, dan `valid` tidak boleh otomatis masuk ulang ke antrean `approved`/`exported`.
5. **Kategori AI (`AI_CATEGORIES`)**:
   - Kategori ilegal (memenuhi syarat *filter Ilegal Saja*, *Full Auto*, dan *DNS Pivot*): `judol`, `pinjol`, `phishing`, `scam`.
   - Kategori non-ilegal / lainnya: `legit`, `parked`, `unclear`.

---

## 3. Struktur Proyek

```text
id-scam-pipeline/
├── src/
│   ├── app.py             # Server FastAPI dashboard & seluruh endpoint /api/*
│   ├── worker.py          # Background worker otomatis (discover -> verify -> triage -> reverify)
│   ├── config.py          # Konstanta status, state machine, batas ukuran, dan error code
│   ├── db.py              # Klien Supabase REST/RPC & upload screenshot ke Storage
│   ├── normalizer.py      # Normalisasi & validasi URL (aturan 1:1 imphnen.dev)
│   ├── cert_collector.py  # Passive discovery via Certificate Transparency Logs & crt.sh
│   ├── discover.py        # Pengambil public feeds (OpenPhish, PhishingDB)
│   ├── dns_pivot.py       # Ekspansi domain kembar (sibling domain) dari temuan ilegal
│   ├── verify.py          # Sandboxed Playwright Chromium verifier & kompresi JPEG
│   ├── ai_triage.py       # Integrasi DeepSeek API + export/import prompt web-chat
│   ├── submitter.py       # Otomatisasi submit batch ke portal target via Playwright
│   └── mock_target.py     # Portal simulasi lokal (port 8001) untuk uji coba Auto Submit
├── sql/
│   └── schema.sql         # Skema tabel batches & urls, indeks, RLS, dan fungsi RPC PostgreSQL
├── templates/
│   └── index.html         # Halaman utama Review Workbench
├── static/
│   ├── app.js             # Logika frontend dashboard, shortcut keyboard, dan auto-loop
│   └── styles.css         # Gaya tampilan (mendukung tema Dark / Light)
├── scripts/               # Utilitas benchmark & smoke test Supabase
├── tests/                 # Unit & integration tests
├── docker-compose.yml     # Orkestrasi kontainer hardened (dashboard, mock-target, auto-worker)
├── Dockerfile             # Image sandbox non-root dengan Playwright Chromium
├── .env.example           # Template environment variable
└── requirements.txt       # Dependensi Python
```

---

## 4. Persiapan & Konfigurasi

### 4.1. Setup Database Supabase

1. Buat proyek Supabase baru (atau gunakan proyek yang sudah ada).
2. Buka **SQL Editor** di Supabase lalu jalankan seluruh isi file `sql/schema.sql`. Script ini akan membuat:
   - Tabel `batches` dan `urls` beserta indeks optimasi.
   - Row Level Security (RLS) aktif pada kedua tabel (backend mengakses lewat `service_role` key).
   - Fungsi RPC `public.claim_url_for_review` dan `public.export_next_batch`.
3. Buat **Storage Bucket** private bernama `screenshots` (atau sesuaikan dengan `SUPABASE_STORAGE_BUCKET`).

### 4.2. Konfigurasi File `.env`

Salin `.env.example` menjadi `.env` lalu isi kredensial yang sesuai:

```env
# Supabase (PostgreSQL + Storage bucket)
SUPABASE_URL=https://your-project-id.supabase.co
SUPABASE_SERVICE_KEY=your-supabase-service-role-key
SUPABASE_STORAGE_BUCKET=screenshots

# DeepSeek AI (opsional; jika kosong, tetap bisa review manual atau pakai Prompt 30)
DEEPSEEK_API_KEY=your-deepseek-api-key
DEEPSEEK_BASE_URL=https://api.deepseek.com
DEEPSEEK_MODEL=deepseek-chat

# Identitas default reviewer di dashboard
REVIEWER_NAME=member-1

# Batas verifier
VERIFY_TIMEOUT_MS=15000
SCREENSHOT_JPEG_QUALITY=60

# Portal target untuk fitur Auto Submit
# Default Docker: http://mock-target:8001 | Default lokal: http://127.0.0.1:8001
SUBMIT_TARGET_URL=http://127.0.0.1:8001
SUBMIT_LINKS_SELECTOR=textarea[name="links"]
SUBMIT_REPORTER_SELECTOR=input[name="reporter"]
SUBMIT_BUTTON_SELECTOR=button[type="submit"]
SUBMIT_SUCCESS_SELECTOR=[data-submit-status="ok"]
```

---

## 5. Cara Menjalankan Aplikasi

### Opsi A: Menggunakan Docker Compose (Direkomendasikan)

Docker menjalankan verifier dengan *sandbox* ketat (`read_only: true`, `cap_drop: ALL`, `no-new-privileges`, batas RAM 1 GB, dan `init: true`).

```bash
# Menjalankan Dashboard (port 8000) + Mock Target Portal (port 8001)
docker compose up -d --build

# Menjalankan sekaligus dengan Auto Worker di background (discover -> verify -> triage)
docker compose --profile auto up -d --build

# Melihat log worker
docker compose logs -f auto-worker

# Menghentikan layanan
docker compose down
```

### Opsi B: Menjalankan Secara Lokal (Python)

```bash
# 1. Buat virtual environment & install dependensi
python -m venv .venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
playwright install chromium

# 2. Jalankan Dashboard UI (http://127.0.0.1:8000)
python -m uvicorn src.app:app --host 127.0.0.1 --port 8000 --reload

# 3. (Opsional) Jalankan Mock Target Portal di terminal terpisah (http://127.0.0.1:8001)
python -m uvicorn src.mock_target:app --host 127.0.0.1 --port 8001

# 4. (Opsional) Jalankan Background Worker di terminal terpisah
python -m src.worker all
```

---

## 6. Panduan Penggunaan Dashboard

Buka browser dan akses `http://127.0.0.1:8000`.

### 6.1. Header & Status Bar

- **Ringkasan Status**: Menampilkan jumlah real-time untuk `Review` (gabungan `ai_scored`, `triaged`, `verified`), `Approved`, `Submitted`, `New`, `Exported`, `Claimed`, dan `Skipped`.
- **Identitas Reviewer (`@nama`)**: Isi nama unik tiap anggota tim agar *reviewer lock* dan catatan `reviewed_by` tercatat per orang.
- **Tombol Utama**:
  - **Light / Dark**: Ganti tema tampilan.
  - **Refresh**: Muat ulang antrean dan statistik.
  - **Auto Submit**: Mengirim batch ke portal target via Playwright sesuai mode aktif (`Review Dulu` atau `Auto Submit (AI)`).
  - **Copy Next 20 Links**: Mengekspor maksimal 20 URL `approved` secara atomik menjadi batch berstatus `exported` dan menampilkan modal salin teks.

### 6.2. Auto Pipeline

Panel atas menyediakan kontrol otomasi langsung dari browser:

- **Mode**:
  - `Review Dulu` *(disarankan)*: Menjalankan *discover → verify → AI triage*, lalu menunggu reviewer menyetujui di galeri sebelum diekspor/disubmit.
  - `Auto Submit (AI)`: Saat **Auto Submit** dijalankan, item `triaged`/`ai_scored` berkategori ilegal dengan confidence di atas ambang otomatis di-`approve`, di-export, dan disubmit ke portal target.
- **Jeda (detik)**: Interval antar siklus otomatis (default `30s`).
- **AI API**: Centang untuk memanggil DeepSeek API otomatis saat siklus berjalan.
- **1x**: Menjalankan 1 siklus pipeline saja.
- **Mulai Otomatis**: Menjalankan loop pipeline secara berkala hingga dihentikan.

### 6.3. Alat Manual (`Alat Manual +`)

Klik tombol **Alat Manual +** untuk membuka 4 panel kontrol manual:

1. **CT Discovery**: Pilih sumber (`CT Logs Cloudflare + DigiCert`, `Public Feeds OpenPhish + PhishingDB`, atau `crt.sh 7 hari`), atur `Max` dan `Durasi`, lalu klik **Cari Domain Baru**. URL baru masuk dengan status `new`.
2. **Manual URLs**: Tempel daftar URL (1 URL per baris), lalu klik **Masukkan Antrean**. URL otomatis dinormalisasi dan dideduplikasi.
3. **Browser Capture**:
   - **Verifikasi & Screenshot**: Memproses antrean `new` sejumlah `Batch` menggunakan Playwright, lalu mengubah status menjadi `verified` atau `dead_or_blocked`.
   - **Cek Ulang Approved**: Memverifikasi ulang URL berstatus `approved` (yang belum masuk batch). Jika situs sudah mati atau terblokir Trust+, statusnya otomatis diubah menjadi `dead_or_blocked`.
4. **AI Triage**:
   - **DeepSeek API**: Mengklasifikasi antrean `verified` via API menjadi `triaged`.
   - **Prompt 30 & Import Hasil AI**: Alternatif tanpa API key — salin prompt berisi hingga 30 situs, jalankan di web-chat AI, lalu tempel balasan JSON-nya dan klik **Import Hasil AI**.

### 6.4. Review Queue & Shortcut Keyboard

Klik salah satu kartu di **Review Queue** (bisa difilter `Semua` atau `Ilegal Saja`) untuk melihat screenshot penuh, URL awal vs final, judul halaman, hasil AI, dan `clean_text` di panel Inspector.

| Tombol / Shortcut | Aksi | Perubahan Status |
| :--- | :--- | :--- |
| `A` atau tombol **Approve** | Menyetujui situs ilegal | `verified` / `triaged` → `approved` |
| `N` lalu ketik catatan + `Enter` | Menyetujui situs dengan catatan (maks 140 karakter) | `verified` / `triaged` → `approved` |
| `X` atau tombol **Skip** | Melewati situs | `verified` / `triaged` → `skipped` |
| `←` / `→` | Pindah ke kartu sebelumnya / berikutnya | *(Navigasi)* |
| `Esc` | Menutup modal / zoom screenshot | *(Navigasi)* |

### 6.5. Export Batch & Pelaporan (Riwayat Batch)

1. Setelah ada URL berstatus `approved`, klik **Copy Next 20 Links**.
2. Modal **Batch Export** muncul dengan daftar maksimal 20 link (status berubah menjadi `exported`).
3. Klik **Salin ke Clipboard**, kirimkan ke portal pelaporan resmi, lalu klik **Tandai Submitted** (status menjadi `submitted`) atau **Claimed External** jika sudah dilaporkan pihak lain.
4. Di bagian **Riwayat Batch** (paling bawah), Anda dapat:
   - **Copy**: Menyalin ulang daftar link batch tersebut.
   - **Auto Submit**: Mengirim ulang batch tersebut ke portal target via Playwright.
   - **Tandai Submitted** / **Claimed External**: Memperbarui status seluruh batch sekaligus, atau buka **Lihat N link** untuk mengubah status per URL.

---

## 7. Referensi CLI Worker & API

### 7.1. CLI Worker (`src.worker`)

```bash
# Menjalankan semua tahap (discover -> verify -> triage + DNS pivot) terus-menerus
python -m src.worker all

# Menjalankan 1 siklus saja lalu berhenti
python -m src.worker all --once

# Menjalankan tahap tertentu saja
python -m src.worker discover --once --backfill 2000 --collect-duration 20
python -m src.worker verify --once --verify-batch 10 --verify-concurrency 4
python -m src.worker triage --once

# Mengecek ulang link berstatus approved (membuang situs mati / terblokir Trust+)
python -m src.worker reverify
```

### 7.2. CLI Normalizer (`src.normalizer`)

```bash
python -m src.normalizer "https://www.TokoBudi.id/?utm=ig#promo" "tokobudi.id/Produk"
```

### 7.3. Ringkasan Endpoint API (`src/app.py`)

| Method | Endpoint | Fungsi |
| :--- | :--- | :--- |
| `GET` | `/` | Halaman Dashboard Review Workbench |
| `GET` | `/health` | Health check server |
| `POST` | `/api/pipeline/ingest` | Input URL manual (normalisasi + simpan `new`) |
| `POST` | `/api/pipeline/collect` | Jalankan passive discovery (`tail`, `feeds`, `crtsh`) |
| `POST` | `/api/pipeline/verify` | Verifikasi batch URL `new` via Playwright |
| `POST` | `/api/pipeline/reverify-approved` | Cek ulang URL `approved` agar situs mati dibuang |
| `POST` | `/api/pipeline/triage/api` | Jalankan AI triage via DeepSeek API |
| `POST` | `/api/pipeline/triage/export-prompts` | Export prompt batch (maks 30 situs) untuk web-chat AI |
| `POST` | `/api/pipeline/triage/import` | Import JSON hasil klasifikasi dari web-chat AI |
| `GET` | `/api/review/queue` | Ambil daftar antrean review & ringkasan jumlah per status |
| `POST` | `/api/review/lock` | Kunci 1 URL secara atomik untuk reviewer |
| `POST` | `/api/review/{url_id}/decide` | Simpan keputusan reviewer (`approve` / `skip` + catatan) |
| `POST` | `/api/export-next-20` | Klaim atomik maks 20 URL `approved` → buat batch `exported` |
| `GET` | `/api/batches` | Ambil riwayat batch beserta daftar URL dan statusnya |
| `POST` | `/api/batches/{batch_id}/status` | Ubah status semua URL dalam 1 batch (`submitted` / `claimed_external`) |
| `POST` | `/api/urls/{url_id}/status` | Ubah status 1 URL (`submitted` / `claimed_external`) |
| `POST` | `/api/pipeline/auto-submit` | Export & kirim batch otomatis ke portal target via Playwright |
| `POST` | `/api/batches/{batch_id}/auto-submit` | Kirim ulang batch yang sudah ada ke portal target via Playwright |

---

## 8. Pengujian & Batasan Keamanan

### Menjalankan Unit & Integration Tests

```bash
python -m unittest discover -s tests -v
```

### Batasan Legal & Keamanan

- Seluruh proses discovery bersifat **pasif dan read-only** (tanpa port scanning, eksploitasi, brute-force, atau DDoS).
- Verifier tidak pernah login, mendaftar akun, mengisi data pribadi, atau melakukan transaksi di situs target.
- Situs mencurigakan dibuka di dalam kontainer Docker terisolasi dengan unduhan dinonaktifkan (*downloads off*).
- Jangan arahkan `Auto Submit` ke portal resmi tanpa izin tertulis dari penyelenggara; gunakan mode manual **Copy Next 20 Links** atau uji terlebih dahulu pada `mock-target` (`http://127.0.0.1:8001`).
