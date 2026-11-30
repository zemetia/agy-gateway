# agy-gateway

Gateway HTTP kecil yang membungkus **Antigravity CLI (`agy`)**, agen Gemini dari Google, di dalam container Docker. Aplikasi lain (misalnya **zemetiash** berbasis Next.js, lalu bot WhatsApp) cukup mengirim prompt dan file lewat HTTP di jaringan privat. Gateway menjalankan `agy` secara headless di workspace khusus untuk tiap task, lalu mengembalikan teks jawaban dan file hasil (gambar/dokumen).

- Stack: Node 22, TypeScript, Fastify, Zod, Vitest.
- Deploy: Docker Compose di **Dokploy**, **tanpa port yang dipublikasikan**.
- Mendukung **beberapa akun Google** untuk agy, masing-masing dengan state login terpisah.

---

## Daftar isi

1. [Cara kerja](#cara-kerja)
2. [Model keamanan](#model-keamanan)
3. [Fakta tentang agy (sudah dicek)](#fakta-tentang-agy-sudah-dicek)
4. [Setup di Dokploy](#setup-di-dokploy)
5. [Login agy (sekali per akun)](#login-agy-sekali-per-akun)
6. [Konfigurasi (.env)](#konfigurasi-env)
7. [API v1](#api-v1)
8. [Contoh curl](#contoh-curl)
9. [Memanggil dari aplikasi lain](#memanggil-dari-aplikasi-lain)
10. [Pengembangan lokal & test](#pengembangan-lokal--test)
11. [Troubleshooting](#troubleshooting)
12. [Hal yang belum bisa dipastikan](#hal-yang-belum-bisa-dipastikan)

---

## Cara kerja

```
 zemetiash / bot WA ──HTTP (Bearer)──▶ agy-gateway ──spawn──▶ agy -p "<prompt>" --output-format json
        (jaringan privat agy-internal)      │                     cwd = /workspace/tasks/<id>/
                                            │                     HOME = /data/accounts/<akun>/
                                            └─ antrean + limit + timeout + TTL cleanup
```

Setiap task:

1. Mendapat ID (UUID) dan folder `/workspace/tasks/<id>/` dengan subfolder `in/` (file input) dan `out/` (file output).
2. Prompt Anda dibungkus dengan instruksi singkat: file input ada di `./in/`, dan semua file hasil **wajib** ditulis ke `./out/`.
3. `agy` dijalankan dengan `-p`, `--output-format json`, `--disable-slash-commands`, plus `--model`/`--effort` bila diminta. Prosesnya berjalan di process group sendiri.
4. Jika timeout atau dibatalkan, **seluruh process tree** dibunuh (SIGTERM ke group, lalu SIGKILL setelah `KILL_GRACE_SEC`).
5. Hasil berupa teks jawaban, status agy, usage token, dan daftar artifact dari `out/`. Semuanya bisa dibaca lewat API sampai dihapus oleh TTL cleanup.

## Model keamanan

| Aspek | Perilaku |
| --- | --- |
| Jaringan | Tidak ada `ports:` di compose, hanya `expose: 8080`. API hanya bisa diakses dari container di network privat `agy-internal` (atau `dokploy-network` kalau Anda memilihnya). |
| Autentikasi | Semua endpoint kecuali `GET /health` wajib memakai `Authorization: Bearer <token>`. Token diambil dari `AGY_GATEWAY_TOKENS` atau `AGY_GATEWAY_TOKENS_FILE` (Docker secret), minimal 32 karakter. Perbandingannya constant-time (digest SHA-256 + `timingSafeEqual`, semua token dicek). |
| Isolasi antar-aplikasi | Setiap token = satu "owner". Task milik token A tidak terlihat oleh token B (hasilnya 404). Gunakan satu token per aplikasi. |
| Rate limit | `RATE_LIMIT_PER_MIN` per token. Request tanpa token yang valid dibatasi per IP. Kalau lewat batas, respons 429 + `Retry-After`. |
| Logging | Header `authorization`/`cookie` di-redact. Token, prompt, dan isi file tidak pernah di-log. Metadata task di disk tidak menyimpan prompt. |
| Rahasia ke agy | Variabel `AGY_GATEWAY_*` dihapus dari environment proses agy. |
| File input | Hanya ekstensi yang ada di allowlist (png, jpg/jpeg, webp, gif, pdf, txt, md, csv, docx, xlsx, json). MIME yang dikirim client harus cocok, dan untuk format biner magic bytes-nya diperiksa. File teks tidak boleh mengandung byte NUL. Nama file disanitasi (tanpa path, tanpa titik di depan, hanya `[A-Za-z0-9._-]`) dan dibuat unik. Ukuran dibatasi per file dan per request. |
| Download artifact | Path traversal ditolak (`..`, path absolut, backslash, symlink, dan apa pun di luar `out/`). File dikirim sebagai `attachment` dengan `nosniff` dan CSP `sandbox`. |
| Container | User non-root (`node`, uid 1000), `cap_drop: ALL`, `no-new-privileges`, `pids_limit`, tini sebagai PID 1, binary agy milik root dengan auto-update dimatikan. |
| Izin tool agy | Default-nya mode headless `auto` milik agy: edit di workspace dan perintah aman disetujui otomatis, sedangkan aksi berisiko di-*soft-deny*. `AGY_SKIP_PERMISSIONS=true` mengaktifkan `--dangerously-skip-permissions`. **Jangan nyalakan** kalau prompt berasal dari pengguna yang tidak dipercaya. |

**Risiko yang tetap ada (penting):**

- agy adalah agen yang bisa membaca file dan menjalankan perintah. Semua akun berjalan sebagai user Unix yang sama, jadi secara teori task milik akun A bisa membaca file token akun B di `/data/accounts/` atau workspace task lain. Anggap semua pemegang token gateway sebagai pihak yang dipercaya. Jangan teruskan prompt mentah dari publik (misalnya pesan WhatsApp sembarang orang) tanpa filter di aplikasi pemanggil.
- Prompt injection dari file input (PDF/gambar) tetap mungkin terjadi. Mode `auto` membatasi dampaknya, tetapi tidak menghilangkannya.

## Fakta tentang agy (sudah dicek)

Diperiksa pada agy **1.5.20** (`agy --help`, `agy models`, dokumentasi resmi di `antigravity.google/docs`, skrip installer resmi, dan percobaan langsung):

- **Instalasi**: `curl -fsSL https://antigravity.google/cli/install.sh | bash`. Skrip ini membaca manifest `…/manifests/linux_<arch>.json` (isinya `version`, `url`, `sha512`), mengunduh `cli_linux_<arch>.tar.gz` yang berisi satu binary `antigravity`, lalu memasangnya sebagai `~/.local/bin/agy`. Dockerfile melakukan hal yang sama, tetapi dengan **versi dan SHA-512 yang di-pin** (1.5.20, amd64 + arm64). Binary Linux di-link dinamis ke glibc (butuh GLIBC ≥ 2.26), jadi image memakai Debian bookworm, bukan Alpine.
- **Headless**: `agy -p "<prompt>" --output-format json` mengeluarkan satu objek JSON `{conversation_id, status, response, duration_seconds, num_turns, usage{…}}`. Kalau berhasil, exit code 0 dan `status: "SUCCESS"`. Ini sudah dicoba langsung.
- **Working directory**: agy memakai cwd sebagai workspace. Sudah dicoba: membaca `in/data.csv` lalu menulis `out/result.txt` di cwd berhasil.
- **Model/tier**: `--model <id>` dan `--effort low|medium|high|xhigh|max`. Daftar model bisa dilihat dengan `agy models` (contoh: `gemini-3.8-flash-low|medium|high`, `gemini-4-hydrogen-low…xhigh`).
- **Izin**: sejak v1.5.7, headless default-nya mode `auto`. `--dangerously-skip-permissions` menyetujui semua tool.
- **Auth**: login dilakukan dengan menjalankan `agy` **tanpa argumen** secara interaktif (tidak ada subcommand `login`). Kalau tidak ada browser, agy memakai alur URL + kode (buka URL di komputer Anda, lalu tempel kodenya kembali). Run headless yang belum login akan gagal, tidak menunggu input. Sudah dicoba: `agy models` tanpa sesi keluar dengan kode 1 dan pesan *"Please sign in to view available models…"*. Gateway memakai perilaku ini untuk mendeteksi status login.
- **Lokasi state**: konfigurasi ada di `~/.gemini/antigravity-cli/` dan `~/.gemini/config/`. Token disimpan di keyring OS (Linux: Secret Service/dbus). Container tidak punya keyring, jadi image men-set `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` supaya token disimpan sebagai file. Variabel ini ditemukan di binary agy dan **tidak terdokumentasi** (lihat [bagian terakhir](#hal-yang-belum-bisa-dipastikan)).
- **Isolasi multi-akun**: state agy mengikuti `HOME`. Sudah dicoba: dengan `HOME` kosong + `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`, agy membuat `~/.gemini/...` baru di HOME itu dan menganggap dirinya belum login. Karena itu tiap akun = satu direktori `HOME` sendiri: `/data/accounts/<id>/`.
- **Auto-update**: agy memperbarui dirinya sendiri di background. Di image hal ini dimatikan (`AGY_CLI_DISABLE_AUTO_UPDATE=true`, ditemukan di binary), dan binary-nya memang tidak bisa ditulis oleh user `node`. Untuk upgrade, ganti versi + SHA di Dockerfile.

## Setup di Dokploy

1. **Buat network privat** (sekali saja, di server):

   ```bash
   docker network create agy-internal
   ```

   Sambungkan aplikasi pemanggil (zemetiash, bot WA) ke network yang sama. Alternatif yang lebih praktis: set `AGY_NETWORK=dokploy-network` di `.env`, karena aplikasi Dokploy biasanya sudah ada di network itu. Network ini tetap privat di server, tetapi dipakai bersama semua aplikasi Dokploy.

2. Di Dokploy: **Create Service → Compose**, arahkan ke repo ini (atau upload), dengan compose path `docker-compose.yml`.
3. Di tab **Environment**, salin isi `.env.example`, lalu isi minimal:

   ```env
   AGY_GATEWAY_TOKENS=<token-zemetiash>,<token-bot-wa>
   ```

   Buat token dengan `openssl rand -hex 32`, satu token per aplikasi.
4. **Jangan** menambahkan domain/port di Dokploy untuk service ini. Gateway tidak perlu diekspos ke internet.
5. Deploy. Volume `agy-accounts` (state login) dan `agy-workspace` (task) akan dibuat otomatis dan tetap ada saat redeploy.
6. Login akun agy (lihat bagian berikutnya), lalu cek:

   ```bash
   docker exec -it <container> node -e "fetch('http://127.0.0.1:8080/health').then(r=>r.text()).then(console.log)"
   ```

   Di respons, `accounts.loggedIn` harus ≥ 1.

Dari container lain di network yang sama, base URL-nya adalah **`http://agy-gateway:8080`**.

## Login agy (sekali per akun)

Setiap akun Google disimpan di `/data/accounts/<id>/` pada volume `agy-accounts`, jadi login tetap ada walaupun container dibuat ulang. Gunakan akun **Anda sendiri**. Gateway tidak pernah login sendiri.

```bash
# Cari nama container (di Dokploy biasanya diawali nama project)
docker ps --filter name=agy-gateway

# Tambah akun "main" (email & label opsional, hanya untuk ditampilkan di API)
docker exec -it <container> add-account main you@gmail.com "Akun utama"
```

Skrip `add-account` akan:

1. Membuat `/data/accounts/main/` (permission 700) dan `account.json` yang berisi email/label (tanpa rahasia).
2. Menambahkan `/workspace/tasks` ke `trustedWorkspaces` agy untuk akun itu.
3. Menjalankan `agy` secara interaktif dengan `HOME` akun tersebut. Karena tidak ada browser, agy menampilkan URL sign-in. Buka URL itu di komputer Anda, login dengan akun Google yang dimaksud, lalu tempel kodenya kembali ke terminal. Jawab pertanyaan first-run, lalu keluar (`/exit` atau Ctrl+C).
4. Memverifikasi login dengan `agy models`.

Akun tambahan:

```bash
docker exec -it <container> add-account kedua other@gmail.com
```

Perintah bantu lain:

```bash
docker exec -it <container> agy-as main models        # jalankan agy sebagai akun tertentu
docker exec -it <container> remove-account kedua --yes # hapus akun + tokennya
```

Gateway memindai ulang akun setiap `AGY_HEALTH_CHECK_INTERVAL_SEC` detik. Untuk memindai saat itu juga, panggil `GET /v1/accounts?refresh=1`.

**Pemilihan akun per task:**

- Field `account` (id atau email) memilih akun secara eksplisit. Akun yang tidak dikenal menghasilkan **404 `unknown_account`**, dan akun yang belum login menghasilkan **409 `account_logged_out`**.
- Tanpa `account`:
  - `ACCOUNT_SELECTION=round-robin` (default): task dibagi bergiliran ke akun yang sudah login dan masih punya slot kosong.
  - `ACCOUNT_SELECTION=default`: selalu memakai `DEFAULT_ACCOUNT`.
  - Kalau tidak ada akun yang login sama sekali, hasilnya **503 `no_account_available`**.
- Batas paralel: `MAX_CONCURRENCY` (global) dan `MAX_CONCURRENCY_PER_ACCOUNT`. Task yang menunggu akun sibuk tidak menahan task untuk akun lain.
- Kalau agy membalas "please sign in", akun langsung ditandai logout.

## Konfigurasi (.env)

Semua variabel beserta default-nya ada di [`.env.example`](.env.example). Yang paling penting:

| Variabel | Default | Keterangan |
| --- | --- | --- |
| `AGY_GATEWAY_TOKENS` / `_FILE` | – (wajib) | Token bearer, dipisah koma, masing-masing ≥ 32 karakter. |
| `RATE_LIMIT_PER_MIN` | 60 | Jumlah request per menit per token. |
| `MAX_CONCURRENCY` / `MAX_CONCURRENCY_PER_ACCOUNT` | 2 / 1 | Jumlah agy yang boleh berjalan paralel. |
| `MAX_QUEUE` | 50 | Panjang antrean. Kalau penuh, respons 503 `queue_full`. |
| `DEFAULT_TIMEOUT_SEC` / `MAX_TIMEOUT_SEC` | 300 / 1800 | Timeout per task. Setelah lewat, seluruh process tree dibunuh. |
| `MAX_FILE_BYTES` / `MAX_REQUEST_BYTES` / `MAX_FILES` | 10 MB / 25 MB / 10 | Batas upload. |
| `INLINE_ARTIFACT_MAX_BYTES` | 5 MB | Total byte artifact yang boleh dikirim inline (base64) per respons. |
| `TASK_TTL_SEC` | 86400 | Task yang sudah selesai (beserta file-nya) dihapus setelah durasi ini. |
| `AGY_DEFAULT_MODEL`, `AGY_ALLOWED_MODELS`, `AGY_TIER_MODELS` | – | Model default, allowlist model, dan alias tier (`flash=…,pro=…`). |
| `ACCOUNT_SELECTION`, `DEFAULT_ACCOUNT` | round-robin, – | Cara memilih akun. |
| `AGY_SKIP_PERMISSIONS` | false | `--dangerously-skip-permissions`. Lihat model keamanan. |
| `AGY_NETWORK` | agy-internal | Network Docker eksternal yang dipakai bersama pemanggil. |

## API v1

Semua respons berformat JSON, dan semua endpoint `/v1/*` wajib memakai `Authorization: Bearer <token>`.

### `POST /v1/tasks`

Bisa berupa `application/json` atau `multipart/form-data`.

| Field | Tipe | Keterangan |
| --- | --- | --- |
| `prompt` | string, wajib | Maksimal `MAX_PROMPT_CHARS`. |
| `files` | JSON: `[{name, mime?, contentBase64}]`; multipart: part file bernama `files` | Input gambar/dokumen. |
| `model` | string | ID model agy (`agy models`). Tidak boleh dipakai bersama `tier`. |
| `tier` | string | Alias dari `AGY_TIER_MODELS`, misalnya `flash` atau `pro`. |
| `effort` | `low\|medium\|high\|xhigh\|max` | Tingkat reasoning. |
| `timeoutSec` | int, 5…`MAX_TIMEOUT_SEC` | Default `DEFAULT_TIMEOUT_SEC`. |
| `mode` | `sync\|async` | Default `async`. `sync` menunggu sampai task selesai. |
| `account` | string | ID atau email akun agy. |
| `inlineArtifacts` | boolean | Untuk `sync`: sertakan isi artifact kecil sebagai base64. |

Respons: `202` + header `Location` untuk async, atau `200` untuk sync. Body-nya berupa objek task:

```json
{
  "id": "5b0e…",
  "status": "succeeded",
  "mode": "sync",
  "account": "main",
  "accountPinned": false,
  "model": "gemini-3.8-flash-medium",
  "effort": null,
  "timeoutSec": 300,
  "createdAt": "…", "startedAt": "…", "finishedAt": "…",
  "inputs": [{ "name": "foto.png", "mime": "image/png", "size": 48213 }],
  "output": {
    "text": "Ini grafik penjualan… File: out/ringkasan.pdf",
    "agyStatus": "SUCCESS",
    "conversationId": "…",
    "usage": { "input_tokens": 18000, "output_tokens": 210, "total_tokens": 18210 },
    "durationSeconds": 16.4
  },
  "error": null,
  "artifacts": [
    { "name": "ringkasan.pdf", "mime": "application/pdf", "size": 30211,
      "url": "/v1/tasks/5b0e…/artifacts/ringkasan.pdf", "base64": "JVBERi0…" }
  ]
}
```

Status task: `queued`, `running`, `succeeded`, `failed`, `cancelled`. Kalau gagal, `error.code` berisi salah satu dari `timeout`, `agy_failed`, `cancelled`, `account_logged_out`, `no_account_available`, `gateway_restarted`, atau `runner_error`.

Kode error HTTP:

- 400: validasi.
- 401: token salah atau tidak ada.
- 404: task/akun tidak ditemukan.
- 409: akun belum login.
- 413: ukuran terlalu besar.
- 415: tipe file ditolak.
- 429: rate limit.
- 503: antrean penuh atau tidak ada akun.

### `GET /v1/tasks/:id`

Mengembalikan status, output teks, dan daftar artifact. Tambahkan `?inline=1` untuk menyertakan artifact sebagai base64 (dibatasi `INLINE_ARTIFACT_MAX_BYTES`).

### `GET /v1/tasks/:id/artifacts/:name`

Mengunduh file dari `out/`. Subfolder diizinkan (`artifacts/charts/a.png`), sedangkan traversal selalu menghasilkan 404.

### `DELETE /v1/tasks/:id`

Membatalkan task kalau masih berjalan (process tree dibunuh), lalu menghapus workspace dan record-nya. Dengan `?keepFiles=1`, gateway hanya membatalkan task dan menyimpan hasilnya.

### `GET /v1/accounts`

Menampilkan daftar akun: `id`, `email`, `label`, `loggedIn`, `checkedAt`, `lastUsedAt`, `running`, dan `queued`. Token atau isi file auth tidak pernah ditampilkan. Tambahkan `?refresh=1` untuk memindai ulang dan mengecek login saat itu juga.

### `GET /health` (tanpa auth)

```json
{ "status": "ok",
  "agy": { "installed": true, "version": "1.5.20", "checkedAt": "…" },
  "accounts": { "total": 2, "loggedIn": 2 },
  "queue": { "running": 0, "queued": 0, "maxConcurrency": 2, "maxConcurrencyPerAccount": 1 } }
```

## Contoh curl

Jalankan dari container lain di network `agy-internal`, misalnya `docker run --rm -it --network agy-internal curlimages/curl sh`.

```bash
GW=http://agy-gateway:8080
TOKEN=<token-anda>

# 1) Prompt teks, tunggu hasilnya (sync)
curl -s $GW/v1/tasks \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"prompt":"Ringkas manfaat energi surya dalam 3 poin","mode":"sync","tier":"flash"}'

# 2) Kirim gambar (multipart) dan minta file hasil
curl -s $GW/v1/tasks \
  -H "Authorization: Bearer $TOKEN" \
  -F 'prompt=Jelaskan isi foto ini lalu buat ringkasan.md di out/' \
  -F 'mode=sync' -F 'timeoutSec=300' \
  -F 'files=@foto.png;type=image/png'

# 3) Async: buat task, lalu polling
ID=$(curl -s $GW/v1/tasks -H "Authorization: Bearer $TOKEN" \
  -F 'prompt=Buat grafik batang dari data ini sebagai out/grafik.png' \
  -F 'files=@penjualan.csv;type=text/csv' | sed -E 's/.*"id":"([^"]+)".*/\1/')
curl -s $GW/v1/tasks/$ID -H "Authorization: Bearer $TOKEN"

# 4) Unduh artifact
curl -s -o grafik.png $GW/v1/tasks/$ID/artifacts/grafik.png -H "Authorization: Bearer $TOKEN"

# 5) Artifact inline (base64) untuk diteruskan bot
curl -s "$GW/v1/tasks/$ID?inline=1" -H "Authorization: Bearer $TOKEN"

# 6) Pakai akun tertentu
curl -s $GW/v1/tasks -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"prompt":"Halo","mode":"sync","account":"kedua"}'

# 7) Batalkan + hapus
curl -s -X DELETE $GW/v1/tasks/$ID -H "Authorization: Bearer $TOKEN"

# 8) Daftar akun
curl -s "$GW/v1/accounts?refresh=1" -H "Authorization: Bearer $TOKEN"
```

## Memanggil dari aplikasi lain

Panggil gateway **hanya dari server** (route handler / server action / backend bot). Jangan pernah memanggilnya dari browser, dan jangan taruh token di variabel `NEXT_PUBLIC_*`.

### Next.js 16 (zemetiash), di sisi server

```ts
// lib/agy.ts — server-only
import 'server-only';

const GW = process.env.AGY_GATEWAY_URL ?? 'http://agy-gateway:8080';
const TOKEN = process.env.AGY_GATEWAY_TOKEN!; // token khusus zemetiash

export async function runAgy(prompt: string, files: File[] = [], opts: { tier?: string; timeoutSec?: number } = {}) {
  const form = new FormData();
  form.set('prompt', prompt);
  form.set('mode', 'sync');
  if (opts.tier) form.set('tier', opts.tier);
  if (opts.timeoutSec) form.set('timeoutSec', String(opts.timeoutSec));
  for (const f of files) form.append('files', f, f.name);

  const res = await fetch(`${GW}/v1/tasks`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${TOKEN}` },
    body: form,
    // sync bisa lama: sesuaikan dengan timeoutSec
    signal: AbortSignal.timeout(((opts.timeoutSec ?? 300) + 30) * 1000),
    cache: 'no-store',
  });
  if (!res.ok) throw new Error(`agy-gateway ${res.status}: ${await res.text()}`);
  return res.json() as Promise<{ status: string; output: { text: string } | null; artifacts: { name: string; url: string; mime: string }[] }>;
}

export async function downloadArtifact(url: string): Promise<Response> {
  return fetch(`${GW}${url}`, { headers: { Authorization: `Bearer ${TOKEN}` }, cache: 'no-store' });
}
```

```ts
// app/api/ai/route.ts — contoh Route Handler
import { runAgy } from '@/lib/agy';

export async function POST(req: Request) {
  const form = await req.formData();
  const prompt = String(form.get('prompt') ?? '');
  const files = form.getAll('files').filter((f): f is File => f instanceof File);
  const task = await runAgy(prompt, files, { tier: 'flash' });
  return Response.json({ text: task.output?.text ?? '', artifacts: task.artifacts.map((a) => a.name) });
}
```

Untuk task panjang, gunakan `mode: 'async'`, simpan `id`-nya, lalu polling `GET /v1/tasks/:id` dari server (atau background job).

### Bot WhatsApp (Node)

```js
// Kirim gambar dari user ke agy, lalu teruskan teks + file hasil ke chat.
const GW = process.env.AGY_GATEWAY_URL ?? 'http://agy-gateway:8080';
const TOKEN = process.env.AGY_GATEWAY_TOKEN; // token khusus bot

async function askAgy(prompt, image /* { buffer, mimetype, filename } | null */) {
  const body = {
    prompt,
    mode: 'sync',
    tier: 'flash',
    inlineArtifacts: true, // artifact kecil langsung dikirim sebagai base64
    files: image ? [{ name: image.filename ?? 'gambar.jpg', mime: image.mimetype, contentBase64: image.buffer.toString('base64') }] : [],
  };
  const res = await fetch(`${GW}/v1/tasks`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(330_000),
  });
  if (!res.ok) throw new Error(`agy-gateway ${res.status}`);
  const task = await res.json();
  return {
    text: task.output?.text ?? `Gagal: ${task.error?.message ?? task.status}`,
    files: task.artifacts
      .filter((a) => a.base64) // artifact besar: unduh lewat a.url
      .map((a) => ({ name: a.name, mime: a.mime, buffer: Buffer.from(a.base64, 'base64') })),
  };
}

// Contoh dengan Baileys:
// const { text, files } = await askAgy(pesan, gambar);
// await sock.sendMessage(jid, { text });
// for (const f of files) {
//   if (f.mime.startsWith('image/')) await sock.sendMessage(jid, { image: f.buffer, mimetype: f.mime });
//   else await sock.sendMessage(jid, { document: f.buffer, mimetype: f.mime, fileName: f.name });
// }
```

Ingat risiko prompt injection: batasi siapa yang boleh memicu bot, dan jangan nyalakan `AGY_SKIP_PERMISSIONS`.

## Pengembangan lokal & test

```bash
npm ci
npm test          # Vitest: unit + route test dengan agy di-mock
npm run typecheck
npm run build && AGY_GATEWAY_TOKENS=$(openssl rand -hex 32) WORKSPACE_DIR=./.data/ws ACCOUNTS_DIR=./.data/accounts npm start
docker build -t agy-gateway .
```

Cakupan test: auth (token hilang/salah/bukan Bearer di semua route), rate limit, validasi body, allowlist file + magic bytes + MIME palsu, batas ukuran/jumlah file, sanitasi nama file, path traversal & symlink, timeout (process tree benar-benar dibunuh, diuji dengan proses cucu sungguhan), cancel, antrean & concurrency, TTL cleanup, restore setelah restart, isolasi owner, daftar akun tanpa rahasia, round-robin/default/akun eksplisit, error akun tidak dikenal/logout, dan concurrency per akun.

## Troubleshooting

- **`accounts.loggedIn: 0`**: jalankan `add-account`, lalu `GET /v1/accounts?refresh=1`. Cek manual dengan `docker exec -it <c> agy-as <id> models`.
- **Task `failed` dengan `agy_failed`**: lihat `error.message` dan `error.detail` (cuplikan stderr agy).
- **Tool agy ditolak (soft-deny) di headless**: tambahkan aturan `permissions.allow` di `/data/accounts/<id>/.gemini/antigravity-cli/settings.json` (lihat dokumentasi agy *Headless mode*), atau terima risikonya dan nyalakan `AGY_SKIP_PERMISSIONS=true`.
- **Pemanggil tidak bisa resolve `agy-gateway`**: pastikan pemanggil ada di network `AGY_NETWORK` yang sama.

## Hal yang belum bisa dipastikan

Docker tidak tersedia di mesin tempat proyek ini dibuat (Windows tanpa Docker/WSL), jadi **image belum pernah di-build atau dijalankan**. Hal-hal berikut perlu diverifikasi saat deploy pertama:

1. **`AGY_CLI_FORCE_FILE_TOKEN_STORAGE`** ditemukan sebagai string di binary agy, tetapi tidak ada di dokumentasi. Kalau tidak berfungsi, login di container gagal disimpan karena tidak ada Secret Service/dbus. Jalankan `add-account`, restart container, lalu cek `agy-as <id> models`. Nama/lokasi file token juga belum diketahui. Yang diketahui hanya bahwa state mengikuti `HOME`, dan seluruh `HOME` akun ada di volume.
2. **Alur login tanpa browser** (URL + kode) diambil dari dokumentasi *Authenticate*. Belum dicoba di dalam container.
3. **Email akun** tidak bisa dibaca dari agy secara non-interaktif, jadi email hanya berasal dari argumen `add-account` (`account.json`).
4. **Workspace trust**: tidak diketahui apakah run headless di folder yang belum di-trust akan dibatasi. Sebagai pencegahan, `add-account` dan gateway menambahkan `/workspace/tasks` ke `trustedWorkspaces` (di mesin pengembang, direktori induk yang di-trust juga berlaku untuk subfolder-nya).
5. **Exit code/`status` untuk kegagalan selain "belum login"** (kuota, model tidak valid) belum diamati. Gateway menganggap exit ≠ 0 *atau* `status ≠ SUCCESS` sebagai gagal.
6. **`agy --version`** menulis `~/.gemini` di HOME user `node` (`/home/node`, bukan volume). Ini tidak masalah, tetapi isinya hilang saat container dibuat ulang.
7. Kill process tree di Linux memakai process group (`detached` + `kill(-pgid)`). Ini diuji di Windows (`taskkill /T`) tetapi belum di Linux.
