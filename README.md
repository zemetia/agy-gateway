# agy-gateway

Gateway HTTP kecil yang membungkus **Antigravity CLI (`agy`)**, agen Gemini dari Google, di dalam container Docker. Aplikasi lain (misalnya **zemetiash** berbasis Next.js, lalu bot WhatsApp) cukup mengirim prompt dan file lewat HTTP di jaringan privat. Gateway menjalankan `agy` secara headless di workspace khusus untuk tiap task, lalu mengembalikan teks jawaban dan file hasil (gambar/dokumen).

- Stack: Node 22, TypeScript, Fastify, Zod, Vitest.
- Deploy: Docker Compose di **Dokploy**, **tanpa port yang dipublikasikan**.
- Mendukung **beberapa akun Google** untuk agy, masing-masing dengan state login terpisah.
- Dua cara pakai: **task** sekali jalan (`/v1/tasks`) dan **sesi interaktif** multi-turn dengan streaming token lewat **WebSocket** atau **SSE + POST** (`/v1/sessions`).
- Semua yang keluar dari gateway (respons, stream, log, artifact teks) melewati **satu redaktor pusat**: path lokal, token/API key, IP privat, hostname internal, dan email disamarkan.

---

## Daftar isi

1. [Cara kerja](#cara-kerja)
2. [Model keamanan](#model-keamanan)
3. [Fakta tentang agy (sudah dicek)](#fakta-tentang-agy-sudah-dicek)
4. [Setup di Dokploy](#setup-di-dokploy)
5. [Login agy (sekali per akun)](#login-agy-sekali-per-akun): kirim login dari komputer, login lewat API, atau docker exec
6. [Konfigurasi (.env)](#konfigurasi-env)
7. [API v1](#api-v1)
8. [Sesi interaktif: WebSocket dan SSE](#sesi-interaktif-websocket-dan-sse)
9. [Penyimpanan file (agy-files)](#penyimpanan-file-agy-files)
10. [Redaksi](#redaksi)
11. [Isolasi antar-akun](#isolasi-antar-akun)
12. [Contoh curl](#contoh-curl)
13. [Memanggil dari aplikasi lain](#memanggil-dari-aplikasi-lain)
14. [Pengembangan lokal & test](#pengembangan-lokal--test)
15. [Troubleshooting](#troubleshooting)
16. [Hal yang belum bisa dipastikan](#hal-yang-belum-bisa-dipastikan)

---

## Cara kerja

```
 zemetiash / bot WA ──HTTP/WS/SSE (Bearer)──▶ agy-gateway ──spawn──▶ agy acp   (JSON-RPC lewat stdio)
        (jaringan privat agy-internal)            │                    cwd  = /data/files/<app>/tasks/<tgl>/<id>/
                                                  │                         atau /data/files/<app>/sessions/<id>/
                                                  │                    HOME = /data/accounts/<akun>/
                                                  ├─ slot concurrency bersama (global + per akun)
                                                  ├─ antrean, timeout, stop/close, TTL cleanup
                                                  └─ redaktor pusat untuk semua yang keluar
```

Setiap task:

1. Mendapat ID (UUID) dan folder `/data/files/<app>/tasks/<YYYY-MM-DD>/<id>/` dengan subfolder `in/` (file input), `out/` (file output), dan link `library/` (file referensi aplikasi, hanya baca). Lihat [Penyimpanan file](#penyimpanan-file-agy-files).
2. Prompt Anda dibungkus dengan aturan singkat sesuai kapabilitas aplikasi pemanggil: input di `./in/`, referensi di `./library/`, hasil **hanya** ditulis ke `./out/`, serta kapabilitas yang aktif (manajemen file di `in/`/`out/`, MCP server, `web_fetch` anti-SSRF, atau shell terbatas).
3. `agy` dijalankan lewat **ACP** (`agy acp`, default `TASK_ENGINE=acp`): gateway membuka satu sesi ACP di folder task, melampirkan MCP server yang diizinkan untuk aplikasi tersebut, mengirim prompt, lalu menutup prosesnya. Permintaan izin dari agy diputuskan oleh gateway per aplikasi (baca di workspace/library, tulis/hapus/pindah di `in/`/`out/`, MCP yang terkonfigurasi, web publik anti-SSRF, shell allowlist terbatas). Mesin lama `agy -p --output-format json` masih tersedia dengan `TASK_ENGINE=print` (lihat [Isolasi antar-akun](#isolasi-antar-akun) untuk alasan default-nya diganti).
4. Jika timeout atau dibatalkan, gateway mengirim `session/cancel`; kalau agy tidak berhenti, **seluruh process tree** dibunuh (Linux: process group + semua proses yang membawa ID run di environment-nya; Windows: `taskkill /T`).
5. Hasil berupa teks jawaban (sudah diredaksi), status, usage token, dan daftar artifact dari `out/`. Record task dilupakan setelah `TASK_TTL_SEC`; file-nya tetap di volume `agy-files` sampai `FILES_RETENTION_DAYS`.

Setiap sesi interaktif = satu proses `agy acp` yang hidup selama sesi dibuka, dengan folder `/data/files/<app>/sessions/<id>/` yang tetap ada setelah sesi ditutup. Lihat [Sesi interaktif](#sesi-interaktif-websocket-dan-sse).

## Model keamanan

| Aspek | Perilaku |
| --- | --- |
| Jaringan | Tidak ada `ports:` di compose, hanya `expose: 8080`. API hanya bisa diakses dari container di network privat `agy-internal` (atau `dokploy-network` kalau Anda memilihnya). |
| Autentikasi | Semua endpoint kecuali `GET /health` wajib memakai `Authorization: Bearer <token>`. Token diambil dari `AGY_GATEWAY_TOKENS` atau `AGY_GATEWAY_TOKENS_FILE` (Docker secret), minimal 32 karakter. Perbandingannya constant-time (digest SHA-256 + `timingSafeEqual`, semua token dicek). |
| Isolasi antar-aplikasi | Setiap token = satu "owner". Task milik token A tidak terlihat oleh token B (hasilnya 404). Gunakan satu token per aplikasi. |
| Rate limit | `RATE_LIMIT_PER_MIN` per token. Request tanpa token yang valid dibatasi per IP. Kalau lewat batas, respons 429 + `Retry-After`. |
| Token di URL | Token **hanya** lewat header `Authorization`, juga untuk upgrade WebSocket. Request dengan `?token=`, `?access_token=`, `?key=` dan sejenisnya ditolak 400, karena URL ikut tercatat di log proxy. |
| WebSocket/SSE | Origin dicek (request dengan header `Origin` ditolak kecuali ada di `WS_ALLOWED_ORIGINS`), ukuran frame dibatasi (`WS_MAX_MESSAGE_BYTES`, lebih besar = close 1009), heartbeat ping/pong, backpressure (klien yang tertinggal lebih dari `STREAM_MAX_BUFFERED_BYTES` diputus lalu bisa lanjut dari id terakhir), dan setiap perintah lewat WS dihitung ke rate limit token yang sama. |
| Logging | Header `authorization`/`cookie` di-redact. Token, prompt, dan isi file tidak pernah di-log. Setiap baris log juga melewati redaktor; request hanya dicatat sebagai method + pola route (tanpa query string), error tanpa stack trace. Metadata task di disk tidak menyimpan prompt. |
| Redaksi | Satu redaktor pusat untuk semua jalur keluar: teks task, error, delta stream, event tool, WS, SSE, log, artifact teks, nama file. Tidak bisa dimatikan per request. Lihat [Redaksi](#redaksi). |
| Rahasia ke agy | Variabel `AGY_GATEWAY_*`, `AGY_ADMIN_*`, `AGY_MCP_*`, `AGY_TOOL_*`, `REDACT_*`, dan semua variabel bernama seperti secret (`*_KEY`, `*TOKEN*`, `*PASSWORD*`, `*SECRET*`, …) dihapus dari environment proses agy. Key MCP eksternal juga didaftarkan ke redaktor pusat. |
| File input | Hanya ekstensi yang ada di allowlist (png, jpg/jpeg, webp, gif, pdf, txt, md, csv, docx, xlsx, json). MIME yang dikirim client harus cocok, dan untuk format biner magic bytes-nya diperiksa. File teks tidak boleh mengandung byte NUL. Nama file disanitasi (tanpa path, tanpa titik di depan, hanya `[A-Za-z0-9._-]`) dan dibuat unik. Ukuran dibatasi per file dan per request. |
| Download artifact | Path traversal ditolak (`..`, path absolut, backslash, symlink, dan apa pun di luar `out/`). File dikirim sebagai `attachment` dengan `nosniff` dan CSP `sandbox`. |
| Container | User non-root (`node`, uid 1000), `cap_drop: ALL`, `no-new-privileges`, `pids_limit`, tini sebagai PID 1, binary agy milik root dengan auto-update dimatikan. |
| Izin tool & kapabilitas per aplikasi | Task dan sesi berjalan lewat ACP dalam mode `default` milik agy, dan setiap kapabilitas bisa dinyalakan/dimatikan per token aplikasi (default ON untuk `zemetiash`, OFF untuk yang lain): **baca** selalu diizinkan di folder run dan `library/`; **tulis** (`edit`) di `in/`/`out/` selalu diizinkan; **manajemen file** (`AGY_TOOL_FILES_APPS`: `file_list`, `file_mkdir`, `file_copy`, `file_move`, `file_delete` serta ACP `delete`/`move`) hanya di dalam `in/`/`out/` (tidak pernah `library/`, root `in`/`out`, atau di luar folder run); **MCP** (`AGY_TOOL_MCP_APPS` + `AGY_MCP_SERVERS` atau Admin API `/v1/admin/mcp-servers`, kosong secara default) melampirkan dan mengizinkan hanya MCP server untuk aplikasi itu; **web** (`AGY_TOOL_WEB_APPS`: `web_fetch`, `fetch`, `search`) hanya untuk HTTP(S) publik dengan proteksi SSRF penuh (memblokir `localhost`, IP privat/loopback/link-local/metadata, nama service Docker single-label, host internal, DNS rebinding, dan redirect ke target internal); **shell** (`AGY_TOOL_SHELL_APPS`) hanya mengizinkan perintah di allowlist (`ls`, `cat`, `head`, `tail`, `grep`, `wc`, serta `rm`/`mv`/`cp`/`mkdir` terbatas di `in/`/`out/`, `curl`/`wget` terbatas URL publik tanpa redirect) tanpa chaining/piping, tanpa `sudo`/install paket, dan tanpa `python`/`node` (karena tidak bisa dikurung di folder run tanpa sandbox OS). Setiap proses agy tetap mendapat `TMPDIR`/`TMP`/`TEMP` pribadi (`<tmp>/agygw-run-<id>`, mode 0700). `--dangerously-skip-permissions` tidak pernah dipakai untuk ACP. |

**Risiko yang tetap ada (penting):**

- agy adalah agen yang bisa membaca file dan menjalankan perintah. Semua akun berjalan sebagai **user Unix yang sama**, jadi dari sisi sistem operasi tidak ada batas antara akun A dan file token akun B, atau antar workspace. Penolakan izin lewat ACP menutup jalur yang sudah dicoba (baca file di luar workspace, perintah shell), tetapi itu kebijakan agy, **bukan isolasi OS**. Detailnya di [Isolasi antar-akun](#isolasi-antar-akun). Anggap semua pemegang token gateway sebagai pihak yang dipercaya, dan jangan teruskan prompt mentah dari publik tanpa filter di aplikasi pemanggil.
- Redaksi bukan isolasi: redaktor menyamarkan apa yang dikenalinya, tetapi tidak bisa mencegah agy menyandikan rahasia dengan cara yang tidak dikenali (misalnya dibalik atau dipecah per huruf), dan artifact biner tidak bisa diredaksi dengan andal.
- Prompt injection dari file input (PDF/gambar) tetap mungkin terjadi. Penolakan izin membatasi dampaknya, tetapi tidak menghilangkannya.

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
- **ACP (`agy acp`)**: JSON-RPC 2.0 per baris lewat stdio. Diuji langsung (1.5.20): `initialize` melaporkan `loadSession`, `sessionCapabilities.resume/close/load/list`. `session/new` mengembalikan `sessionId` + `configOptions` (`model`, `thought_level` low…xhigh, `mode` default/accept-edits/auto/plan). `session/prompt` mengalirkan `session/update` (`agent_message_chunk` per beberapa kata, `agent_thought_chunk`, `tool_call`/`tool_call_update`, `usage_update`) lalu menjawab `{stopReason, usage}`. `session/cancel` langsung membuat prompt berjalan selesai dengan `stopReason: "cancelled"`, proses tetap hidup, dan prompt berikutnya masih ingat isi percakapan. `session/resume` di proses **baru** melanjutkan percakapan yang sama (diuji: jawaban turn sebelumnya masih diingat). Dalam mode `default`, baca file di luar workspace dan perintah shell memicu `session/request_permission`, sedangkan menulis di workspace tidak (di Windows). Di agy Linux milik pemilik, **setiap** tulis memicu permintaan izin (tool kind `edit`, judul `File out/total.txt`); gateway mengizinkannya kalau path ada di `in/`/`out/` run itu.
- **Kenapa ACP, bukan `-p --input-format stream-json`**: mode stream-json juga diuji. Formatnya `{"event":"user","message":{"content":"…"}}` per baris, dan agy mengalirkan `step_update` dengan `text_delta`, satu turn per baris input. Tetapi mode itu **tidak punya cancel** selain membunuh proses, **tidak punya kanal izin** (agy memutuskan sendiri dalam mode headless), dan pesan lanjutan hanya bisa antre. ACP punya ketiganya (cancel tanpa kehilangan proses dan konteks, permintaan izin yang bisa ditolak gateway, dan resume setelah proses mati), jadi gateway memakai ACP.
- **Tidak ada "steer" di tengah turn**: kalau `session/prompt` kedua dikirim saat turn masih berjalan, agy 1.5.20 menjawab prompt pertama dengan `end_turn`, tetapi dalam uji langsung agy **menyelesaikan jawaban yang sedang ditulis tanpa perubahan** (puisi 40 baris tetap selesai walau pesan kedua berbunyi "hentikan puisinya"), baru kemudian menangani pesan kedua. Itu sama dengan antre, bukan steer, jadi gateway tidak menawarkan `steer`. Pilihannya hanya `queue` (default) dan `interrupt`.
- **Auto-update**: agy memperbarui dirinya sendiri di background. Di image hal ini dimatikan (`AGY_CLI_DISABLE_AUTO_UPDATE=true`, ditemukan di binary), dan binary-nya memang tidak bisa ditulis oleh user `node`. Untuk upgrade, ganti versi + SHA di Dockerfile.

## Setup di Dokploy

1. **Buat network privat** (sekali saja, di server):

   ```bash
   docker network create agy-internal
   ```

   Sambungkan aplikasi pemanggil (zemetiash, bot WA) ke network yang sama. Alternatif yang lebih praktis: set `AGY_NETWORK=dokploy-network` di `.env`, karena aplikasi Dokploy biasanya sudah ada di network itu. Network ini tetap privat di server, tetapi dipakai bersama semua aplikasi Dokploy.

2. Di Dokploy: **Create Service → Compose**, provider **GitHub**, repo `zemetia/agy-gateway` (repo privat: hubungkan akun GitHub di Dokploy dulu), branch `main`, compose path `docker-compose.yml`. Dokploy mem-build image dari `Dockerfile` di repo (agy 1.5.20 di-pin dengan SHA-512); build yang sama dijalankan CI pada setiap push ke `main`.
3. Di tab **Environment**, salin isi `.env.example`, lalu isi minimal:

   ```env
   AGY_GATEWAY_TOKENS=<token-zemetiash>,<token-bot-wa>
   ```

   Buat token dengan `openssl rand -hex 32`, satu token per aplikasi.
4. **Jangan** menambahkan domain/port di Dokploy untuk service ini. Gateway tidak perlu diekspos ke internet.
5. Deploy. Volume `agy-accounts` (state login) dan `agy-files` (semua file input/output per aplikasi, `/data/files`) akan dibuat otomatis dan tetap ada saat redeploy. `/workspace` sekarang hanya scratch; volume lama `agy-workspace` boleh dihapus setelah upgrade (task lama di sana tetap terbaca sampai TTL-nya habis selama volume itu masih terpasang).
6. Login akun agy (lihat bagian berikutnya; paling mudah: `node tools/push-login.mjs main --stdout | ssh user@server docker exec -i <container> import-login main`), lalu cek:

   ```bash
   docker exec -it <container> node -e "fetch('http://127.0.0.1:8080/health').then(r=>r.text()).then(console.log)"
   ```

   Di respons, `accounts.loggedIn` harus ≥ 1.

Dari container lain di network yang sama, base URL-nya adalah **`http://agy-gateway:8080`**.

## Login agy (sekali per akun)

Setiap akun Google disimpan di `/data/accounts/<id>/` pada volume `agy-accounts`, jadi login tetap ada walaupun container di-restart atau dibuat ulang. Gunakan akun **Anda sendiri**.

Di dalam container, agy menyimpan login-nya sebagai file (karena `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`):

```
/data/accounts/<id>/.gemini/antigravity-cli/antigravity-oauth-token     (permission 0600)
{"token":{"access_token":"…","token_type":"Bearer","refresh_token":"…","expiry":"…","expires_in":3599},
 "auth_method":"…","id_token_email":"anda@gmail.com","writer_id":"…"}
```

Isinya sama persis dengan yang disimpan agy di keyring OS (service `gemini`, account `antigravity`; di Windows: Credential Manager `gemini:antigravity`). Nama file ditemukan dengan membongkar fungsi `auth.NewCLITokenStorage` di binary agy 1.5.20, lalu dibuktikan langsung: agy sendiri menulis file ini saat login lewat API, dan `agy models` berhasil dengan file hasil impor. agy **memperbarui sendiri** access token yang kedaluwarsa memakai refresh token dan menulis ulang file ini (sudah diuji: access token dan `expiry` berganti, refresh token tetap). Jadi login tetap jalan berminggu-minggu selama refresh token tidak dicabut Google (misalnya karena ganti password atau "hapus akses" di akun Google).

Ada tiga cara login. Semuanya tidak pernah mengembalikan atau mencatat isi token.

### Cara 1 (utama): login di komputer, lalu kirim ke server

Cara ini meniru ArchaDev ("save current agy login"): Anda login agy seperti biasa di komputer sendiri (dengan browser), lalu login itu disalin ke gateway.

1. Di komputer Anda (Windows, macOS, atau Linux), login agy seperti biasa: jalankan `agy`, login di browser, selesai. Cek dengan `agy models`.
2. Ambil repo ini (cukup file [`tools/push-login.mjs`](tools/push-login.mjs), butuh Node 22, tanpa dependency).
3. Kirim login ke gateway. Pilih salah satu:

   **a. Lewat SSH + docker exec** (cocok untuk Dokploy, karena gateway tidak punya port publik):

   ```bash
   node tools/push-login.mjs main --stdout | ssh user@server docker exec -i <container> import-login main
   ```

   **b. Lewat API**, kalau gateway bisa dijangkau dari komputer Anda (tunnel SSH, VPN, atau dari container di network yang sama):

   ```bash
   # token dan URL hanya lewat environment, tidak pernah sebagai argumen
   export AGY_GATEWAY_URL=http://127.0.0.1:8080
   export AGY_GATEWAY_TOKEN=...            # salah satu token di AGY_GATEWAY_TOKENS
   node tools/push-login.mjs main --label "Akun utama"
   # OK: gateway account "main" is signed in as anda@gmail.com (loggedIn: true). Source: OS keyring.
   ```

   Contoh tunnel SSH ke container tanpa port publik: `ssh -L 8080:<ip-container>:8080 user@server` (IP dari `docker inspect <container>`).
4. Cek: `GET /v1/accounts` (atau `?refresh=1` setelah cara 3a) menampilkan `"loggedIn": true` dan email akun.

Yang dilakukan alat ini: membaca kredensial agy dari keyring OS (atau dari file storage agy, atau dari `--from-file <path>`), mengirimnya ke `PUT /v1/accounts/<id>/credential` (atau ke stdout untuk `import-login`). Gateway menulisnya ke file di atas dengan permission 0600, lalu menjalankan `agy models` dengan akun itu. Akun baru ditandai login **hanya** kalau `agy models` berhasil; kalau gagal, file dihapus lagi (422 `credential_rejected`). Email diambil dari `id_token_email`. Login agy di komputer Anda hanya dibaca, tidak diubah. `--stdout` menolak menulis ke terminal, jadi kredensial tidak tampil di layar.

Catatan: refresh token yang sama sekarang dipakai di dua tempat (komputer Anda dan server). Itu diizinkan Google. Kalau Anda logout agy di komputer, login di server tidak ikut hilang; untuk mencabutnya, pakai logout di bawah.

### Cara 2: login lewat API (URL + kode)

Untuk akun yang tidak login di komputer mana pun. Gateway menjalankan `agy acp --login` (fitur "ACP terminal auth" milik agy) dengan HOME akun itu. agy mencetak URL sign-in Google lalu menunggu kode.

```bash
H="Authorization: Bearer $TOKEN"
# 1. buat akun (email/label opsional)
curl -s $GW/v1/accounts -H "$H" -H 'Content-Type: application/json' -d '{"id":"kedua","label":"Akun kedua"}'
# 2. mulai login -> {"status":"waiting_for_code","url":"https://accounts.google.com/o/oauth2/auth?...","codeUrl":"/v1/accounts/kedua/login/code",...}
curl -s -X POST $GW/v1/accounts/kedua/login -H "$H"
# 3. buka "url" di browser, login dengan akun Google, setujui.
#    Google lalu membuka halaman di antigravity.google yang menampilkan kode otorisasi.
# 4. kirim kode itu (atau alamat lengkap halaman tersebut)
curl -s $GW/v1/accounts/kedua/login/code -H "$H" -H 'Content-Type: application/json' -d '{"code":"4/0A..."}'
#    -> {"status":"succeeded", "account":{"loggedIn":true,"email":"..."}}
curl -s $GW/v1/accounts/kedua/login -H "$H"            # status
curl -s -X DELETE $GW/v1/accounts/kedua/login -H "$H"  # batalkan
```

Aturan: satu login per akun dalam satu waktu (409 `login_in_progress`), batas waktu `AGY_LOGIN_TIMEOUT_SEC` (default 600 detik, lalu status `expired`), dan proses agy selalu dimatikan setelah selesai, gagal, dibatalkan, atau kedaluwarsa. Kode hanya berlaku untuk proses agy yang sedang menunggu itu (PKCE), jadi jangan restart gateway di tengah login. Agar tidak membuka browser di server, proses login hanya diberi direktori agy di `PATH`. URL sign-in dikembalikan utuh (lolos redaksi karena hanya berisi client id publik, challenge PKCE, dan state); hal lain di respons tetap diredaksi.

### Logout dan data akun

```bash
curl -s -X POST $GW/v1/accounts/kedua/logout -H "$H"           # atau DELETE /v1/accounts/kedua/credential
curl -s -X PATCH $GW/v1/accounts/kedua -H "$H" -H 'Content-Type: application/json' -d '{"label":"Cadangan"}'
curl -s $GW/v1/accounts/kedua -H "$H"
```

Logout menghapus file kredensial akun itu dan menandainya logout. Ini tidak mencabut token di sisi Google; untuk itu, hapus akses "Antigravity" di pengaturan keamanan akun Google.

### Cara 3 (cadangan): docker exec interaktif

```bash
# Cari nama container (di Dokploy biasanya diawali nama project)
docker ps --filter name=agy-gateway

# Tambah akun "main" (email & label opsional, hanya untuk ditampilkan di API)
docker exec -it <container> add-account main you@gmail.com "Akun utama"
```

Skrip `add-account` akan:

1. Membuat `/data/accounts/main/` (permission 700) dan `account.json` yang berisi email/label (tanpa rahasia).
2. Menambahkan `/data/files` (semua folder run) dan folder lama `/workspace/tasks`, `/workspace/sessions` ke `trustedWorkspaces` agy untuk akun itu.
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
| `AGY_GATEWAY_TOKENS` / `_FILE` | – (wajib) | Token bearer, dipisah koma, masing-masing ≥ 32 karakter. Opsional `nama:token` (nama `a-z0-9-`, contoh `wa-bot:abc…,zemetiash:def…`): nama itu menjadi folder aplikasi di penyimpanan file. Token tanpa nama mendapat folder `token-<8 hex>` yang tetap. |
| `AGY_ADMIN_TOKENS` / `_FILE` | – | Token bearer admin terpisah (dipisah koma, ≥ 32 karakter) untuk route `/v1/admin/*` (manajemen MCP server saat runtime). Token aplikasi ditolak (403) di route admin. |
| `RATE_LIMIT_PER_MIN` | 60 | Jumlah request per menit per token. |
| `MAX_CONCURRENCY` / `MAX_CONCURRENCY_PER_ACCOUNT` | 2 / 1 | Jumlah agy yang boleh berjalan paralel. |
| `MAX_QUEUE` | 50 | Panjang antrean. Kalau penuh, respons 503 `queue_full`. |
| `DEFAULT_TIMEOUT_SEC` / `MAX_TIMEOUT_SEC` | 300 / 1800 | Timeout per task. Setelah lewat, seluruh process tree dibunuh. |
| `MAX_FILE_BYTES` / `MAX_REQUEST_BYTES` / `MAX_FILES` | 10 MB / 25 MB / 10 | Batas upload. |
| `INLINE_ARTIFACT_MAX_BYTES` | 5 MB | Total byte artifact yang boleh dikirim inline (base64) per respons. |
| `TASK_TTL_SEC` | 86400 | Record task yang sudah selesai dilupakan setelah durasi ini (file-nya tetap sampai `FILES_RETENTION_DAYS`). `DELETE /v1/tasks/:id` menghapus record dan file sekaligus. |
| `FILES_DIR` | /data/files | Penyimpanan file (volume `agy-files`). |
| `FILES_RETENTION_DAYS` | 30 | Folder task/sesi dihapus sekian hari setelah perubahan terakhir. `0` = simpan selamanya. Library tidak pernah dihapus otomatis. |
| `FILES_MAX_BYTES_PER_APP` | 5 GB | Kuota per aplikasi. Upload yang melewatinya ditolak **507 `quota_exceeded`**. `0` = tanpa batas. |
| `AGY_DEFAULT_MODEL`, `AGY_ALLOWED_MODELS`, `AGY_TIER_MODELS` | – | Model default, allowlist model, dan alias tier (`flash=…,pro=…`). |
| `ACCOUNT_SELECTION`, `DEFAULT_ACCOUNT` | round-robin, – | Cara memilih akun. |
| `TASK_ENGINE` | acp | `acp` (izin ditolak gateway) atau `print` (`agy -p`, mode auto agy). |
| `TASK_MODE` / `SESSION_MODE` | default | Mode agy untuk task/sesi lewat ACP (`default`, `accept-edits`, `auto`, `plan`). |
| `AGY_SKIP_PERMISSIONS` | false | `--dangerously-skip-permissions`, **hanya** untuk `TASK_ENGINE=print`. Lihat model keamanan. |
| `MAX_SESSIONS` / `MAX_SESSIONS_PER_ACCOUNT` / `MAX_SESSIONS_PER_TOKEN` | 8 / 4 / 4 | Jumlah sesi terbuka (global, per akun, per token). |
| `SESSION_IDLE_SEC` / `SESSION_DISCONNECT_GRACE_SEC` | 900 / 300 | Sesi ditutup (agy dibunuh) setelah tidak ada pesan selama ini, atau selama ini setelah klien terakhir putus. |
| `SESSION_MAX_QUEUE` / `SESSION_STOP_GRACE_SEC` | 10 / 10 | Antrean pesan per sesi; batas waktu agy untuk berhenti setelah `stop` sebelum process tree dibunuh. |
| `EVENT_BUFFER_MAX` / `EVENT_BUFFER_BYTES` | 2000 / 2 MB | Buffer event per sesi untuk reconnect. |
| `WS_ALLOWED_ORIGINS`, `WS_MAX_MESSAGE_BYTES`, `WS_HEARTBEAT_SEC`, `STREAM_MAX_BUFFERED_BYTES` | –, 256 KB, 30, 4 MB | Origin browser yang boleh, ukuran frame WS maksimal, interval heartbeat, batas backpressure. |
| `REDACT_EXTRA_PATTERNS`, `REDACT_HOSTS` | – | Pola rahasia tambahan (`prefix[kelas]{min,max}`, dipisah `;`) dan hostname internal tambahan. |
| `ARTIFACT_MAX_BYTES` / `ARTIFACT_MAX_TEXT_BYTES` | 100 MB / 20 MB | Batas file artifact yang dilayani, dan batas file teks yang masih diredaksi (lebih besar = 413). |
| `AGY_TOOL_FILES_APPS`, `_MCP_APPS`, `_MCP_MANAGE_APPS`, `_WEB_APPS`, `_SHELL_APPS` | `zemetiash` (manage mengikuti `_MCP_APPS`) | Daftar nama aplikasi (dipisah koma, `*` untuk semua, `none` untuk mati) yang boleh memakai manajemen file (`in/`/`out/`), MCP, manajemen MCP mandiri oleh `agy`, web fetch/search, dan shell terbatas. |
| `AGY_MCP_SELF_ALLOW_STDIO`, `AGY_MCP_CALL_TIMEOUT_SEC` | `false`, `30` | Izinkan `agy` menambah MCP `stdio` secara mandiri (default `false`: hanya `http`/`https` publik berproteksi SSRF), dan timeout tool `mcp_test`/`mcp_call` (detik). |
| `AGY_SHELL_ALLOWLIST`, `AGY_SHELL_TIMEOUT_SEC` | `ls,cat,…,mkdir,curl,wget`, `30` | Allowlist perintah shell dan timeout per eksekusi (`python`/`node` tidak diizinkan secara default). |
| `AGY_WEB_TIMEOUT_SEC`, `AGY_WEB_MAX_BYTES`, `AGY_WEB_BLOCK_HOSTS` | `20`, `2 MB`, – | Timeout, batas respons `web_fetch`, dan daftar hostname tambahan yang diblokir SSRF. |
| `AGY_MCP_SERVERS` / `_FILE` | – (kosong) | JSON array/object server MCP eksternal (`name`, `type` `http`/`stdio`, `url` atau `command`/`args`/`env`, `bearerToken`/`bearerTokenEnv`/`bearerTokenFile`, `headers`, `apps`). Default kosong: gateway tidak membawa MCP eksternal bawaan. |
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

Status task: `queued`, `running`, `succeeded`, `failed`, `cancelled`. Kalau gagal, `error.code` berisi salah satu dari `timeout`, `agy_failed`, `cancelled`, `account_logged_out`, `tool_denied` (gateway menolak tool, lalu agy selesai tanpa jawaban dan tanpa file; `error.detail` berisi judul tool), `account_verification_required` (lihat [Troubleshooting](#troubleshooting); `error.verificationUrl` berisi link verifikasi Google atau `null`), `no_account_available`, `gateway_restarted`, atau `runner_error`.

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

Mengunduh file dari `out/`. Subfolder diizinkan (`artifacts/charts/a.png`), sedangkan traversal selalu menghasilkan 404. File teks (apa pun ekstensinya, selama isinya terbaca sebagai UTF-8/UTF-16) diredaksi sebelum dikirim. Nama file yang mengandung sesuatu yang harus diredaksi tampil dengan nama tersamar dan diunduh lewat alias `~<hash>` (pakai `url` dari daftar artifact). File biner dikirim apa adanya, kecuali berisi salah satu nilai rahasia yang diketahui byte per byte (403 `artifact_blocked`). Lihat batasannya di [Redaksi](#redaksi).

### `DELETE /v1/tasks/:id`

Membatalkan task kalau masih berjalan (process tree dibunuh), lalu menghapus workspace dan record-nya. Dengan `?keepFiles=1`, gateway hanya membatalkan task dan menyimpan hasilnya.

### `GET /v1/accounts`

Menampilkan daftar akun: `id`, `email`, `label`, `loggedIn`, `checkedAt`, `lastUsedAt`, `running` (task + turn sesi yang sedang jalan), `queued`, dan `sessions`. Token atau isi file auth tidak pernah ditampilkan. Ini satu-satunya route yang **tidak** menyamarkan email (sesuai permintaan), hal lain tetap diredaksi. Tambahkan `?refresh=1` untuk memindai ulang dan mengecek login saat itu juga. Field `verificationRequired` (boolean) dan `verification` (`{message, url, detectedAt}` atau `null`) menandai akun yang diblokir Google sampai diverifikasi ("Verification Required"); akun seperti itu tidak dipakai round-robin, dan `?refresh=1` mengeceknya ulang.

### Akun: ringkasan route

| Route | Fungsi |
| --- | --- |
| `POST /v1/accounts` | Buat akun `{id, email?, label?}` → 201. |
| `GET /v1/accounts/:id`, `PATCH /v1/accounts/:id` | Lihat akun; ubah `email`/`label`. |
| `PUT /v1/accounts/:id/credential` | Impor login agy (JSON dari keyring/file agy, biasanya lewat `tools/push-login.mjs`). Akun dibuat kalau belum ada. 200 kalau `agy models` berhasil, 422 `credential_rejected` kalau tidak (file tidak disimpan), 400 `invalid_credential` dengan nama field saja. Isinya tidak pernah dikembalikan. |
| `DELETE /v1/accounts/:id/credential`, `POST /v1/accounts/:id/logout` | Logout: hapus file kredensial. |
| `POST /v1/accounts/:id/login` | Mulai login URL + kode → 202 `{status:"waiting_for_code", url, codeUrl, instructions}`. 409 kalau sudah ada login berjalan. |
| `POST /v1/accounts/:id/login/code` | Kirim `{code}` (kode atau alamat lengkap halaman antigravity.google) → `succeeded` / `failed`. |
| `GET /v1/accounts/:id/login`, `DELETE /v1/accounts/:id/login` | Status login; batalkan (proses agy dimatikan). |

Detail dan langkah-langkahnya ada di [Login agy](#login-agy-sekali-per-akun).

### Sesi: ringkasan route

| Route | Fungsi |
| --- | --- |
| `POST /v1/sessions` | Buat sesi. Body (JSON atau multipart): `account`, `model` **atau** `tier`, `effort` (`low\|medium\|high\|xhigh`), opsional pesan pertama `text` (+ `files`, `timeoutSec`). Respons 201: data sesi + `links` (`events`, `ws`, `messages`, `stop`). |
| `GET /v1/sessions` | Daftar sesi milik token ini. |
| `GET /v1/sessions/:id` | Status sesi (`state`, `turns`, `queued`, `currentTurnId`, `lastEventId`, `oldestEventId`) + daftar artifact. |
| `POST /v1/sessions/:id/messages` | Kirim pesan: `text`, `onBusy` (`queue` default, atau `interrupt`), `timeoutSec`, `files`. Respons 202 `{turnId, handling}` dengan `handling` = `started`, `queued`, atau `interrupting`. |
| `POST /v1/sessions/:id/stop` | Hentikan turn yang sedang jalan. Sesi tetap bisa dipakai. `{"clearQueue": true}` sekalian membuang antrean. |
| `DELETE /v1/sessions/:id` | Tutup sesi: process tree agy dibunuh. File sesi **tetap disimpan** (sampai `FILES_RETENTION_DAYS`); `?deleteFiles=1` menghapusnya sekalian. Respons `{closed, filesDeleted, folder}`. |
| `GET /v1/sessions/:id/events` | Stream SSE (lihat di bawah). |
| `GET /v1/sessions/:id/ws` | WebSocket dua arah (lihat di bawah). |
| `GET /v1/sessions/:id/artifacts/:name` | Unduh artifact sesi (aturannya sama dengan artifact task). |

Sesi milik token lain selalu 404. Error khusus sesi: `too_many_sessions` (429 per token, 503 global/per akun), `session_queue_full` (503), `session_closed` (410), `option_rejected` (400, misalnya effort `max` yang tidak ditawarkan ACP), `agy_unavailable` (502).

### File dan library: ringkasan route

Semua path relatif terhadap folder aplikasi pemanggil; aplikasi lain tidak pernah terlihat. Detail di [Penyimpanan file](#penyimpanan-file-agy-files).

| Route | Fungsi |
| --- | --- |
| `GET /v1/files?path=<folder>` | Isi folder (`entries`: `name`, `path`, `type` file/dir/link, `size`, `modifiedAt`) + `usage`. Tanpa `path` = folder aplikasi. |
| `GET /v1/files?path=<file>` | Unduh file (aturan redaksi sama dengan artifact). |
| `DELETE /v1/files?path=<file atau folder>` | Hapus. 409 `in_use` kalau dipakai task yang berjalan atau sesi yang terbuka. |
| `GET /v1/library` | Daftar file library. |
| `PUT /v1/library/<nama>` | Unggah/ganti file library; body = isi file, `content-type` sesuai jenisnya (jenis file sama dengan input task). 201 baru, 200 diganti. |
| `GET /v1/library/<nama>` / `DELETE /v1/library/<nama>` | Unduh / hapus file library. |

Task dan sesi kini juga membawa `app` dan `folder` (misalnya `tasks/2026-12-02/<id>`), yang bisa dipakai langsung sebagai `path` di `/v1/files`.

### Admin MCP servers (`/v1/admin/mcp-servers`)

Secara default gateway **tidak** memiliki MCP server eksternal bawaan. Pemilik dapat menambah, mengubah, menguji koneksi, dan menghapus MCP server saat runtime tanpa redeploy (tersimpan di volume data `<FILES_DIR>/.gateway/mcp-servers.json`, mode `0600`) memakai token admin (`AGY_ADMIN_TOKENS` / `AGY_ADMIN_TOKENS_FILE`).

- Semua route `/v1/admin/*` wajib memakai `Authorization: Bearer <admin-token>`. Token aplikasi dari `AGY_GATEWAY_TOKENS` selalu ditolak dengan **403 `forbidden`**, dan token admin tidak bisa dipakai di route aplikasi (`/v1/tasks`, `/v1/sessions`, dll.).
- Semua nilai rahasia (`bearerToken`, `headers`, `env`) **selalu disamarkan (`[REDACTED]`)** di respons maupun log, dan didaftarkan ke redaktor pusat agar tidak bocor di output AI.
- Server yang berasal dari `AGY_MCP_SERVERS` / `AGY_MCP_SERVERS_FILE` bertanda `"source": "env"` dan bersifat read-only di Admin API (409 `env_managed` jika diubah/dihapus lewat API).

| Route | Fungsi |
| --- | --- |
| `GET /v1/admin/mcp-servers` | Daftar semua MCP server (`env` + `runtime`) dengan secret tersamarkan. |
| `GET /v1/admin/mcp-servers/:name` | Detail satu MCP server (secret tersamarkan). |
| `POST /v1/admin/mcp-servers` | Tambah MCP server (`http` atau `stdio`) → `201`. |
| `PATCH /v1/admin/mcp-servers/:name` | Perbarui sebagian field (`url`, `headers`, `bearerToken`, `apps`, dll.; field yang tidak dikirim tetap dipertahankan). |
| `PUT /v1/admin/mcp-servers/:name` | Ganti seluruh konfigurasi MCP server runtime. |
| `DELETE /v1/admin/mcp-servers/:name` | Hapus MCP server runtime (`deleted: true`). |
| `POST /v1/admin/mcp-servers/:name/test` | Uji koneksi (`initialize` + `tools/list`) ke MCP server yang tersimpan. |
| `POST /v1/admin/mcp-servers/test` | Uji koneksi dengan konfigurasi inline di body tanpa menyimpannya. |

Field `POST /v1/admin/mcp-servers` (sama dengan elemen `AGY_MCP_SERVERS`):
- `name`: wajib, `^[a-z0-9][a-z0-9_-]{0,48}$` (tidak boleh `agygw`).
- `type`: `"http"` (default) atau `"stdio"`.
- Untuk `http`: `url` (wajib, `http://` atau `https://`), opsional `headers` (`{"X-Key":"..."}`), serta maksimal satu dari `bearerToken`, `bearerTokenEnv`, `bearerTokenFile`.
- Untuk `stdio`: `command` (wajib), opsional `args` (`string[]`) dan `env` (`Record<string, string>`).
- `apps`: daftar aplikasi yang boleh memakainya (misalnya `["zemetiash"]`, `"*"`, atau `"none"`). Default `["*"]` (tetap dibatasi oleh `AGY_TOOL_MCP_APPS`).
- `enabled`: opsional boolean (default `true`). Server dengan `enabled: false` tetap tersimpan namun tidak dilampirkan ke sesi/task.

### Manajemen MCP mandiri oleh agent `agy`

Ketika aplikasi diizinkan lewat `AGY_TOOL_MCP_APPS` (dan `AGY_TOOL_MCP_MANAGE_APPS`), `agy` tidak lagi perlu membaca/menulis `~/.gemini/config/mcp_config.json` atau menjalankan `agy mcp` di shell (yang diblokir sandbox gateway). Sebagai gantinya, gateway menyediakan tool MCP internal yang aman dan terisolasi per aplikasi:

- **Baca & pakai (`AGY_TOOL_MCP_APPS`)**: `mcp_list`, `mcp_get`, `mcp_test`, `mcp_call` (semua secret disamarkan `[REDACTED]`, hanya server milik/diizinkan untuk aplikasi pemanggil yang terlihat).
- **Atur konfigurasi (`AGY_TOOL_MCP_MANAGE_APPS`)**: `mcp_add`, `mcp_update`, `mcp_enable`, `mcp_disable`, `mcp_remove`. Server yang ditambah `agy` otomatis terkunci ke `apps: [<app>]`, menolak `bearerTokenEnv`/`bearerTokenFile`/`${VAR}`, memvalidasi URL publik anti-SSRF, dan memblokir `stdio` kecuali `AGY_MCP_SELF_ALLOW_STDIO=true`.
- **Efek langsung & reload**: pada turn berjalan, `agy` bisa langsung memakai `mcp_test` dan `mcp_call`; pada turn sesi berikutnya (via `session/resume`) maupun task baru, gateway otomatis memperbarui izin `WorkspacePolicy` dan melampirkan MCP server terbaru secara native ke `agy acp`.

### `GET /health` (tanpa auth)

```json
{ "status": "ok",
  "agy": { "installed": true, "version": "1.5.20", "checkedAt": "…" },
  "accounts": { "total": 2, "loggedIn": 2 },
  "queue": { "running": 0, "queued": 0, "maxConcurrency": 2, "maxConcurrencyPerAccount": 1 },
  "sessions": { "open": 0, "max": 8, "maxPerAccount": 4 } }
```

## Sesi interaktif: WebSocket dan SSE

Sesi = percakapan multi-turn dengan satu proses `agy acp`. Jawaban dikirim per potongan teks (token streaming) begitu agy menulisnya. Ada dua cara terhubung, dan keduanya memakai **model event yang sama**:

- **WebSocket** `GET /v1/sessions/:id/ws`: dua arah. Kirim pesan, stop, dan terima event lewat satu koneksi.
- **SSE + POST**: untuk pemanggil yang tidak bisa WebSocket. Terima event lewat `GET /v1/sessions/:id/events` (`text/event-stream`), kirim pesan lewat `POST …/messages`, dan hentikan turn lewat `POST …/stop`.

Autentikasi keduanya **hanya** lewat header `Authorization: Bearer <token>` pada request HTTP/upgrade. Token di query string ditolak (400). Karena itu `EventSource` bawaan browser (yang tidak bisa mengirim header) tidak cocok; gunakan `fetch` seperti di [`examples/sse-client.mjs`](examples/sse-client.mjs).

### Event

Setiap event berbentuk:

```json
{ "v": 1, "id": 42, "ts": "2026-12-01T02:03:41.266Z", "sessionId": "…", "turnId": "…", "type": "text.delta", "data": { "text": "Halo" } }
```

`v` adalah versi format (sekarang 1). `id` naik satu per event di dalam satu sesi. Di SSE, `id` juga dikirim sebagai `id:` dan `type` sebagai `event:`.

| `type` | `data` | Arti |
| --- | --- | --- |
| `status` | `{state, queued, reason?}` | `starting`, `idle`, `queued` (menunggu slot concurrency), `running`, `closed` (dengan `reason`: `closed_by_client`, `idle_timeout`, `disconnected`, `shutdown`, …). |
| `message` | `{state}` | Siklus pesan: `accepted`, `started`, `dropped` (dibuang oleh `stop` + `clearQueue`). |
| `text.delta` | `{text}` | Potongan teks jawaban, sudah diredaksi. |
| `tool` | `{toolCallId, kind, title, status}` | Aktivitas tool agy (misalnya `edit`, `read`, `execute`; `pending`/`in_progress`/`completed`/`failed`). Argumen dan output mentah tool tidak pernah dikirim. |
| `permission` | `{toolCallId, title, kind, decision, reason}` | agy minta izin; `decision` `allowed` (tulis di `in/`/`out/` atau baca di folder run sendiri) atau `denied` (yang lain). |
| `artifact` | `{name, mime, size, url}` | File baru/berubah di `out/` setelah satu turn. |
| `error` | `{code, message, verificationUrl?}` | Misalnya `agy_failed`, `tool_denied` (gateway menolak tool, lalu agy mengakhiri turn tanpa teks dan tanpa file; `done` membawa `stopReason: "error"`), `cancel_forced` (agy tidak berhenti, lalu dibunuh), `account_verification_required` (dengan `verificationUrl`; `done` lalu membawa `stopReason: "error"`). |
| `done` | `{stopReason, usage}` | Turn selesai: `end_turn`, `cancelled`, `timeout`, `error`, … |

Frame tanpa `id` (bukan bagian dari log event): `gap` (`{requestedAfter, oldestId, lastId}`, event yang diminta sudah tidak ada di buffer) dan, khusus WebSocket, `reply` (jawaban untuk perintah klien, membawa `requestId`, `ok`, dan `result` atau `error`).

### Reconnect

Kirim id event terakhir yang Anda terima lewat header `Last-Event-ID` (SSE dan WS), atau `?after=<id>`. Gateway mengirim ulang semua event setelah id itu dari buffer (`EVENT_BUFFER_MAX` / `EVENT_BUFFER_BYTES`), lalu lanjut live. Kalau sebagian sudah terbuang dari buffer, frame `gap` dikirim lebih dulu. Tanpa id, stream mulai dari event berikutnya.

### Perintah WebSocket

```json
{ "type": "message", "requestId": "m1", "text": "Ringkas file tadi", "onBusy": "queue", "timeoutSec": 300 }
{ "type": "stop", "requestId": "s1", "clearQueue": false }
{ "type": "ping", "requestId": "p1" }
```

Setiap perintah dijawab dengan frame `reply`. JSON yang rusak, field yang salah, atau frame biner dijawab `ok: false` (`invalid_request`) tanpa memutus koneksi. Frame lebih besar dari `WS_MAX_MESSAGE_BYTES` menutup koneksi (1009). File dikirim lewat `POST …/messages` (multipart atau base64), bukan lewat WS.

### Stop, close, queue, interrupt

- **Stop** (`stop` / `POST …/stop`): turn yang sedang jalan dibatalkan dengan `session/cancel`. Proses agy dan konteks percakapan tetap ada; pesan berikutnya langsung bisa dikirim. Kalau agy tidak berhenti dalam `SESSION_STOP_GRACE_SEC`, process tree dibunuh (event `cancel_forced`), dan pesan berikutnya membuka proses baru yang melanjutkan percakapan yang sama (`session/resume`).
- **Close** (`DELETE /v1/sessions/:id`): process tree dibunuh dan antrean dibuang. File sesi tetap disimpan kecuali `?deleteFiles=1`. Sesi juga ditutup otomatis setelah `SESSION_IDLE_SEC` tanpa pesan, `SESSION_DISCONNECT_GRACE_SEC` setelah klien terakhir putus, atau saat gateway shutdown. Dalam semua kasus tidak ada proses agy yang tertinggal.
- **Pesan saat turn masih jalan**: `onBusy: "queue"` (default) menunggu sampai turn selesai (urutan dijaga). `onBusy: "interrupt"` membatalkan turn yang jalan, lalu menjalankan pesan baru ini lebih dulu, dengan konteks percakapan tetap ada.
- **`steer` tidak tersedia** karena agy 1.5.20 tidak terbukti mendukungnya (lihat [Fakta tentang agy](#fakta-tentang-agy-sudah-dicek)). `onBusy: "steer"` ditolak 400.

Bukti dari uji langsung dengan agy asli (127.0.0.1, akun pemilik):

```
stop    : turn "hitung 1..300" -> stop setelah delta pertama -> done {stopReason:"cancelled"} dalam ±0,1 dtk;
          pesan berikutnya "Reply with exactly: AFTER" -> "AFTER" (proses yang sama)
queue   : turn A jalan, pesan B (queue) -> handling "queued"
interrupt: pesan C (interrupt) -> A selesai "cancelled", lalu C jalan, lalu B
          urutan start: A, C, B; jawaban C: "INTERRUPTED\nPONG" (masih ingat jawaban turn pertama)
izin    : "jalankan hostname" -> tool execute pending -> permission denied -> tool failed
```

### Concurrency

Task dan turn sesi berbagi slot yang sama: `MAX_CONCURRENCY` (global) dan `MAX_CONCURRENCY_PER_ACCOUNT`. Sesi yang menunggu slot berstatus `queued`. Sesi yang sedang idle tidak memakai slot, tetapi proses agy-nya tetap hidup, jadi jumlahnya dibatasi `MAX_SESSIONS*`.

Contoh klien lengkap: [`examples/ws-client.mjs`](examples/ws-client.mjs) (WebSocket, auth lewat header) dan [`examples/sse-client.mjs`](examples/sse-client.mjs) (SSE + POST, dengan reconnect).

## Penyimpanan file (agy-files)

Semua file yang diterima dan dibuat AI disimpan rapi di volume `agy-files` (`/data/files`), dikelompokkan per aplikasi pemanggil (nama token, lihat `AGY_GATEWAY_TOKENS`):

```
/data/files/
├── wa-bot/                                  # satu folder per aplikasi (nama token)
│   ├── library/                             # file referensi; AI hanya boleh membaca
│   │   └── daftar-harga.csv
│   ├── sessions/
│   │   └── <sessionId>/
│   │       ├── in/                          # file yang dikirim pemanggil
│   │       ├── out/                         # file buatan AI
│   │       └── library -> ../../library     # link (hanya baca)
│   └── tasks/
│       └── 2026-12-02/
│           └── <taskId>/
│               ├── in/
│               ├── out/
│               └── library -> …/library
├── zemetiash/
│   └── …
├── token-1a2b3c4d/                          # token tanpa nama
└── .gateway/                                # metadata gateway (record task), tidak pernah ditampilkan
```

- **Folder kerja AI** = folder run itu sendiri. AI hanya melihat `in/`, `out/`, dan `library/`; izin tulis hanya diberikan untuk `in/` dan `out/` run itu (lihat [Model keamanan](#model-keamanan)), baca untuk folder run dan library.
- **Aturan untuk AI** ditambahkan di setiap run (pendek, sedikit token): input dari `in/`, referensi dari `library/`, hasil **hanya** ke `out/` dengan nama deskriptif (huruf kecil, tanda hubung, tanpa spasi, ekstensi benar), dan daftar file hasil di akhir jawaban.
- **Retensi**: folder task dan sesi dihapus `FILES_RETENTION_DAYS` hari (default 30) setelah perubahan terakhir; `0` = selamanya. Folder yang sedang dipakai tidak pernah dihapus. Library tidak dihapus otomatis. Menutup sesi tidak lagi menghapus file-nya (kecuali `?deleteFiles=1`).
- **Kuota**: `FILES_MAX_BYTES_PER_APP` (default 5 GB) per aplikasi; upload input task/sesi dan library yang melewatinya ditolak 507 `quota_exceeded`. File buatan AI tidak bisa dihentikan di tengah run, jadi kuota dicek sebelum run dimulai.
- **Keamanan path**: setiap path dari pemanggil diresolve di dalam folder aplikasinya sendiri; `..`, path absolut, backslash, dan symlink di sepanjang jalan ditolak (404). Satu aplikasi tidak pernah bisa melihat file aplikasi lain. Path di respons selalu relatif terhadap folder aplikasi; path absolut di teks AI diubah menjadi relatif (`out/…`, `library/…`) oleh redaktor.

Contoh:

```bash
# unggah file referensi, lalu task yang memakainya
curl -X PUT -H "Authorization: Bearer $T" -H 'content-type: text/csv' --data-binary @daftar-harga.csv $GW/v1/library/daftar-harga.csv
curl -H "Authorization: Bearer $T" -H 'content-type: application/json' $GW/v1/tasks \
  -d '{"mode":"sync","prompt":"Buat ringkasan harga dari library/daftar-harga.csv sebagai PDF"}'
# lihat isi folder aplikasi dan unduh hasil
curl -H "Authorization: Bearer $T" "$GW/v1/files?path=tasks/2026-12-02"
curl -H "Authorization: Bearer $T" -o hasil.pdf "$GW/v1/files?path=tasks/2026-12-02/<id>/out/ringkasan-harga.pdf"
```

## Redaksi

Satu redaktor pusat (`src/redact.ts`) dipakai di semua jalur keluar: `output.text` dan `error` task (sebelum disimpan), delta stream, event tool/izin/artifact, frame WS dan SSE, semua respons JSON (lapisan pengaman di hook `onSend`), baris log, artifact teks, serta nama file dan metadata. Tidak ada opsi untuk mematikannya per request.

Yang disamarkan:

- **Path absolut**: Linux (`/home/…`, `/etc/…`, `/data/…`), Windows (`C:\…`, `C:/…`, dengan spasi, backslash ganda di JSON), UNC (`\\server\share`, `\\?\C:\…`), `file://` termasuk yang percent-encoded (`file:///C:/Users/PT%20BUDI/…`, `C%3A`) dan berspasi. Path di dalam workspace task/sesi diubah jadi relatif (`file:///data/files/wa-bot/tasks/2026-12-02/<id>/out/total.txt` → `out/total.txt`, library → `library/…`); path lain menjadi `[path]`. Regresi dari uji langsung (`output.text` berisi `file:///C:/Users/...`) ada di test.
- **Kunci dan token**: Google (`AIza…`, `ya29.…`, refresh token `1//0…`, `GOCSPX-…`), GitHub (`ghp_`, `github_pat_`, …), OpenAI (`sk-…`, `sk-proj-…`), Anthropic (`sk-ant-…`), AWS (`AKIA…`/`ASIA…`, dan secret key lewat `KEY=`), Slack (`xox?-…`, webhook), GitLab, Stripe, npm, Hugging Face, JWT, header `Bearer …`, kunci privat PEM, URL database dengan kredensial (`postgres://user:pass@…`), dan nilai `KEY=`, `PASSWORD=`, `SECRET=`, `TOKEN=`, `"password": "…"`, `Authorization: …` dalam format env/JSON/YAML/header.
- **Nilai persis**: token gateway sendiri, nilai env gateway yang namanya seperti rahasia, dan **isi file kredensial setiap akun** (dibaca ulang setiap menit dan setelah setiap run; nilai lama tetap disamarkan setelah rotasi). Juga varian JSON-escaped, URL-encoded, dan base64-nya.
- **Jaringan**: IP privat (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, 100.64/10, IPv6 ULA/link-local, `::1`), `localhost`, nama `*.internal`, `*.local`, `*.lan`, `*.corp`, hostname container, dan `REDACT_HOSTS`.
- **Email**: disamarkan (`[email]`) di semua output AI. Pengecualian: `GET /v1/accounts` tetap menampilkan email akun.

Streaming: rahasia yang terpecah di beberapa delta tidak bocor. Redaktor stream menahan ekor yang terbatas (maksimal 16 KB) sampai bisa memutuskan. Hasilnya **identik** dengan meredaksi teks utuh, dan ini diuji di **setiap posisi potong** (juga semua pasangan posisi untuk sampel pendek, dan potongan acak). Kandidat yang melebihi batas ekor dibuang (fail closed). Semua regex dibuat linear (tanpa backtracking bersarang) dan diuji terhadap input ReDoS. Pola tambahan lewat `REDACT_EXTRA_PATTERNS` hanya boleh berbentuk `prefix[kelas]{min,max}` sehingga tetap linear.

**Batasan (penting):**

- **Artifact biner tidak bisa diredaksi dengan andal.** Gambar, PDF, docx/xlsx (zip), dan sejenisnya dikirim apa adanya. Gateway hanya memblokir file biner yang memuat nilai rahasia yang diketahui byte per byte; teks di dalam gambar, PDF terkompresi, atau zip tidak terdeteksi.
- Redaksi bekerja dengan pola dan nilai yang diketahui. Rahasia yang tidak berbentuk pola apa pun dan tidak ada di daftar nilai persis, atau yang sengaja disamarkan agy (dibalik, dipecah per huruf, disandikan dengan cara lain), tidak terdeteksi.
- Ada false positive yang disengaja (lebih baik menyamarkan terlalu banyak): misalnya path absolut di contoh kode, atau `KEY=…` di teks penjelasan.
- File teks yang lebih besar dari `ARTIFACT_MAX_TEXT_BYTES` tidak dikirim (413), bukan dikirim tanpa redaksi.

## Isolasi antar-akun

**Redaksi bukan isolasi.** Di container, gateway dan semua proses agy berjalan sebagai satu user Unix (`node`, uid 1000) dengan `cap_drop: ALL`. Dari sisi sistem operasi, agy yang berjalan untuk akun A bisa membaca `/data/accounts/<B>/` (file token akun B) dan workspace task/sesi lain.

Apa yang sudah dicek langsung (Windows, agy 1.5.20, file "canary" palsu di luar workspace, bukan kredensial sungguhan):

| Jalur | Hasil |
| --- | --- |
| Task lewat `agy -p` (`TASK_ENGINE=print`) | agy membaca file di luar workspace **tanpa bertanya** dan mengembalikan isinya. |
| Task lewat ACP (`TASK_ENGINE=acp`, default baru) | agy meminta izin `read`, gateway menolak, dan isinya **tidak** keluar. |
| Sesi lewat ACP | Sama: izin `read` ditolak, isinya tidak keluar. Perintah shell (`hostname`) juga ditolak. |

Karena itu default `/v1/tasks` dipindah ke ACP. Ini menutup jalur yang **terbukti** terbuka, tetapi tetap **kebijakan agy**, bukan batas OS: kalau ada tool agy yang membaca file tanpa meminta izin, atau kalau mode diganti ke `auto`/`accept-edits`, atau `TASK_ENGINE=print` dipakai, jalurnya terbuka lagi. Jadi masalah uid bersama **belum** diperbaiki dan tidak diklaim sudah diperbaiki.

Pilihan perbaikan di level OS (belum diterapkan, karena tidak bisa diuji di mesin ini yang tidak punya Docker/Linux):

1. **Satu container per akun (disarankan).** Jalankan satu gateway per akun (atau per kelompok token), masing-masing hanya dengan volume akunnya sendiri. Isolasi ditegakkan oleh runtime container, tanpa capability tambahan, dan tetap `cap_drop: ALL` + non-root. Kekurangannya: pemanggil memilih akun lewat URL gateway, bukan field `account`; atau perlu router tipis di depannya.
2. **uid per akun.** Gateway menjalankan agy dengan `uid`/`gid` milik akun (opsi `spawn` Node). Ini butuh `CAP_SETUID`/`CAP_SETGID` (dan `CAP_KILL` untuk membunuh proses uid lain), jadi gateway tidak lagi "non-root tanpa capability". Redaktor juga tidak lagi bisa membaca file token akun kecuali diberi `CAP_DAC_READ_SEARCH` atau izin grup. Workspace milik akun yang sama tetap saling terbaca.
3. **Sandbox bubblewrap/nsjail.** Butuh user namespace. Profil seccomp default Docker memblokir `unshare`/`clone` dengan flag namespace tanpa `CAP_SYS_ADMIN`, dan AppArmor di Ubuntu 24.04 membatasi user namespace tanpa hak istimewa. Jadi harus memakai `seccomp=unconfined` atau profil khusus, yang justru melemahkan hardening lain. Flag `agy --sandbox` hanya membatasi terminal, tidak membatasi tool baca file, jadi bukan pengganti.

Sampai salah satu diterapkan dan diuji di Linux: perlakukan semua pemegang token gateway sebagai pihak yang dipercaya, dan pisahkan akun yang benar-benar tidak boleh saling melihat ke container yang berbeda (pilihan 1).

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

# 9) Sesi interaktif lewat SSE + POST
SID=$(curl -s $GW/v1/sessions -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"effort":"low"}' | jq -r .id)
curl -sN $GW/v1/sessions/$SID/events -H "Authorization: Bearer $TOKEN" &      # stream event (terminal lain)
curl -s $GW/v1/sessions/$SID/messages -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"text":"Halo, siapa kamu?"}'
curl -s $GW/v1/sessions/$SID/messages -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"text":"Lupakan itu, jawab singkat saja","onBusy":"interrupt"}'
curl -s -X POST $GW/v1/sessions/$SID/stop -H "Authorization: Bearer $TOKEN"
curl -sN $GW/v1/sessions/$SID/events -H "Authorization: Bearer $TOKEN" -H 'Last-Event-ID: 12'   # lanjut dari id 12
curl -s -X DELETE $GW/v1/sessions/$SID -H "Authorization: Bearer $TOKEN"     # tutup: agy dibunuh

# 10) Admin MCP servers (pakai AGY_ADMIN_TOKENS, bukan token aplikasi)
ADMIN=<admin-token-anda>
curl -s $GW/v1/admin/mcp-servers -H "Authorization: Bearer $ADMIN"
curl -s -X POST $GW/v1/admin/mcp-servers -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"name":"my-mcp","type":"http","url":"https://mcp.example.com/mcp","bearerToken":"...","apps":["zemetiash"]}'
curl -s -X POST $GW/v1/admin/mcp-servers/my-mcp/test -H "Authorization: Bearer $ADMIN"
curl -s -X PATCH $GW/v1/admin/mcp-servers/my-mcp -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"apps":["zemetiash","wa-bot"]}'
curl -s -X DELETE $GW/v1/admin/mcp-servers/my-mcp -H "Authorization: Bearer $ADMIN"
```

WebSocket dari terminal (misalnya dengan [`websocat`](https://github.com/vi/websocat)): `websocat -H "Authorization: Bearer $TOKEN" ws://agy-gateway:8080/v1/sessions/$SID/ws`, lalu ketik `{"type":"message","text":"Halo"}`.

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

Untuk sesi dan mesin task ACP, agy diganti dengan [`test/fake-acp.mjs`](test/fake-acp.mjs), tiruan `agy acp` yang meniru perilaku yang teramati di uji langsung (stream chunk, cancel, resume, permintaan izin, proses anak, crash, agy yang mengabaikan cancel). Yang diuji: streaming dan id event, multi-turn, stop (proses sama, sesi tetap jalan), queue, interrupt (urutan + konteks), agy macet lalu dibunuh dan di-resume, crash lalu restart, penolakan izin, redaksi rahasia/path yang terpecah di delta, artifact (teks diredaksi, biner apa adanya), close membunuh process tree termasuk proses cucu, idle/disconnect timeout, batas sesi per token/akun/global, slot concurrency bersama, opsi yang ditolak, WebSocket (auth header saja, 400 untuk token di query, Origin, 1009, reconnect dengan `Last-Event-ID`/`?after=`, perintah salah), SSE (format, resume, frame `gap`), redaksi di setiap respons JSON dan di log, dan biaya log per request.

**CI**: [`.github/workflows/ci.yml`](.github/workflows/ci.yml) berjalan pada setiap push ke `main` dan bisa dijalankan manual (`workflow_dispatch`). Isinya npm ci, typecheck, test, dan build, lalu docker build dan pemeriksaan container ([`ci/container-checks.sh`](ci/container-checks.sh)). Action di-pin ke commit SHA, `permissions: contents: read`, tanpa secret (token hanya placeholder acak). Apa yang dibuktikan dan apa yang belum ada di [Hal yang belum bisa dipastikan](#hal-yang-belum-bisa-dipastikan).

**Contoh compose**: [`docker-compose.yml`](docker-compose.yml) untuk Dokploy (tanpa port, network internal) dan [`examples/docker-compose.caller.yml`](examples/docker-compose.caller.yml), contoh container pemanggil di network yang sama yang memakai API lewat WebSocket dan SSE. Semua secret di contoh hanya placeholder.

## Troubleshooting

- **`accounts.loggedIn: 0`**: jalankan `add-account`, lalu `GET /v1/accounts?refresh=1`. Cek manual dengan `docker exec -it <c> agy-as <id> models`.
- **Task `failed` dengan `agy_failed`**: lihat `error.message` dan `error.detail` (cuplikan stderr agy).
- **Tool agy ditolak (event `permission` dengan `denied`, atau error `tool_denied`)**: `reason` menjelaskan sebabnya (`tool kind "execute" is not allowed`, `a path is outside the run folder`, `writes are only allowed in in/, out/`, `no path could be determined`). Menulis file hasil hanya boleh di `out/` (atau `in/`) folder run itu sendiri; minta AI menyimpan ke `out/<nama-file>`. agy tidak boleh menjalankan perintah shell atau membaca file di luar workspace. Kalau task memang butuh perintah shell (misalnya membuat grafik dengan Python), pilihannya adalah `TASK_MODE`/`SESSION_MODE=auto` (agy menyetujui sendiri perintah yang dianggapnya aman) atau `TASK_ENGINE=print`. Keduanya membuka lagi jalur yang dijelaskan di [Isolasi antar-akun](#isolasi-antar-akun), jadi hanya pakai kalau semua pemegang token dipercaya.
- **Jawaban hanya `⚠ Verification Required` (error `account_verification_required`)**: Google memblokir akun Google itu untuk Antigravity sampai pemiliknya memverifikasi akun (atau mengajukan banding ToS). Login dan `agy models` tetap lolos, tetapi setiap prompt hanya dijawab baris itu (dulu gateway melaporkannya sebagai `succeeded`). Sekarang:
  - task menjadi `failed` dengan `error.code: "account_verification_required"` dan `error.verificationUrl`; di sesi muncul event `error` dengan kode yang sama, lalu `done` dengan `stopReason: "error"`;
  - akun ditandai di `GET /v1/accounts` (`verificationRequired: true`, `verification.message`, `verification.url`), dilewati round-robin, dan request yang menunjuk akun itu langsung dijawab **409** dengan `verificationUrl` (tanpa memanggil agy);
  - link-nya diambil dari log agy sendiri (`~/.gemini/antigravity-cli/cli.log` atau `log/acp-server-*.log` di HOME akun): agy mencatat error lengkap Google di sana (`reason: VALIDATION_REQUIRED`, `validation_url`, `validation_error_message`), sedangkan jawaban ACP/`-p` hanya berisi judulnya. Hanya link https ke host Google/Antigravity (`accounts.google.com`, `support.google.com`, `*.antigravity.google`, …) yang lolos redaksi utuh; yang lain tetap disamarkan.

  Cara membereskan: buka `verificationUrl` di browser yang **login dengan akun Google yang sama**, ikuti langkahnya (atau pakai link banding di halaman itu), lalu panggil `GET /v1/accounts?refresh=1`. Refresh mengirim satu prompt kecil untuk akun yang ditandai: kalau Google masih memblokir, tanda tetap ada (dengan link terbaru); kalau tidak, tanda dihapus. Kalau `verificationUrl` `null`, jalankan `docker exec -it <c> agy-as <id>` secara interaktif: CLI agy menampilkan "Please verify your account in your browser to continue:" beserta link-nya. Pilihan lain: login dengan akun Google lain.
- **Sesi langsung `closed` dengan `reason: "disconnected"`**: klien terakhir putus lebih lama dari `SESSION_DISCONNECT_GRACE_SEC`. Sambung ulang lebih cepat, atau naikkan nilainya.
- **WebSocket ditolak 403**: request membawa header `Origin` (dari browser) yang tidak ada di `WS_ALLOWED_ORIGINS`.
- **507 `quota_exceeded`**: folder aplikasi sudah memakai `FILES_MAX_BYTES_PER_APP`. Lihat pemakaian di `GET /v1/files` (`usage`), hapus yang tidak perlu dengan `DELETE /v1/files?path=…`, atau naikkan kuotanya.
- **File hasil tidak ada di `out/`**: AI menulis ke tempat lain (ditolak, lihat event `permission`) atau tidak menulis sama sekali. Aturan file selalu ada di prompt; sebutkan nama file yang diinginkan, misalnya `simpan sebagai out/laporan-penjualan.pdf`.
- **Pemanggil tidak bisa resolve `agy-gateway`**: pastikan pemanggil ada di network `AGY_NETWORK` yang sama.

## Hal yang belum bisa dipastikan

**Yang sudah dibuktikan CI** (GitHub Actions, `ubuntu-24.04`, setiap push ke `main`; lihat [`ci/container-checks.sh`](ci/container-checks.sh)): image berhasil di-build, termasuk unduhan agy 1.5.20 dengan SHA-512 yang cocok. Container berjalan dengan hardening yang sama seperti di compose (`--cap-drop ALL`, `no-new-privileges`, `pids-limit`). `/health` menjawab 200 dengan `agy.installed: true`. `agy --version` jalan di dalam image (1.5.20). Gateway dan tini berjalan sebagai uid 1000, bukan root. Tanpa token hasilnya 401, token di query string ditolak 400, dan tanpa akun yang login task maupun sesi ditolak dengan 503 `no_account_available`. Dengan agy tiruan ([`ci/agy-stub.sh`](ci/agy-stub.sh)), juga terbukti di Linux bahwa cancel task membunuh seluruh process group **plus** proses anak yang keluar dari group dengan `setsid`, close sesi membunuh agy beserta proses anaknya, stop sesi menghentikan turn tanpa membunuh proses, dan SIGTERM ke container berakhir dengan shutdown yang bersih.

**Yang belum terbukti** (CI tidak punya akun Google, dan mesin pengembang tidak punya Docker). Hal-hal berikut perlu diverifikasi saat deploy pertama:

1. **Login sungguhan di Linux/container.** File storage (`AGY_CLI_FORCE_FILE_TOKEN_STORAGE`, file `antigravity-oauth-token`) sudah dibuktikan dengan agy asli **di Windows**: impor login dari keyring, login lewat API (URL + kode, satu login Google sungguhan), prompt sungguhan dijawab akun itu, restart gateway, dan refresh token yang ditulis ulang ke file. Di container, CI hanya membuktikan alurnya dengan agy tiruan (URL keluar, kode salah ditolak, kode benar membuat akun login, file 0600 milik `node`, tidak ada proses tertinggal, login bertahan setelah restart). Login Google sungguhan tidak bisa dijalankan di CI. Perlu dicek saat deploy pertama: `import-login` atau `push-login`, lalu `docker exec <c> agy-as <id> models`.
2. **Alur login tanpa browser** (`agy acp --login`, URL + kode) sudah dibuktikan langsung di Windows lewat `POST /v1/accounts/:id/login`. Di Linux agy tidak menemukan launcher browser dan mencetak URL yang sama (perilaku dari pesan di binary: "no launcher available"), tetapi belum diamati dengan agy asli di container.
3. **Email akun** tidak bisa dibaca dari agy secara non-interaktif, jadi email hanya berasal dari argumen `add-account` (`account.json`).
4. **Workspace trust**: tidak diketahui apakah run headless di folder yang belum di-trust akan dibatasi. Sebagai pencegahan, `add-account` dan gateway menambahkan `/workspace/tasks` ke `trustedWorkspaces` (di mesin pengembang, direktori induk yang di-trust juga berlaku untuk subfolder-nya).
5. **Exit code/`status` untuk kegagalan selain "belum login"** (kuota, model tidak valid) belum diamati. Gateway menganggap exit ≠ 0 *atau* `status ≠ SUCCESS` sebagai gagal.
6. **`agy --version`** menulis `~/.gemini` di HOME user `node` (`/home/node`, bukan volume). Ini tidak masalah, tetapi isinya hilang saat container dibuat ulang.
7. Kill process tree di Linux (process group + pencarian `/proc` berdasarkan ID run) sudah dibuktikan CI **dengan agy tiruan**. Belum diamati dengan agy asli yang sedang menjalankan tool sungguhan.
8. **Sesi, WebSocket, SSE, dan mesin task ACP** sudah diuji langsung dengan agy asli **di Windows** (127.0.0.1, satu akun, login lewat keyring Windows). Di container baru diuji dengan agy tiruan, karena login sungguhan di container (penyimpanan token berbasis file, alur URL + kode) belum pernah dicoba. Secara khusus, perilaku izin (apa yang ditanyakan agy dalam mode `default`) baru diamati di Windows.
9. **Isolasi antar-akun di level OS belum diterapkan**. Lihat [Isolasi antar-akun](#isolasi-antar-akun).
10. Workspace trust: gateway dan `add-account` sekarang menambahkan `/data/files` (dan folder lama `/workspace/sessions`) ke `trustedWorkspaces`. Belum diamati apakah ACP di Linux memerlukannya, dan apakah trust di folder induk berlaku untuk subfolder di Linux.
11. **Link "Verification Required" di container.** Bahwa agy mencatat error Google lengkap (`VALIDATION_REQUIRED` + `validation_url`) di `cli.log` dilihat langsung di agy 1.5.21 **di Windows**; jawaban ACP/`-p` di server Linux hanya berisi judulnya. Bahwa agy di Linux juga menulis link itu ke log di HOME akun, dan apakah `agy models` sudah memicu pengecekan itu, belum dibuktikan dengan akun yang terblokir; test memakai agy tiruan. Kalau log tidak berisi link, gateway tetap menandai akun dan task/sesi tetap gagal, hanya `verificationUrl` bernilai `null`.
