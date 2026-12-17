# Konfigurasi `vexor-inject` (JSON)

`vexor-inject` menyuntik lapisan proteksi `vexor_guard` ke dalam PE/x64 yang
sudah di-pack. Nilai proteksi diambil dari file JSON:

```
vexor-inject app.packed.exe -o app.protected.exe --config vexor.json
```

Contoh lengkap: `src/vexor/vexor.sample.json`.

## Field

| Field | Tipe | Keterangan |
|---|---|---|
| `message_mode` | `"messagebox"` \| `"console"` \| `"none"` | Cara guard menampilkan pesan. `messagebox` = dialog GUI (MessageBoxA), `console` = tulis ke stdout/stderr. Default `messagebox`. |
| `welcome_message` | string | Ditampilkan sekali saat start kalau semua cek lolos. |
| `temper_detect_message` | string | Ditampilkan saat integrity gagal (file dimodifikasi). *(ejaan "temper" sesuai permintaan; "tamper" juga diterima)* |
| `debuger_detect_message` | string | Ditampilkan saat debugger terdeteksi. *("debugger" juga diterima)* |
| `expired_message` | string | Ditampilkan saat masa berlaku habis. |
| `default_expired` | `"30d"` / `"12h"` / `"45m"` / detik | Dipakai kalau `expiry` null/absen. Default `30d` (dihitung dari waktu pack). |
| `expiry` | `null` / unix detik / `"YYYY-MM-DD"` / `"YYYY-MM-DDThh:mm:ss"` (UTC) | Tanggal kedaluwarsa eksplisit; menimpa `default_expired`. |
| `report_url` | URL | Endpoint untuk laporan kegagalan integrity (HTTP POST). |
| `license_mode` | `"offline"` \| `"online"` \| `"none"` | Mode lisensi. Hanya satu yang jalan. `offline` butuh `pub_key`, `online` butuh `license_check_url`. Kalau tak diisi tapi `pub_key` ada → otomatis `offline`; kalau tak ada keduanya → `none`. |
| `license_check_url` | URL | Endpoint cek lisensi online (dipakai saat `license_mode: "online"`). |
| `pub_key` | base64 SPKI DER, atau base64 32-byte mentah, atau 64-hex | Public key Ed25519 untuk verifikasi lisensi offline. 32 byte terakhir dari DER diambil. |
| `report_template_json` | objek JSON | Template payload yang dikirim saat report; placeholder `{...}` diisi guard saat runtime (lihat bawah). |

CLI (`--report-url`, `--expiry`, `--pubkey`, `--license-mode offline|online`, `--no-antidebug`) menimpa field config.

## Lisensi

Satu mode saja yang aktif per build (tidak ada kasus dobel):

- **`offline`** — guard memverifikasi file `vexor.lic` yang diletakkan **di samping exe**
  dengan `pub_key` Ed25519 yang ditanam. Tanpa internet. Token lisensi dibuat dengan
  `tools/vexor-license.py`:
  ```
  python vexor-license.py keygen --out mykey            # buat key pair (mykey.key = rahasia)
  python vexor-license.py sign --key mykey.key \
         --machine-id 0 --expiry 2027-12-31 --out vexor.lic
  ```
  `--machine-id 0` = lisensi berlaku di mesin mana saja; isi dengan serial volume `C:`
  (lihat `{machine_id}` di bawah) untuk mengikat ke satu mesin. `--expiry` kosong =
  perpetual. Kalau `vexor.lic` hilang / tidak valid / kedaluwarsa / mesin tak cocok →
  `expired_message` lalu program dihentikan.
- **`online`** — guard POST `{machine_id, app, event}` ke `license_check_url`. Dianggap
  valid **hanya** jika balasan `HTTP 200` dan body memuat `"valid":true`. **Fail-closed**:
  kalau server tak bisa dihubungi atau balasan apa pun selain itu → ditolak (program
  dihentikan). (Perlu konfirmasi: apakah mau fail-closed seperti ini, atau fail-open saat
  server mati?)

## Placeholder `report_template_json`

Template disimpan apa adanya; guard mengganti placeholder saat mengirim report.
Status pengisian di guard tanpa import (resolusi API lewat PEB):

| Placeholder | Status | Sumber di guard |
|---|---|---|
| `{event}` | ✅ bisa | jenis kegagalan: `tamper` / `debugger` / `expired` / `integrity` |
| `{reason}` | ✅ bisa | keterangan singkat (sama dengan event) |
| `{timestamp_iso8601}` | ✅ bisa | `GetSystemTimeAsFileTime` → format ISO-8601 UTC |
| `{os_version}` | ✅ bisa | `PEB.OSMajor/Minor/Build` |
| `{app_name}` | ✅ bisa | nama exe dari `PEB.ProcessParameters.ImagePathName` |
| `{machine_id}` | ✅ bisa | serial volume `C:` via `GetVolumeInformationW` (hex 8 digit) |
| `{app_version}` | ⬜ dikosongkan | butuh parsing version-resource; sesuai keputusan dibiarkan kosong (`""`) |

> Status implementasi: pengisian placeholder, pengiriman report (HTTP POST via
> WinHTTP), dan verifikasi lisensi (offline Ed25519 + online `license_check_url`,
> dipilih via `license_mode`) **sudah diimplementasikan** dan lolos uji logika
> secara native (lihat `vexor_ed25519.c`, `vexor_license.c`, `vexor_report.c`).
> Perilaku di dalam blob guard saat runtime Windows **belum diuji di sini** (tak ada
> Wine) — perlu uji di Windows asli. `vexor_guard_selftest.exe` menguji logika
> crypto/lisensi/template langsung di mesin Windows, terpisah dari blob.
