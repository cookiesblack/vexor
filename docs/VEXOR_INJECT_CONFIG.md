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
| `license_check_url` | URL | Endpoint cek lisensi online. |
| `pub_key` | base64 SPKI DER, atau base64 32-byte mentah, atau 64-hex | Public key Ed25519 untuk verifikasi lisensi offline. 32 byte terakhir dari DER diambil. |
| `report_template_json` | objek JSON | Template payload yang dikirim saat report; placeholder `{...}` diisi guard saat runtime (lihat bawah). |

CLI (`--report-url`, `--expiry`, `--pubkey`, `--no-antidebug`) menimpa field config.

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
| `{machine_id}` | ⚠️ bisa (perlu kerja ekstra) | volume serial via `GetVolumeInformationA`, atau `MachineGuid` dari registry |
| `{app_version}` | ❌ tidak praktis | butuh parsing version-resource (version.dll); banyak exe tak punya. Dibiarkan kosong kecuali diminta. |

> Catatan: pengisian placeholder + pengiriman report (HTTP POST via WinHTTP) dan
> verifikasi lisensi (offline Ed25519 + online `license_check_url`) **belum
> diimplementasikan** — field-nya sudah ditanam ke config guard, konsumsinya
> menyusul di tahap berikut.
