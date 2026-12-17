# Vexor — Rencana Rebranding & Fitur Proteksi

> Dokumen perencanaan. Vexor adalah fork dari **UPX** (the Ultimate Packer for eXecutables, GPLv2).
> Tujuan: (1) rebrand dari "UPX" ke "Vexor" seperlunya, dan (2) menambah lapisan proteksi
> software (integrity check, lapor ke URL, license check, expired lock, anti-debug + auto-crash).
> Dikerjakan **bertahap per platform**: **PE/x64 (Windows) lebih dulu**, lalu ELF Linux x64, lalu Mach-O arm64 (macOS).

Status dibuat: 2026-12-16 · Basis: UPX 5.9.0 (`src/version.h`).

---

## 1. Ringkasan arsitektur fork (hasil readiness check)

- **Bahasa:** C++ (host packer, di `src/`). Stub runtime: assembly tangan + sebagian C (di `src/stub/src/`).
- **Build system:** CMake (`CMakeLists.txt`) dengan wrapper `Makefile`; dependensi di-vendor sebagai git submodule
  (`vendor/ucl`, `zlib`, `zstd`, `lzma-sdk`, `bzip2`, `doctest`, dll — semua dari org `upx` di GitHub).
- **Status build di lingkungan ini:** ✅ `cmake` + `g++ 13` → menghasilkan binary `upx` (~5 MB).
  Uji round-trip: `upx -o packed /bin/ls` → file terkompres **jalan normal**. Jadi fitur **compress sudah ada dan berfungsi**.
- **Cara kerja ringkas:** host packer membaca file target → memilih "packer" per format
  (mis. `p_w64pe_amd64.cpp` untuk PE x64, `p_lx_elf.cpp` untuk ELF, `p_mach.cpp` untuk Mach-O) →
  mengompres isi → menempelkan **stub runtime** kecil. Saat program dijalankan, stub yang pertama berjalan:
  ia mendekompres payload ke memori lalu melompat ke entry point asli.

### 1.1 Titik penting: di mana fitur baru harus "hidup"

Semua fitur proteksi (integrity, lapor URL, license, expired, anti-debug, auto-crash) harus berjalan **saat runtime**,
artinya ada di **stub**, bukan di host packer. Di sinilah letak kendala terbesar:

- Stub PE x64 = `src/stub/src/amd64-win64.pe.S` (±633 baris assembly tangan) → dikompilasi jadi blob
  `src/stub/amd64-win64.pe.h` (header `created from amd64-win64.pe.bin, 60761 bytes`).
- **Blob `.h` stub di-commit sudah jadi.** Build CMake biasa **tidak** meng-assemble ulang stub; ia hanya
  menempelkan blob yang sudah ada.
- Meng-assemble ulang stub butuh **toolchain stub khusus UPX** (versi assembler/cross-compiler yang dipatok),
  lewat image podman di `misc/podman/rebuild-stubs/`. Toolchain ini **tidak tersedia** di lingkungan kerja ini
  dan tidak bisa diasumsikan ada.

> **Konsekuensi arsitektur (keputusan kunci — lihat §6):** menaruh HTTP POST, cek lisensi, anti-debug, dll.
> *ke dalam* stub dekompresi assembly itu sangat sulit dan rapuh. Rencana ini mengusulkan **lapisan proteksi terpisah**
> yang ditulis dalam **C** dan di-assemble terpisah, bukan menambal stub dekompresi inti.

---

## 2. Kewajiban lisensi GPL (WAJIB tetap, tidak boleh dihapus)

UPX adalah GPLv2 (`COPYING`) + tambahan izin khusus (`LICENSE`). Rebranding diizinkan, tetapi **copyright asli
dan teks lisensi harus tetap**. Yang **tidak boleh** diubah/dihapus:

1. **Header lisensi di setiap file sumber** (±2.573 baris): "This file is part of the UPX executable compressor",
   "Copyright (C) … Markus Oberhumer, Laszlo Molnar & John Reiser", blok GPL. Boleh **ditambah** baris copyright
   Vexor/Edwin, tidak boleh menghapus yang lama.
2. **`COPYING` dan `LICENSE`** tetap apa adanya.
3. **Baris kredit penulis** di banner & string identifikasi: "Copyright (C) 1996-YYYY … the UPX Team. All Rights Reserved."
4. Komentar di `src/packer.cpp` menandai: `// IMPORTANT: we do NOT change "http://upx.sf.net"` pada string identifikasi.
5. Kewajiban GPL lain: distribusi biner Vexor harus menyertakan/menawarkan source code (termasuk modifikasi Edwin),
   karena Vexor turunan GPLv2.

> Catatan: ini bukan nasihat hukum. Rencana memisahkan dengan jelas mana "wajib tetap" vs "boleh diganti".

---

## 3. Inventaris rename "upx/UPX" → "vexor/Vexor"

Skala: **±9.900 kemunculan di 522 file** (case-insensitive). Tidak semua harus/boleh diganti.
Dibagi 3 kelompok:

### 3.A. Branding (boleh & sebaiknya diganti) — TAHAP 0
Terlihat oleh pengguna; aman diubah; reversible; tidak memengaruhi format file.

| Lokasi | Isi sekarang | Rencana |
|---|---|---|
| `src/main.cpp:48` & `:1213` | `progname = "upx"`, `default_argv0 = "upx"` | → `"vexor"` (nama program di usage & pesan error) |
| `src/help.cpp:~100` | Banner "Ultimate Packer for eXecutables" + label "UPX"/"UPX git-…" | Ganti tagline & label produk jadi Vexor; **pertahankan** baris "Copyright … Oberhumer, Molnar & Reiser" |
| `src/help.cpp:493,495,584` | `"upx %s\n"` (output `--version`), "UPX version internal" | → label "vexor" |
| `src/help.cpp:567` | "UPX comes with ABSOLUTELY NO WARRANTY…" | boleh "Vexor …" (teks warranty GPL tetap maknanya) |
| `README`, `README.SRC`, `NEWS`, man page `doc/` | ASCII-art "UPX" + teks | Rebrand teks pengguna; sisakan atribusi upstream |

### 3.B. Struktural / format (BISA diganti, tapi berdampak kompatibilitas — butuh keputusan Edwin)
Mengubah ini mengubah **format file hasil** dan/atau deteksi "sudah dipack".

| Item | Lokasi | Dampak bila diganti |
|---|---|---|
| **Magic header** `UPX_MAGIC_LE32 0x21585055` ("UPX!") | `src/conf.h:553` | **Keputusan Edwin: ganti (kompatibilitas memang diputus).** TEMUAN PENTING: magic ini **tertanam di stub** (`src/stub/src/include/header.S`, byte `85,80,88,33`), dan host **mencari** pola itu di dalam loader (`find_le32(..., UPX_MAGIC_LE32)` di `packer.cpp:532,588` & `packhead.cpp:193`). Juga dipakai sebagai `l_info.l_magic` yang **dicek stub saat runtime** (ELF/Mach-O). → Mengubah `UPX_MAGIC_LE32` saja **akan merusak packing di semua platform** karena blob stub masih berisi "UPX!" lama. **Perubahan magic WAJIB disertai rebuild stub** (butuh toolchain stub UPX). Jadi digeser ke tahap yang menyentuh stub, bukan Tahap 0. |
| **Nama section PE** `UPX0/UPX1/UPX2` | `src/pefile.cpp:2842-2851` | Terlihat di binary hasil. Deteksi "sudah dipack" pakai `memcmp(name,"UPX",3)` (`pefile.cpp:2303,3429`). Ganti → harus update deteksi juga. |
| **String identifikasi tertanam** "This file is packed with the UPX executable packer http://upx.sf.net" | `src/packer.cpp:722-733` | Terlihat via `strings` di binary hasil. Bagian branding boleh jadi "Vexor"; **baris copyright & url upx.sf.net wajib tetap** (lihat §2). |

### 3.C. Internal / simbol (SEBAIKNYA dibiarkan "UPX")
Tidak terlihat pengguna; mengganti = churn besar + risiko tinggi, tanpa manfaat.

- Macro/enum: `UPX_VERSION_*`, `UPX_F_*` (format id), `UPX_E_*` (error code), `UPX_MAGIC2_LE32`.
- Label section loader/linker: `UPX1HEAD`, `IDENTSTR` (terikat ke label di sumber assembly stub).
- Nama file stub & simbol: `amd64-win64.pe.*`, `*upxmain*`, dll.
- → **Rekomendasi:** biarkan. Rebrand simbol internal tidak memberi nilai bagi pengguna Edwin.

---

## 4. Fitur proteksi yang diinginkan & titik injeksi

Compress (#1) sudah ada. Fitur #2–#6 adalah lapisan proteksi runtime. Semua di **stub** (lihat §1.1 & §6).

| # | Fitur | Inti teknis | Pertimbangan |
|---|---|---|---|
| 2 | **Integrity check** | Saat runtime, hitung hash (mis. CRC32/SHA-256) atas image yang sudah didekompres / section kode, bandingkan dengan nilai yang disematkan host packer saat packing. | Harus jalan sebelum lompat ke entry asli. Perlu area di header pack untuk menyimpan hash referensi. |
| 3 | **Lapor integrity-failed ke URL (HTTP POST)** | Jika hash gagal, kirim POST ke endpoint konfigurasi (mis. hostname, port, path, payload: id lisensi + info host). | Butuh stack jaringan OS: di Windows pakai `WinHTTP`/`WinINet`; perlu resolusi DNS; harus tahan gagal-jaringan (timeout). Privasi/legal: hanya kirim data yang Edwin tetapkan. |
| 4 | **License check** | Validasi lisensi sebelum program jalan. Offline (tanda tangan/kunci tertanam) atau online (verifikasi ke server). | Format lisensi perlu diputuskan (lihat §7). Offline = lebih tahan tanpa internet; online = lebih mudah dicabut. Disarankan tanda tangan kriptografis (mis. Ed25519) agar tak mudah dipalsu. |
| 5 | **Expired lock** | Tolak jalan bila lewat tanggal/masa berlaku (dari lisensi). | Sumber waktu? Jam lokal mudah dimundurkan; bisa dilengkapi cek waktu online (NTP/HTTP Date). |
| 6 | **Auto-crash saat integrity gagal + deteksi debugger** | Bila integrity gagal atau debugger terdeteksi → hentikan/crash terkontrol. Windows: `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, cek `PEB.BeingDebugged`, timing checks. | Anti-debug adalah "perlombaan" — menaikkan bar, bukan jaminan. Harus hati-hati agar tidak menimbulkan false-positive pada antivirus (packer + anti-debug + HTTP POST sering ditandai AV/EDR). |

### 4.1 Di mana kode fitur disisipkan
- **Host packer** (`p_w64pe_amd64.cpp` dkk.): menyematkan konfigurasi (endpoint URL, public key lisensi, hash referensi,
  tanggal expired) ke dalam area data stub saat packing. Ini bagian C++ "mudah".
- **Stub runtime**: menjalankan logika proteksi saat program start. Ini bagian sulit (lihat §6).

---

## 5. Kendala utama (harap Edwin tahu di awal)

1. **Rebuild stub butuh toolchain khusus** (podman image UPX). Belum tersedia di lingkungan ini. **Ini penghambat #1**
   untuk fitur #2–#6 di tahap mana pun. Opsi: (a) siapkan toolchain stub UPX, atau (b) pakai arsitektur lapisan-C terpisah
   yang bisa di-assemble dengan toolchain umum (lihat §6).
2. **Deteksi Antivirus/EDR.** Executable packer + anti-debug + "call home" (HTTP POST) adalah pola yang sangat mirip malware.
   Binary Vexor-protected kemungkinan besar akan ditandai AV. Perlu strategi (signing sertifikat, whitelist, dokumentasi).
3. **Anti-debug & integrity bukan jaminan**, hanya menaikkan usaha penyerang. Ekspektasi harus realistis.
4. **Legal/privasi HTTP POST.** Hanya kirim data yang Edwin putuskan; hindari kirim data pengguna tanpa dasar.

---

## 6. Keputusan arsitektur fitur (usulan)

**Jangan menambal stub dekompresi assembly** (`amd64-win64.pe.S`) untuk HTTP/lisensi/anti-debug — terlalu rapuh.
Usulan: **lapisan proteksi terpisah dalam C**, dipanggil stub sebelum menyerahkan kontrol ke entry asli:

- Tulis modul proteksi (`vexor_guard`) dalam C → di-assemble jadi blob kecil terpisah (toolchain umum, mis. MinGW/clang untuk PE).
- Host packer menyematkan: konfigurasi + blob guard + payload terkompres.
- Urutan runtime: dekompresi (stub inti) → `vexor_guard` (integrity → anti-debug → license → expired → bila gagal: report + crash) → entry asli.
- Keuntungan: logika kompleks dalam C (mudah dipelihara), tidak menyentuh stub inti UPX yang perlu toolchain langka.

Alternatif lebih sederhana untuk **MVP**: implementasi via **TLS callback / modifikasi entry** pada PE agar `vexor_guard`
jalan lebih dulu — tanpa mengubah stub dekompresi UPX sama sekali. (Perlu riset kelayakan tahap awal.)

---

## 7. Roadmap bertahap

### Tahap 0 — Rebranding aman (SUDAH DIKERJAKAN di PR #1)
- ✅ Ganti item **§3.A** branding CLI: `progname`/`default_argv0` → "vexor"; banner & tagline → "Vexor executable packer & protector (based on UPX)"; output `--version`/`-V` → "vexor"; "UPX version internal" & warranty line → "Vexor". **Semua baris copyright/atribusi (Oberhumer, Molnar & Reiser) dipertahankan.**
- ✅ Diverifikasi: build bersih; `vexor --version` tampil "vexor"; usage tampil "vexor"; pack + jalankan + `-t` + `-d` semua OK (magic belum diubah jadi round-trip utuh).
- ⏸️ **Magic belum diganti** — ternyata tertanam di stub (lihat §3.B), jadi ikut tahap rebuild stub, bukan di sini.
- ⏳ Belum: `README`/`NEWS`/man page, string identifikasi tertanam (§3.B), nama section PE (§3.B) — menyusul.

### Tahap 1 — PE/x64 (Windows), fitur proteksi (prioritas Edwin)
1. Riset kelayakan: cara `vexor_guard` berjalan sebelum entry asli (lapisan-C vs TLS callback) + ketersediaan toolchain stub.
2. Infrastruktur konfigurasi di host packer PE x64 (`p_w64pe_amd64.cpp`): slot untuk hash referensi, URL, public key, tanggal.
3. Fitur #2 Integrity check (hash image + verifikasi runtime).
4. Fitur #6 Anti-debug + auto-crash (Windows API).
5. Fitur #4 License check + #5 Expired lock.
6. Fitur #3 Report ke URL via HTTP POST (WinHTTP).
7. Uji: pack biner contoh, verifikasi tiap fitur, cek dampak AV.

### Tahap 1.5 — Anti-Reverse-Engineering (PE/x64) — DIKERJAKAN SEBELUM ELF (permintaan Edwin, 2026-12-17)
Memperkuat `vexor_guard` PE/x64 terhadap pembongkaran (reverse engineering). **Belum diimplementasi — baru rencana.**
Semua teknik jadi **opsi yang bisa dipilih via config/CLI** (flag per-teknik), karena sebagian (anti-VM, deteksi tool)
rawan false-positive dan deteksi AV. Semua memakai jalur respon yang sudah ada: tampilkan pesan → report (bila diset) → crash.
Cakupan & urutan yang diusulkan ada di **§12**. Ringkas urutannya:
1. Perkuat anti-debug (NtGlobalFlag, heap flags, DR0-7, NtQueryInformationProcess, CheckRemoteDebuggerPresent).
2. Timing/RDTSC + cek berbasis exception (trap flag, int3/int 2d, closed-handle).
3. Deteksi tool RE yang berjalan (daftar proses/jendela — konfigurable).
4. Anti-dump ringan (acak/hapus header PE saat runtime, cek SizeOfImage).
5. Anti-disassembly / obfuscation ringan pada blob guard (opaque predicate, junk, self-CRC blob).
6. Anti-VM/sandbox (OPSIONAL, default MATI — false-positive tinggi di cloud/VM sah).

### Tahap 2 — ELF Linux x64
- Port `vexor_guard` ke ELF (`p_lx_elf.cpp`): integrity, anti-debug (`ptrace`), license, expired, report (libcurl/socket).
- (Teknik anti-RE Tahap 1.5 yang relevan ikut diport ke ELF di sini: `/proc/self/status` TracerPid, ptrace self-attach, cek `LD_PRELOAD`/`gdb`/`strace`, dll.)

### Tahap 3 — Mach-O arm64 (macOS)
- Port ke `p_mach.cpp`: anti-debug (`sysctl`/`ptrace(PT_DENY_ATTACH)`), code signing macOS jadi pertimbangan besar.

---

## 8. Pertanyaan / keputusan yang perlu Edwin putuskan

1. **Nama & merek:** "Vexor" (kapital V) untuk teks pengguna, dan nama binary `vexor` (huruf kecil)? Ada tagline pengganti "Ultimate Packer for eXecutables"?
2. **Magic header (§3.B):** ganti "UPX!" → penanda Vexor (memutus kompatibilitas dengan UPX — biasanya **diinginkan** untuk proteksi), atau biarkan "UPX!"?
3. **Nama section PE (§3.B):** ganti `UPX0/1/2` → mis. `VEX0/1/2`, atau biarkan?
4. **String identifikasi tertanam (§3.B):** ganti bagian branding ke "Vexor" (copyright upstream & url tetap), atau biarkan apa adanya?
5. **License check (§4 #4):** offline (kunci tertanam) atau online (verifikasi server)? Format lisensi yang diinginkan?
6. **Endpoint report (§4 #3):** URL/host tujuan HTTP POST? Data apa saja yang boleh dikirim?
7. **Expired lock (§5):** sumber waktu — jam lokal saja, atau cek waktu online?
8. **Toolchain stub:** apakah Edwin bisa menyiapkan toolchain stub UPX (podman), atau kita tempuh arsitektur lapisan-C terpisah (§6)?
9. **Distribusi:** binary Vexor untuk internal PT Adhigana / dijual? (memengaruhi strategi AV & signing sertifikat).

---

## 9. Riset kelayakan Tahap 1 (PE/x64) — hasil awal

**Temuan kunci (bagus):** UPX **sudah punya dukungan TLS callback** di jalur PE x64
(`use_tls_callbacks`, fragmen stub `PETLSC` di `p_w64pe_amd64.cpp:141-143`, pemrosesan direktori TLS
lengkap di `pefile.cpp:1429+`). Host packer juga sudah menulis ulang PE sepenuhnya (section UPX0/1/2,
entry point, relokasi, TLS). Artinya menambah satu section + memasang TLS callback adalah kemampuan
yang **sudah dimiliki host** — tidak perlu menyentuh stub assembly.

**Dua arsitektur kandidat:**
- **Opsi A — injeksi dari host (disarankan, tanpa rebuild stub):** packer Vexor menambah section
  `.vexg` berisi (a) blob `vexor_guard` posisi-independen dan (b) konfigurasi (hash referensi, public key,
  tanggal expired, URL report dari CLI). Eksekusi guard dipicu via **TLS callback** (jalan sebelum entry)
  atau shim entry-point, lalu alur normal UPX (dekompresi → entry asli) berjalan. Stub asm UPX **tidak disentuh**
  → **menghindari toolchain stub podman**. Cocok dengan keputusan Edwin #4 (terpisah).
- **Opsi B — ubah stub asm:** integrasi paling rapi tapi butuh toolchain stub UPX (podman) → terhambat di sini.

**Kebutuhan lingkungan untuk EKSEKUSI Tahap 1 (belum ada di sini):**
1. **Toolchain PE Windows** untuk meng-compile `vexor_guard` jadi blob x64 (mingw-w64 / clang-windows / MSVC).
   Lingkungan kerja saat ini: ada `clang 18`, **tidak ada** mingw-w64. Guard bisa ditulis C (di-compile ke blob)
   atau asm PIC yang disematkan sebagai byte.
2. **Mesin/Wine Windows** untuk menguji biner PE hasil (anti-debug, integrity, HTTP POST) end-to-end.
   Lingkungan ini Linux; build host jalan, tapi menjalankan .exe butuh Windows/Wine.

**Rekomendasi:** tempuh **Opsi A**. Langkah pertama Tahap 1 yang nyata: definisikan tata letak section `.vexg`
+ struktur konfigurasi, dan prototipe pemicuan guard via TLS callback pada satu .exe uji. Guard diisi fitur
bertahap: integrity → anti-debug/auto-crash → license(verifikasi Ed25519 pakai public key tertanam) →
expired → report HTTP POST (WinHTTP).

## 10. Status toolchain & mulai `vexor_guard` (Tahap 1)

**Toolchain di lingkungan kerja ini (Linux):**
- ✅ **mingw-w64** terpasang (`x86_64-w64-mingw32-gcc 13`) → meng-compile ke **PE32+ x86-64** (terbukti: `hello.exe`).
  Jadi `vexor_guard` dan komponen PE bisa dibangun di sini.
- ❌ **Wine tidak bisa menjalankan .exe di sandbox ini** (crash "double free/invalid pointer" saat bootstrap;
  `wine --help` jalan, tapi load PE penuh gagal). **Konsekuensi: uji runtime .exe (anti-debug, integrity nyata,
  HTTP POST) tidak bisa dilakukan di sini.** Verifikasi di sini hanya statik (compile, struktur PE, pack + inspeksi).
  **Uji runtime perlu mesin Windows (punya Edwin) atau Wine/CI yang berfungsi.**
- podman (untuk rebuild stub) belum dipasang — **tidak diperlukan** untuk Opsi A (injeksi dari host). Hanya perlu
  nanti kalau mengubah magic/stub.

**Fondasi `vexor_guard` yang sudah dibuat (di PR #1, terverifikasi compile):**
- `src/vexor/vexor_guard.h` — **ABI bersama** host↔guard: struct `VexorGuardConfig` (136 byte) berisi flags per-stage,
  region integrity (rva/size/CRC-32 + ruang SHA-256), URL report (rva/len), public key Ed25519 lisensi, `expiry_unix`.
- `src/vexor/vexor_crc32.c` — CRC-32 portabel & freestanding (host & guard pakai yang sama; uji benar `0xCBF43926`).
- `src/vexor/guard_amd64_pe.c` — skeleton guard PE x64 (freestanding, no-CRT): stage 1 integrity **jalan** (CRC region
  vs nilai tertanam), crash primitive jalan; report/anti-debug/license/expiry = fungsi ber-TODO per tahap.
- `src/vexor/build-guard-probe.sh` — membuktikan ulang: guard → objek COFF/PE x64 via mingw, header valid di host.

**Desain integrasi packer (langkah berikutnya, Opsi A):**
1. Saat packing PE x64, host Vexor menambah section **`.vexg`** berisi `VexorGuardConfig` + blob `vexor_guard` + string URL.
2. Host menghitung `region_crc32` (pakai `vexor_crc32` yang sama) atas region kode yang dilindungi, lalu menuliskannya ke config.
3. Eksekusi guard dipicu via **TLS callback** (UPX sudah dukung; `p_w64pe_amd64.cpp` fragmen `PETLSC`) agar jalan sebelum entry,
   lalu alur normal UPX (dekompresi → entry asli) berjalan. Stub asm UPX tidak disentuh.
4. Guard diisi fitur bertahap: integrity → report → anti-debug/crash → license (Ed25519) → expiry.

> Catatan penting: karena uji runtime .exe tak bisa di sini, kode keamanan runtime akan **dikirim sebagai PR untuk diuji
> Edwin di Windows** sebelum dianggap selesai — bukan diklaim jalan tanpa bukti runtime.

## 11. Keputusan arsitektur integrasi (perlu dipilih Edwin)

Setelah membaca packer PE: output UPX terkunci **3 section** (UPX0/UPX1/UPX2 atau .rsrc) dengan RVA, tabel direktori,
dan relokasi yang dihitung tangan. Dukungan TLS callback yang ada di stub (`PETLSC`) adalah untuk **mempertahankan TLS
callback milik program asli**, bukan mekanisme menambah callback baru. Ada dua jalur:

**Opsi A1 — injeksi di tempat (menambah section `.vexg` + TLS directory baru ke output UPX).**
- Hasil: satu .exe, proteksi menyatu di dalam binary ter-pack.
- Risiko: bedah dalam di `pefile.cpp` (jumlah section, ukuran header, tabel direktori, relokasi, asumsi RVA di loader asm).
  Guard harus freestanding tanpa import table → resolve WinHTTP/anti-debug via PEB-walking (pola "shellcode", paling
  sulit, paling sering ditandai AV). **Tidak bisa diuji runtime di lingkungan ini**, jadi rawan bug halus (RVA/reloc).

**Opsi A2 — wrapper loader (REKOMENDASI saya).**
- `vexor_guard` dibangun mingw sebagai **PE normal** (punya import table → bisa pakai WinHTTP, kernel32, crypto dengan wajar).
  Payload = exe asli yang sudah di-UPX-compress, ditanam sebagai section/resource di dalam loader. Loader jalankan guard
  (integrity → report → anti-debug → license → expiry), lalu jalankan payload.
- Hasil: **tetap satu .exe** mandiri (dari sudut Edwin tidak berbeda), tapi jauh lebih kokoh dan **bisa Edwin uji normal
  di Windows**. Tidak menyentuh internal packer UPX/stub asm. License (Ed25519) & report (HTTP POST) jadi mudah & benar.
- Trade-off: ukuran sedikit lebih besar; struktur dua lapis (loader + payload) — umum untuk protector komersial.

Fondasi `vexor_guard` yang sudah dibuat (ABI, CRC-32, integrity, anti-debug PEB, expiry) **dipakai di kedua opsi**.
Rekomendasi: **Opsi A2** — kokoh, bisa diuji, dan tetap satu file. Menunggu pilihan Edwin sebelum membangun lapis integrasi.

### Status guard saat ini (PR #1, terverifikasi compile via mingw)
- ✅ integrity (CRC-32 region vs nilai tertanam) + crash primitive
- ✅ anti-debug: baca `PEB.BeingDebugged` (inline asm `gs:[0x60]+2`, tanpa import)
- ✅ expiry: pembandingan `now > expiry_unix` (sumber waktu masih TODO, butuh API)
- ⏳ report HTTP POST (WinHTTP) & license Ed25519 — implementasinya tergantung Opsi A1/A2 (import vs PEB-walk)

---

## 12. Tahap 1.5 — Anti-Reverse-Engineering (PE/x64): cakupan & urutan usulan

> Ditambahkan 2026-12-17 atas permintaan Edwin: deteksi + proteksi anti reverse-engineering, dikerjakan **sebelum**
> Tahap 2 (ELF). **Ini baru rencana — belum ada implementasi.** Minta konfirmasi Edwin atas cakupan & urutan di bawah.

### Prinsip
- **Semua teknik = opsi yang bisa dipilih** lewat flag di `vexor.json` / CLI (mis. `anti_re` sebagai objek atau flag
  per-teknik). Default konservatif: hanya yang berisiko-rendah yang menyala; anti-VM & deteksi-tool **default mati**.
- **Satu jalur respon** (reuse yang sudah ada): deteksi → pesan opsional → `vexor_report_send` (bila report diset) → crash/exit.
  Report memakai `{event}` yang sudah ada (mis. `debugger`, `re_tool`, `vm`, `tamper`), jadi tak perlu ABI besar baru.
- **Ekspektasi realistis:** anti-RE menaikkan usaha penyerang, bukan jaminan. Menambah teknik juga **menaikkan risiko
  false-positive & deteksi AV/EDR** (lihat §5). Karena itu bisa dipilih dan default-nya hati-hati.
- **Keterbatasan uji:** sama seperti fitur lain — **tak bisa diuji runtime di sini** (tanpa Wine). Dikirim ke Edwin
  untuk diuji di Windows, dan ditandai belum-teruji sampai itu.

### Cakupan teknik (PE/x64), per kategori

**1. Anti-debug diperluas** (risiko false-positive rendah → prioritas tertinggi)
- `NtGlobalFlag` di PEB+0xBC (FLG_HEAP_ENABLE_TAIL_CHECK/FREE_CHECK/VALIDATE_PARAMETERS → jejak debugger).
- Heap flags: `ProcessHeap.Flags`/`ForceFlags` (PEB → heap) menandakan dijalankan di bawah debugger.
- Hardware breakpoint: `GetThreadContext` → cek DR0-DR3/DR7 ≠ 0.
- `NtQueryInformationProcess`: ProcessDebugPort (7), ProcessDebugObjectHandle (30), ProcessDebugFlags (31).
- `CheckRemoteDebuggerPresent` / `IsDebuggerPresent` (sudah ada PEB.BeingDebugged; ini melengkapi).
- Semua via resolusi API lewat PEB-walk + hash (pola yang sudah dipakai guard).

**2. Timing & exception-based** (risiko sedang — timing bisa false-positive di mesin lambat)
- RDTSC/`QueryPerformanceCounter` delta mengelilingi blok kecil → lonjakan besar = sedang di-trace/single-step.
- Trap flag (set TF, harapkan SINGLE_STEP exception) + `int 3` / `int 0x2d` + closed-handle (`CloseHandle` invalid → exception beda di bawah debugger).
- Butuh pemasang SEH/VEH ringan di guard (hati-hati: guard saat ini flat/no-import; perlu riset kelayakan di blob PIC).

**3. Deteksi tool RE yang berjalan** (risiko false-positive sedang-tinggi → default MATI, daftar konfigurable)
- Enumerasi proses (`CreateToolhelp32Snapshot`/`Process32Next`) cocokkan nama tool: x64dbg, x32dbg, ollydbg, ida/ida64,
  ghidra, windbg, immunity, cheatengine, procmon, procexp, wireshark, fiddler, scylla, pe-bear, dll.
- Judul/kelas jendela (`FindWindow`/`EnumWindows`) milik debugger/disassembler.
- Daftar nama disimpan di config (Edwin bisa tambah/kurangi); dicocokkan case-insensitive.

**4. Anti-dump ringan** (risiko rendah-sedang)
- Saat runtime, acak/kosongkan sebagian header PE di memori setelah dipakai (menyulitkan dump→rebuild).
- Cek `SizeOfImage`/konsistensi header vs yang diharapkan.
- Catatan: tata letak injeksi kita (section `.vexg`, entry redirection) perlu dijaga agar anti-dump tak merusak alur sendiri.

**5. Anti-disassembly / obfuscation ringan — pada BLOB GUARD saja** (risiko rendah)
- Opaque predicate + junk/overlapping bytes di blob guard untuk mempersulit disassembler statis.
- API hashing & string di-stack **sudah dilakukan**. Tambah: self-CRC blob guard (guard memeriksa dirinya sendiri),
  dan cek CRC IAT/region tambahan (perkuat anti-tamper §yang sudah ada).
- Control-flow flattening penuh = berat, **ditunda** (bukan untuk tahap ini).

**6. Anti-VM / sandbox** (risiko false-positive TINGGI → default MATI, hanya kalau Edwin minta)
- CPUID hypervisor-bit + vendor string (VMware/VBox/KVM/Hyper-V), OUI MAC, artefak registry/device, core/RAM/disk kecil,
  uptime pendek, tak ada input manusia.
- **Peringatan:** banyak pengguna sah pakai VM/cloud/RDP → mudah salah blokir. Hanya aktifkan bila model ancaman Edwin menuntutnya.

### Urutan kerja yang diusulkan (dalam Tahap 1.5)
1. Kategori **1** (anti-debug diperluas) — nilai tertinggi, false-positive rendah.
2. Kategori **2** (timing + exception) — perlu riset kelayakan SEH/VEH di blob PIC dulu.
3. Kategori **3** (deteksi tool, konfigurable, default mati).
4. Kategori **4** (anti-dump ringan).
5. Kategori **5** (self-CRC blob + obfuscation ringan).
6. Kategori **6** (anti-VM, opsional, default mati) — terakhir, hanya bila diminta.

Tiap kategori: tambah flag config + CLI, sambungkan ke jalur report+crash, uji statik di sini, kirim ke Edwin untuk uji Windows.

### Keputusan yang diminta dari Edwin sebelum implementasi
- Setuju cakupan & urutan di atas? Ada teknik yang ingin ditamb/dihilangkan?
- Kategori 3 (deteksi tool) & 6 (anti-VM): aktifkan atau cukup sediakan opsinya (default mati)?
- Seberapa agresif? (makin agresif makin tinggi risiko AV menandai + false-positive di mesin pengguna sah)

---

*Dokumen ini akan diperbarui saat tiap tahap berjalan.*
