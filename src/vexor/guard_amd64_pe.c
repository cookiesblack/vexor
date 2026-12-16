/* guard_amd64_pe.c -- Vexor runtime protection layer for PE/x64 (Windows).

   This is the "vexor_guard" that the Vexor packer injects into a packed PE and
   arranges to run at process start (via a TLS callback or entry shim) BEFORE the
   original entry point. It is freestanding (no CRT): compile with
     x86_64-w64-mingw32-gcc -c -O2 -ffreestanding -fno-stack-protector -nostdlib

   Staged build-out (per VEXOR_PLAN.md §7, Tahap 1):
     stage 1  integrity check              -- implemented below (CRC-32)
     stage 1b report to URL (HTTP POST)    -- TODO (WinHTTP, URL from .vexg)
     stage 2  anti-debug + auto-crash       -- crash done; detection TODO (PEB/APIs)
     stage 3  license check (Ed25519)       -- TODO (verify with embedded pubkey)
     stage 4  expiry lock                   -- TODO (compare now vs expiry_unix)

   Part of Vexor (a fork of UPX). All original UPX copyright/license notices are
   retained project-wide; Vexor additions (C) 2026 Edwin Rizal Pelleng.
 */
#include "vexor_guard.h"

/* Terminate. Prefer a clean ExitProcess (resolved via the PEB in
   guard_winapi_amd64.c); vexor_terminate falls back to a hard trap. */
static void vexor_guard_crash(void) {
    vexor_terminate();
    for (;;) { __builtin_trap(); }
}

/* stage 2 -- debugger detection. Returns non-zero if a debugger is present.
   Reads PEB.BeingDebugged directly (x64: TEB at gs, PEB pointer at gs:[0x60],
   BeingDebugged at PEB+0x02) with inline asm, so it needs no imports and works
   in a freestanding blob. TODO (hardening): also CheckRemoteDebuggerPresent and
   NtQueryInformationProcess(ProcessDebugPort), resolved via the PEB loader list. */
static int vexor_guard_debugger_present(void) {
    unsigned long long peb = 0;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    if (!peb)
        return 0;
    return *(volatile unsigned char *) (peb + 0x02) != 0;
}

/* stage 4 -- expiry. now_unix is the current time (seconds since 1970) the
   caller supplies. TODO: obtain it in-guard via GetSystemTimeAsFileTime
   (resolved via PEB) and, for the online variant, cross-check an HTTP Date. */
static int vexor_guard_expired(const VexorGuardConfig *cfg, int64_t now_unix) {
    return cfg->expiry_unix != 0 && now_unix > cfg->expiry_unix;
}

/* stage 1b -- report an integrity failure. TODO: POST to the URL stored at
   cfg->report_url_rva using WinHTTP (also resolved via the PEB). */
static void vexor_guard_report_failure(const uint8_t *image_base,
                                       const VexorGuardConfig *cfg) {
    (void) image_base;
    (void) cfg;
    /* stub: no network yet */
}

/* stage 1 -- integrity: hash the protected region and compare to the value the
   packer embedded. Returns non-zero on match (OK). */
static int vexor_guard_integrity_ok(const uint8_t *image_base,
                                    const VexorGuardConfig *cfg) {
    uint32_t crc = vexor_crc32(image_base + cfg->region_rva, cfg->region_size);
    return crc == cfg->region_crc32;
}

/* Entry invoked by the injected TLS callback / shim.
   image_base: base address the PE was mapped at.
   cfg:        pointer to the ".vexg" VexorGuardConfig the packer wrote. */
void vexor_guard_run(const uint8_t *image_base, const VexorGuardConfig *cfg) {
    if (!cfg || cfg->magic != VEXOR_GUARD_MAGIC ||
        cfg->abi_version != VEXOR_GUARD_ABI_VERSION) {
        /* Malformed config means the binary was tampered with. */
        vexor_guard_crash();
        return;
    }

    if (cfg->flags & VEXOR_FLAG_INTEGRITY) {
        if (!vexor_guard_integrity_ok(image_base, cfg)) {
            if (cfg->flags & VEXOR_FLAG_REPORT)
                vexor_guard_report_failure(image_base, cfg);
            vexor_show_message(image_base, cfg, cfg->tamper_rva, cfg->tamper_len, 1);
            if (cfg->flags & VEXOR_FLAG_CRASH_ONFAIL)
                vexor_guard_crash();
        }
    }

    if (cfg->flags & VEXOR_FLAG_ANTIDEBUG) {
        if (vexor_guard_debugger_present()) {
            vexor_show_message(image_base, cfg, cfg->debugger_rva, cfg->debugger_len, 1);
            if (cfg->flags & VEXOR_FLAG_CRASH_ONFAIL)
                vexor_guard_crash();
        }
    }

    if (cfg->flags & VEXOR_FLAG_EXPIRY) {
        if (vexor_guard_expired(cfg, vexor_now_unix())) {
            vexor_show_message(image_base, cfg, cfg->expired_rva, cfg->expired_len, 1);
            if (cfg->flags & VEXOR_FLAG_CRASH_ONFAIL)
                vexor_guard_crash();
        }
    }

    /* All checks passed: greet (if configured) and let the real program run.
       stage 3 (license: Ed25519 offline with cfg->license_pubkey and/or the
       online cfg->license_url) is added in a later stage. */
    vexor_show_message(image_base, cfg, cfg->welcome_rva, cfg->welcome_len, 0);
    (void) image_base;
}
