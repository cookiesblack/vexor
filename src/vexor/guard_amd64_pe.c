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

/* Terminate hard. Kept tiny and dependency-free; the packer may later route this
   through a proper Win32 TerminateProcess resolved via the PEB. */
static void vexor_guard_crash(void) {
    for (;;) {
#if defined(__GNUC__)
        __builtin_trap(); /* emits ud2 / int3-style trap on x86-64 */
#else
        *(volatile int *) 0 = 0;
#endif
    }
}

/* stage 2 -- debugger detection. Returns non-zero if a debugger is present.
   TODO: read PEB.BeingDebugged (gs:[0x60] -> +0x02) and call
   CheckRemoteDebuggerPresent / NtQueryInformationProcess, resolved via the PEB
   loader list (the guard has no import table of its own). */
static int vexor_guard_debugger_present(void) {
    return 0; /* stub: never reports a debugger yet */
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
            if (cfg->flags & VEXOR_FLAG_CRASH_ONFAIL)
                vexor_guard_crash();
        }
    }

    if (cfg->flags & VEXOR_FLAG_ANTIDEBUG) {
        if (vexor_guard_debugger_present()) {
            if (cfg->flags & VEXOR_FLAG_CRASH_ONFAIL)
                vexor_guard_crash();
        }
    }

    /* stage 3 (license) and stage 4 (expiry) are added next; see TODOs above. */
    (void) image_base;
}
