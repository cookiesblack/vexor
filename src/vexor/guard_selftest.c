/* guard_selftest.c -- standalone Windows self-test for the Vexor guard.

   This is NOT the shipped protection path; it is a diagnostic harness so the
   guard's implemented stages can be exercised on real Windows before the
   in-place injector is finished. It includes the actual guard sources and
   drives each check, printing PASS/FAIL, so results reflect the code that will
   ship, not a reimplementation.

   Build (on Linux, cross):
     x86_64-w64-mingw32-gcc -O2 -I. guard_selftest.c vexor_crc32.c \
         -o vexor_guard_selftest.exe
   Run on Windows:
     vexor_guard_selftest.exe            (expect all PASS, debugger NOT present)
     run under a debugger                (expect "debugger present: YES")

   Part of Vexor (a fork of UPX); original UPX notices retained project-wide.
 */
#include <stdio.h>
#include <string.h>
#include "vexor_guard.h"

/* Pull in the real guard (its checks are static), so we test shipped code. */
#include "guard_amd64_pe.c"

/* A known, reloc-free byte region to hash, standing in for a PE code region. */
static const unsigned char sample_region[256] = {
    /* 0..15 arbitrary but fixed */
    0x90,0x48,0x31,0xc0,0xc3,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,
    /* remainder left zero by the initializer */
};

int main(void) {
    int fails = 0;
    printf("== Vexor guard self-test (PE/x64) ==\n");
    printf("ABI: sizeof(VexorGuardConfig)=%zu  guard magic=0x%08X\n",
           sizeof(VexorGuardConfig), (unsigned) VEXOR_GUARD_MAGIC);

    /* ---- stage 1: integrity (CRC-32) ------------------------------------- */
    VexorGuardConfig cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.magic = VEXOR_GUARD_MAGIC;
    cfg.abi_version = VEXOR_GUARD_ABI_VERSION;
    cfg.flags = VEXOR_FLAG_INTEGRITY;
    cfg.region_rva = 0;
    cfg.region_size = (uint32_t) sizeof sample_region;
    cfg.region_crc32 = vexor_crc32(sample_region, (uint32_t) sizeof sample_region);
    printf("region CRC-32 = 0x%08X\n", cfg.region_crc32);

    if (vexor_guard_integrity_ok(sample_region, &cfg))
        printf("[PASS] integrity: intact region verifies OK\n");
    else { printf("[FAIL] integrity: intact region did NOT verify\n"); fails++; }

    /* Now simulate tampering: copy, flip a byte, and expect a mismatch. */
    unsigned char tampered[sizeof sample_region];
    memcpy(tampered, sample_region, sizeof tampered);
    tampered[7] ^= 0x01;
    if (!vexor_guard_integrity_ok(tampered, &cfg))
        printf("[PASS] integrity: tampered region correctly rejected\n");
    else { printf("[FAIL] integrity: tampered region slipped through\n"); fails++; }

    /* ---- stage 2: anti-debug --------------------------------------------- */
    int dbg = vexor_guard_debugger_present();
    printf("[INFO] debugger present (PEB.BeingDebugged): %s\n", dbg ? "YES" : "no");
    printf("       -> run normally expect 'no'; run under a debugger expect 'YES'\n");

    /* ---- stage 4: expiry ------------------------------------------------- */
    VexorGuardConfig ec;
    memset(&ec, 0, sizeof ec);
    ec.expiry_unix = 1000000000; /* 2001-09-09 */
    if (vexor_guard_expired(&ec, 2000000000)) /* a later time */
        printf("[PASS] expiry: past-expiry time correctly flagged\n");
    else { printf("[FAIL] expiry: past-expiry time not flagged\n"); fails++; }
    if (!vexor_guard_expired(&ec, 999999999)) /* an earlier time */
        printf("[PASS] expiry: pre-expiry time correctly allowed\n");
    else { printf("[FAIL] expiry: pre-expiry time wrongly flagged\n"); fails++; }
    ec.expiry_unix = 0;
    if (!vexor_guard_expired(&ec, 2000000000))
        printf("[PASS] expiry: zero expiry means never expires\n");
    else { printf("[FAIL] expiry: zero expiry wrongly flagged\n"); fails++; }

    /* ---- happy-path run(): all checks pass, must return without crashing -- */
    VexorGuardConfig rc = cfg;            /* valid magic/abi, integrity set    */
    rc.flags = VEXOR_FLAG_INTEGRITY | VEXOR_FLAG_CRASH_ONFAIL;
    /* integrity over sample_region is correct, so run() should NOT crash.     */
    vexor_guard_run(sample_region, &rc);
    printf("[PASS] run(): happy path returned without crashing\n");
    if (!dbg) {
        rc.flags |= VEXOR_FLAG_ANTIDEBUG | VEXOR_FLAG_EXPIRY;
        vexor_guard_run(sample_region, &rc);
        printf("[PASS] run(): integrity+antidebug+expiry happy path OK\n");
    } else {
        printf("[INFO] skipped anti-debug happy-path run (debugger attached)\n");
    }

    printf(fails ? "\nRESULT: %d FAIL(s)\n" : "\nRESULT: all checks passed\n", fails);
    printf("(report + license stages are not yet implemented; not tested here)\n");
    return fails ? 1 : 0;
}
