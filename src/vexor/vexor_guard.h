/* vexor_guard.h -- shared ABI between the Vexor packer (host) and the
   injected runtime protection layer ("vexor_guard").

   This file is part of Vexor, a fork of the UPX executable compressor.
   Vexor additions Copyright (C) 2026 Edwin Rizal Pelleng.

   UPX itself is free software under the GNU General Public License; see the
   files COPYING and LICENSE. All original UPX copyright and license notices
   are retained throughout this project.
 */
#ifndef VEXOR_GUARD_H
#define VEXOR_GUARD_H 1

/* "VEXG" read as little-endian uint32 */
#define VEXOR_GUARD_MAGIC       0x47584556
#define VEXOR_GUARD_ABI_VERSION 4

/* license_fail_policy: what the ONLINE license check does when the license
   server cannot be reached (offline mode never contacts a server, so this is
   ignored there). */
#define VEXOR_LIC_FAIL_CLOSED 0  /* deny (stop) when unreachable -- safest       */
#define VEXOR_LIC_FAIL_OPEN   1  /* allow when unreachable -- never blocks user  */
#define VEXOR_LIC_FAIL_GRACE  2  /* allow for license_grace_days after the last
                                    successful online check, then deny           */

/* message_mode: how the guard shows welcome/failure messages. */
#define VEXOR_MSG_NONE       0
#define VEXOR_MSG_MESSAGEBOX 1   /* MessageBoxA (GUI), APIs resolved via PEB   */
#define VEXOR_MSG_CONSOLE    2   /* WriteFile to stdout handle                 */

/* Protection-stage flags (set by the packer from CLI flags). Plain integers so
   this header is usable from the asm entry too (no 'u' suffix). */
#define VEXOR_FLAG_INTEGRITY    0x01 /* stage 1: verify code region hash       */
#define VEXOR_FLAG_REPORT       0x02 /* stage 1b: HTTP POST on failure          */
#define VEXOR_FLAG_ANTIDEBUG    0x04 /* stage 2: detect a debugger              */
#define VEXOR_FLAG_CRASH_ONFAIL 0x08 /* stage 2: terminate on any failure       */
#define VEXOR_FLAG_LICENSE      0x10 /* stage 3: Ed25519 license check          */
#define VEXOR_FLAG_EXPIRY       0x20 /* stage 4: reject past expiry_unix        */

/* Injected-section layout (in-place injection, entry-point redirection).
   The injector lays out the ".vexg" section as:
       [ guard code blob ]  padded to VEXOR_GUARD_CFG_OFFSET bytes
       [ VexorGuardConfig ] at offset VEXOR_GUARD_CFG_OFFSET
       [ report URL bytes ] after the config (config.report_url_rva points to it)
   The guard's entry sits at offset 0 of the section (so the PE's
   AddressOfEntryPoint is set to the section RVA), finds the config at
   section_base + VEXOR_GUARD_CFG_OFFSET (position-independent), runs its checks,
   then jumps to image_base + original_oep_rva (the real, saved entry point).
   The code reserve leaves room for the report (WinHTTP) and license (Ed25519)
   stages. With both stages present the blob is ~13 KB, so the config sits at
   0x4000 (16 KB), leaving headroom for future growth. */
#define VEXOR_GUARD_CFG_OFFSET 0x4000

/* Byte offset of original_oep_rva inside VexorGuardConfig, needed by the asm
   entry (which can't use offsetof). A C static_assert keeps them in sync. */
#define VEXOR_CFG_OFF_ORIGINAL_OEP 8

#ifndef __ASSEMBLER__
#include <stdint.h>

/* Layout of the injected ".vexg" section config. The packer writes it at pack
   time; the guard reads it at runtime. All multi-byte fields are little-endian.
   Field order/size is the ABI contract: append only, never reorder. */
typedef struct {
    uint32_t magic;             /*  VEXOR_GUARD_MAGIC                          */
    uint16_t abi_version;       /*  VEXOR_GUARD_ABI_VERSION                    */
    uint16_t flags;             /*  VEXOR_FLAG_* bitmask                       */
    uint32_t original_oep_rva;  /*  saved AddressOfEntryPoint (offset 8)       */

    /* --- stage 1: integrity ------------------------------------------------ */
    uint32_t region_rva;        /*  RVA of the region covered by the hash      */
    uint32_t region_size;       /*  size of that region, in bytes              */
    uint32_t region_crc32;      /*  CRC-32 of the region at pack time          */
    uint8_t  region_sha256[32]; /*  SHA-256 of the region (hardening; stage 3) */

    /* --- stage 1b: report -------------------------------------------------- */
    uint32_t report_url_rva;    /*  RVA of a NUL-terminated URL (0 = none)     */
    uint32_t report_url_len;    /*  length of that URL, excluding the NUL      */

    /* --- stage 3: license (asymmetric, offline) ---------------------------- */
    uint8_t  license_pubkey[32];/*  Ed25519 public key; private key stays with
                                    Edwin and signs each license off-device    */

    /* --- stage 4: expiry --------------------------------------------------- */
    int64_t  expiry_unix;       /*  0 = no expiry; else reject if now > this   */

    /* --- ABI v2: custom messages + online license + report template -------- */
    /* All *_rva point into the .vexg section (image RVAs); *_len excludes the
       trailing NUL the injector always writes. 0/0 means "unset". Strings are
       data in the section, read as image_base + rva, so they need no relocs. */
    uint32_t message_mode;      /*  VEXOR_MSG_* (how to show the messages)     */
    uint32_t welcome_rva;       /*  shown once at successful start             */
    uint32_t welcome_len;
    uint32_t tamper_rva;        /*  shown on integrity failure                 */
    uint32_t tamper_len;
    uint32_t debugger_rva;      /*  shown on debugger detection                */
    uint32_t debugger_len;
    uint32_t expired_rva;       /*  shown when past expiry                     */
    uint32_t expired_len;
    uint32_t license_url_rva;   /*  online license-check endpoint (0 = none)   */
    uint32_t license_url_len;
    uint32_t report_tpl_rva;    /*  JSON payload template for the report       */
    uint32_t report_tpl_len;

    /* --- ABI v3: license mode select ------------------------------------- */
    uint32_t license_mode;      /*  VEXOR_LICMODE_* (offline/online, see
                                    vexor_license.h). Only the selected check
                                    runs; VEXOR_FLAG_LICENSE gates it.         */

    /* --- ABI v4: online license-server-unreachable policy ---------------- */
    uint32_t license_fail_policy;/* VEXOR_LIC_FAIL_* (online mode only)         */
    uint32_t license_grace_days; /* grace window in days (policy == GRACE)      */
    uint32_t reserved[1];       /*  zero; room to append without breaking ABI  */
} VexorGuardConfig;

/* Portable CRC-32 (IEEE 802.3, reflected, poly 0xEDB88320). Shared by the
   host (to compute region_crc32 while packing) and the guard (to verify it),
   so both sides agree bit-for-bit. Defined in vexor_crc32.c. */
#ifdef __cplusplus
extern "C" {
#endif
uint32_t vexor_crc32(const void *data, uint32_t len);

/* Runtime helpers implemented in guard_winapi_amd64.c (freestanding, no imports;
   Win32 APIs are resolved at run time by walking the PEB loader list and hashing
   export names, so the guard stays a flat, relocation-free blob). */
int64_t vexor_now_unix(void);                         /* 0 if time unavailable   */
void vexor_show_message(const uint8_t *image_base, const VexorGuardConfig *cfg,
                        uint32_t rva, uint32_t len, int is_error);
void vexor_terminate(void);                           /* clean exit, else trap   */

/* C: volume serial number (machine binding / {machine_id}); 0 if unavailable. */
uint32_t vexor_machine_id(void);
/* stage 1b: expand cfg->report_tpl and POST it to cfg->report_url (best effort,
   WinHTTP resolved via PEB). event/reason fill the template's placeholders. */
void vexor_report_send(const uint8_t *image_base, const VexorGuardConfig *cfg,
                       const char *event, const char *reason);
/* stage 3: license check per cfg->license_mode. Returns 1 if licensed/allowed,
   0 if the check definitively failed. Fails closed on errors. */
int vexor_license_ok(const uint8_t *image_base, const VexorGuardConfig *cfg);
#ifdef __cplusplus
}
#endif

/* Keep the asm entry's hardcoded offset in sync with the struct. */
#ifdef __cplusplus
static_assert(VEXOR_CFG_OFF_ORIGINAL_OEP ==
                  __builtin_offsetof(VexorGuardConfig, original_oep_rva),
              "VEXOR_CFG_OFF_ORIGINAL_OEP must match the struct layout");
#else
_Static_assert(VEXOR_CFG_OFF_ORIGINAL_OEP ==
                   __builtin_offsetof(VexorGuardConfig, original_oep_rva),
               "VEXOR_CFG_OFF_ORIGINAL_OEP must match the struct layout");
#endif

#endif /* __ASSEMBLER__ */

#endif /* VEXOR_GUARD_H */
