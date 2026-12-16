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

#include <stdint.h>

/* "VEXG" read as little-endian uint32 */
#define VEXOR_GUARD_MAGIC       0x47584556u
#define VEXOR_GUARD_ABI_VERSION 1u

/* Which protection stages are active (set by the packer from CLI flags).
   The guard runs the enabled stages in this order at process start. */
enum {
    VEXOR_FLAG_INTEGRITY    = 1u << 0, /* stage 1: verify code region hash   */
    VEXOR_FLAG_REPORT       = 1u << 1, /* stage 1b: HTTP POST on failure      */
    VEXOR_FLAG_ANTIDEBUG    = 1u << 2, /* stage 2: detect a debugger          */
    VEXOR_FLAG_CRASH_ONFAIL = 1u << 3, /* stage 2: terminate on any failure   */
    VEXOR_FLAG_LICENSE      = 1u << 4, /* stage 3: Ed25519 license check      */
    VEXOR_FLAG_EXPIRY       = 1u << 5  /* stage 4: reject past expiry_unix     */
};

/* Layout of the injected ".vexg" section. The packer writes it at pack time;
   the guard reads it at runtime. All multi-byte fields are little-endian.
   Field order/size is the ABI contract: append only, never reorder. */
typedef struct {
    uint32_t magic;             /*  VEXOR_GUARD_MAGIC                          */
    uint16_t abi_version;       /*  VEXOR_GUARD_ABI_VERSION                    */
    uint16_t flags;             /*  VEXOR_FLAG_* bitmask                       */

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

    uint32_t reserved[8];       /*  zero; room to append without breaking ABI  */
} VexorGuardConfig;

/* Portable CRC-32 (IEEE 802.3, reflected, poly 0xEDB88320). Shared by the
   host (to compute region_crc32 while packing) and the guard (to verify it),
   so both sides agree bit-for-bit. Defined in vexor_crc32.c. */
#ifdef __cplusplus
extern "C" {
#endif
uint32_t vexor_crc32(const void *data, uint32_t len);
#ifdef __cplusplus
}
#endif

#endif /* VEXOR_GUARD_H */
