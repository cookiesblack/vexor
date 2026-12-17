/* vexor_license.h -- Vexor offline license format and check (shared ABI).

   The offline license is a small, Ed25519-signed token that the publisher
   (Edwin) generates with his PRIVATE key off-device; the injected guard verifies
   it at run time with the PUBLIC key embedded in the .vexg config. The token is:

       base64(payload) "." base64(signature)

   where `payload` is exactly a 48-byte little-endian VexorLicensePayload and
   `signature` is the 64-byte Ed25519 signature over those 48 payload bytes.

   The guard reads the token from a file next to the executable (default
   "vexor.lic"); see guard_winapi_amd64.c.

   Part of Vexor (a fork of UPX); original UPX notices retained project-wide.
   Vexor additions (C) 2026 Edwin Rizal Pelleng.
 */
#ifndef VEXOR_LICENSE_H
#define VEXOR_LICENSE_H 1

/* license_mode values stored in VexorGuardConfig.license_mode */
#define VEXOR_LICMODE_NONE    0
#define VEXOR_LICMODE_OFFLINE 1
#define VEXOR_LICMODE_ONLINE  2

/* payload magic 'VXLC' (little-endian u32) and version */
#define VEXOR_LIC_MAGIC   0x434C5856u
#define VEXOR_LIC_VERSION 1u

#ifndef __ASSEMBLER__
#include <stdint.h>

/* 48-byte signed payload. All multi-byte fields little-endian. Append-only. */
typedef struct {
    uint32_t magic;        /* VEXOR_LIC_MAGIC                                   */
    uint32_t version;      /* VEXOR_LIC_VERSION                                 */
    uint32_t machine_id;   /* 0 = unbound; else must equal C: volume serial     */
    uint32_t pad0;         /* zero                                              */
    int64_t  issued_unix;  /* informational (when the license was signed)       */
    int64_t  expiry_unix;  /* 0 = perpetual; else reject when now > expiry       */
    uint8_t  reserved[16]; /* zero                                              */
} VexorLicensePayload;      /* sizeof == 48 */

#ifdef __cplusplus
extern "C" {
#endif

/* Ed25519 detached verify (vexor_ed25519.c): 1 = valid, else 0. */
int vexor_ed25519_verify(const uint8_t sig[64], const uint8_t *msg,
                         uint64_t mlen, const uint8_t pk[32]);

/* Parse and verify a ".lic" token. Returns 1 only when: the token is
   well-formed, its signature verifies under `pubkey`, magic/version match, the
   bound machine_id (if non-zero) equals machine_id_now, and (when now_unix > 0
   and expiry_unix != 0) now_unix <= expiry_unix. Pass machine_id_now = 0 to skip
   the machine binding and now_unix = 0 to skip the expiry check. Freestanding;
   no imports, no allocations. */
int vexor_license_check(const uint8_t *lic, uint32_t lic_len,
                        const uint8_t pubkey[32],
                        uint32_t machine_id_now, int64_t now_unix);

#ifdef __cplusplus
}
#endif
#endif /* __ASSEMBLER__ */
#endif /* VEXOR_LICENSE_H */
