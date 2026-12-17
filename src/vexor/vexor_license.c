/* vexor_license.c -- parse + verify a Vexor offline license token.

   Freestanding (no libc, no imports, no string literals, no mutable globals), so
   it compiles both into the injected guard blob and natively for tests. The pure
   logic lives here; obtaining the token bytes, the machine id and the current
   time is the platform layer's job (guard_winapi_amd64.c).

   Part of Vexor (a fork of UPX); original UPX notices retained project-wide.
   Vexor additions (C) 2026 Edwin Rizal Pelleng.
 */
#include "vexor_license.h"

typedef unsigned char      u8;
typedef unsigned int       u32;
typedef unsigned long long u64;

static int b64v(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62; /* '-' for base64url */
    if (c == '/' || c == '_') return 63; /* '_' for base64url */
    return -1;
}

/* Decode base64 (standard or url) from in[0..n) into out (cap bytes). Returns
   the number of bytes written, or -1 on overflow. '=' and whitespace ignored. */
static int b64decode(const u8 *in, u32 n, u8 *out, u32 cap) {
    u32 i, got = 0;
    int buf = 0, bits = 0;
    for (i = 0; i < n; i++) {
        int c = in[i];
        if (c == '=' || c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        int v = b64v(c);
        if (v < 0) return -1;
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (got >= cap) return -1;
            out[got++] = (u8) ((buf >> bits) & 0xFF);
        }
    }
    return (int) got;
}

static u32 rdu32(const u8 *p) {
    return (u32) p[0] | ((u32) p[1] << 8) | ((u32) p[2] << 16) | ((u32) p[3] << 24);
}
static int64_t rdi64(const u8 *p) {
    u64 v = 0;
    int i;
    for (i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return (int64_t) v;
}

int vexor_license_check(const u8 *lic, u32 lic_len, const u8 pubkey[32],
                        u32 machine_id_now, int64_t now_unix) {
    u32 i, dot = 0;
    int found = 0;
    u8 payload[64];
    u8 sig[64];
    int plen, slen;

    if (!lic || lic_len < 4) return 0;
    /* split on the single '.' */
    for (i = 0; i < lic_len; i++) {
        if (lic[i] == '.') { dot = i; found = 1; break; }
    }
    if (!found || dot == 0 || dot + 1 >= lic_len) return 0;

    plen = b64decode(lic, dot, payload, sizeof payload);
    slen = b64decode(lic + dot + 1, lic_len - dot - 1, sig, sizeof sig);
    if (plen != 48 || slen != 64) return 0;

    if (!vexor_ed25519_verify(sig, payload, 48, pubkey)) return 0;

    if (rdu32(payload + 0) != VEXOR_LIC_MAGIC) return 0;
    if (rdu32(payload + 4) != VEXOR_LIC_VERSION) return 0;

    u32 bound = rdu32(payload + 8);
    if (bound != 0 && machine_id_now != 0 && bound != machine_id_now) return 0;

    int64_t expiry = rdi64(payload + 24);
    if (expiry != 0 && now_unix > 0 && now_unix > expiry) return 0;

    return 1;
}
