/* vexor_report.h -- report template expansion + URL parsing (shared).

   Pure, freestanding helpers used by the guard's report stage: substitute
   {placeholder} tokens in a JSON template, and split a URL into its parts for
   WinHTTP. No imports, so they compile into the blob and natively for tests.

   Part of Vexor (a fork of UPX); original UPX notices retained project-wide.
   Vexor additions (C) 2026 Edwin Rizal Pelleng.
 */
#ifndef VEXOR_REPORT_H
#define VEXOR_REPORT_H 1
#include <stdint.h>

typedef struct { const char *key; const char *val; } vexor_kv;

typedef struct {
    int  secure;      /* 1 = https, 0 = http        */
    int  port;        /* resolved port              */
    char host[160];   /* NUL-terminated host        */
    char path[512];   /* NUL-terminated path+query  */
} vexor_url;

#ifdef __cplusplus
extern "C" {
#endif

/* Expand {name} tokens in tpl[0..tpl_len) using the kv table (nkv entries).
   A known key is replaced by its value; an unknown {token} is copied verbatim.
   Writes a NUL-terminated result into out (cap bytes). Returns the length
   written (excluding NUL), or -1 on overflow. */
int vexor_tpl_expand(const char *tpl, uint32_t tpl_len, const vexor_kv *kv,
                     int nkv, char *out, uint32_t cap);

/* Parse http(s)://host[:port]/path into *u. Returns 1 on success, 0 otherwise. */
int vexor_url_parse(const char *url, uint32_t len, vexor_url *u);

#ifdef __cplusplus
}
#endif
#endif /* VEXOR_REPORT_H */
