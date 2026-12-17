/* vexor_report.c -- report template expansion + URL parsing (freestanding).
   See vexor_report.h. No libc, no imports, no mutable globals.
   Part of Vexor (a fork of UPX); original UPX notices retained project-wide. */
#include "vexor_report.h"

typedef unsigned int u32;

static int streq_n(const char *a, const char *b, u32 n) {
    u32 i;
    for (i = 0; i < n; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}
static u32 slen(const char *s) {
    u32 n = 0;
    while (s[n]) n++;
    return n;
}

int vexor_tpl_expand(const char *tpl, u32 tpl_len, const vexor_kv *kv, int nkv,
                     char *out, u32 cap) {
    u32 i = 0, o = 0;
    if (cap == 0) return -1;
    while (i < tpl_len) {
        if (tpl[i] == '{') {
            /* find the closing brace within the template */
            u32 j = i + 1;
            while (j < tpl_len && tpl[j] != '}' && tpl[j] != '{') j++;
            if (j < tpl_len && tpl[j] == '}') {
                u32 klen = j - (i + 1);
                int k, matched = 0;
                for (k = 0; k < nkv; k++) {
                    if (slen(kv[k].key) == klen &&
                        streq_n(tpl + i + 1, kv[k].key, klen)) {
                        const char *v = kv[k].val;
                        while (*v) {
                            if (o + 1 >= cap) { out[o] = 0; return -1; }
                            out[o++] = *v++;
                        }
                        matched = 1;
                        break;
                    }
                }
                if (matched) { i = j + 1; continue; }
                /* unknown token: copy "{...}" verbatim */
                while (i <= j) {
                    if (o + 1 >= cap) { out[o] = 0; return -1; }
                    out[o++] = tpl[i++];
                }
                continue;
            }
        }
        if (o + 1 >= cap) { out[o] = 0; return -1; }
        out[o++] = tpl[i++];
    }
    out[o] = 0;
    return (int) o;
}

int vexor_url_parse(const char *url, u32 len, vexor_url *u) {
    u32 i = 0, h = 0;
    u->secure = 0;
    u->port = 0;
    u->host[0] = 0;
    u->path[0] = 0;
    if (len >= 8 && streq_n(url, "https://", 8)) { u->secure = 1; i = 8; }
    else if (len >= 7 && streq_n(url, "http://", 7)) { u->secure = 0; i = 7; }
    else return 0;
    /* host (up to ':' '/' or end) */
    while (i < len && url[i] != ':' && url[i] != '/') {
        if (h + 1 >= sizeof u->host) return 0;
        u->host[h++] = url[i++];
    }
    u->host[h] = 0;
    if (h == 0) return 0;
    /* optional :port */
    int port = 0, have_port = 0;
    if (i < len && url[i] == ':') {
        i++;
        while (i < len && url[i] >= '0' && url[i] <= '9') {
            port = port * 10 + (url[i++] - '0');
            have_port = 1;
        }
    }
    u->port = have_port ? port : (u->secure ? 443 : 80);
    /* path (rest); default "/" */
    u32 p = 0;
    if (i >= len || url[i] != '/') { u->path[p++] = '/'; }
    while (i < len) {
        if (p + 1 >= sizeof u->path) return 0;
        u->path[p++] = url[i++];
    }
    u->path[p] = 0;
    return 1;
}
