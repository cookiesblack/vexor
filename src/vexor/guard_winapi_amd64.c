/* guard_winapi_amd64.c -- runtime Win32 access for the Vexor guard (PE/x64),
   with no import table.

   The injected guard must stay a flat, position-independent, relocation-free
   blob, so it cannot import DLLs the normal way and cannot use string literals
   (those would land in .rdata and need absolute relocations). Instead it walks
   the PEB loader list to find module bases and parses each module's export
   directory, matching export names by a ROR-13 hash (so no name strings are
   needed). The few strings it truly needs (a DLL name to load, a dialog title)
   are built on the stack.

   Implemented here: a current-time source (for expiry), a message display
   (MessageBoxA or console WriteFile), and a clean terminate. Network (report)
   and crypto (license) are added in a later stage and will reuse this resolver.

   Part of Vexor (a fork of UPX); original UPX notices retained project-wide.
 */
#include "vexor_guard.h"
#include "vexor_license.h"
#include "vexor_report.h"

/* ROR-13 export/module name hashes (precomputed with the same algorithm used
   below; regenerate with tools: see build-guard-blob.sh notes). Module names
   are hashed uppercased; export names case-sensitive. */
#define H_KERNEL32_DLL              0x6E2BCA17U
#define H_USER32_DLL                0x32ADE206U
#define H_WINHTTP_DLL               0x6DB7628CU
#define H_LoadLibraryA              0xEC0E4E8EU
#define H_MessageBoxA               0xBC4DA2A8U
#define H_GetStdHandle              0x7487D823U
#define H_WriteFile                 0xE80A791FU
#define H_GetSystemTimeAsFileTime   0x89D7610DU
#define H_GetSystemTime             0xA70B95C5U
#define H_ExitProcess               0x73E2D87EU
#define H_CreateFileW               0x7C0017BBU
#define H_ReadFile                  0x10FA6516U
#define H_CloseHandle               0x0FFD97FBU
#define H_GetVolumeInformationW     0x8AB241B6U
#define H_WinHttpOpen               0xD1026DBEU
#define H_WinHttpConnect            0x008AAE8FU
#define H_WinHttpOpenRequest        0x8F34E1C1U
#define H_WinHttpSendRequest        0x98348882U
#define H_WinHttpReceiveResponse    0xDE22845EU
#define H_WinHttpQueryDataAvailable 0xCEEBFF8BU
#define H_WinHttpReadData           0xB24F660FU
#define H_WinHttpQueryHeaders       0x4F8B3B75U
#define H_WinHttpCloseHandle        0x0B47C201U

typedef unsigned long long u64;
typedef unsigned int       u32;
typedef unsigned short     u16;
typedef unsigned char      u8;

static inline u32 ror13(u32 x) { return (x >> 13) | (x << 19); }

/* Read the PEB (x64: TEB at gs, PEB pointer at gs:[0x60]). */
static u8 *vexor_peb(void) {
    u64 p = 0;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(p));
    return (u8 *) p;
}

/* Walk PEB->Ldr InMemoryOrderModuleList; return the base of the module whose
   BaseDllName hashes (uppercased) to want, or 0. */
static u8 *vexor_module(u32 want) {
    u8 *peb = vexor_peb();
    if (!peb) return 0;
    u8 *ldr = *(u8 **) (peb + 0x18);
    if (!ldr) return 0;
    u8 *head = ldr + 0x20;                 /* InMemoryOrderModuleList (LIST_ENTRY) */
    u8 *cur = *(u8 **) head;
    for (int guard = 0; cur && cur != head && guard < 256; guard++) {
        u8 *base = *(u8 **) (cur + 0x20);  /* LDR_DATA_TABLE_ENTRY.DllBase       */
        u16 len  = *(u16 *) (cur + 0x48);  /* BaseDllName.Length (bytes)         */
        u16 *buf = *(u16 **) (cur + 0x50); /* BaseDllName.Buffer (wchar*)        */
        if (base && buf && len) {
            u32 x = 0;
            for (u32 i = 0; i < (u32) (len / 2); i++) {
                u32 c = buf[i] & 0xFF;
                if (c >= 'a' && c <= 'z') c -= 0x20;
                x = ror13(x) + c;
            }
            if (x == want) return base;
        }
        cur = *(u8 **) cur;                 /* Flink */
    }
    return 0;
}

/* Resolve an export of module base by ROR-13 name hash (no forwarder support). */
static void *vexor_proc(u8 *base, u32 want) {
    if (!base) return 0;
    u32 e_lfanew = *(u32 *) (base + 0x3C);
    u8 *nt = base + e_lfanew;
    u32 exp_rva = *(u32 *) (nt + 0x88);    /* data dir[0] (export) RVA, PE32+    */
    if (!exp_rva) return 0;
    u8 *exp = base + exp_rva;
    u32 n      = *(u32 *) (exp + 0x18);    /* NumberOfNames        */
    u32 funcs  = *(u32 *) (exp + 0x1C);    /* AddressOfFunctions   */
    u32 names  = *(u32 *) (exp + 0x20);    /* AddressOfNames       */
    u32 ords   = *(u32 *) (exp + 0x24);    /* AddressOfNameOrdinals*/
    for (u32 i = 0; i < n; i++) {
        u32 nrva = *(u32 *) (base + names + i * 4);
        const u8 *nm = base + nrva;
        u32 x = 0;
        for (const u8 *s = nm; *s; s++) x = ror13(x) + *s;
        if (x == want) {
            u16 ord = *(u16 *) (base + ords + i * 2);
            u32 frva = *(u32 *) (base + funcs + ord * 4);
            return base + frva;
        }
    }
    return 0;
}

/* --- kernel32 resolver --------------------------------------------------- *
 * No caching: a static cache would be a writable global, which cannot live in
 * the non-writable, position-independent guard blob. Re-walking the loader list
 * is cheap and keeps the blob free of .bss/.data. */
static u8 *vexor_k32(void) {
    return vexor_module(H_KERNEL32_DLL);
}

typedef void *(__attribute__((ms_abi)) *fnLoadLibraryA)(const char *);
typedef int   (__attribute__((ms_abi)) *fnMessageBoxA)(void *, const char *, const char *, unsigned);
typedef void *(__attribute__((ms_abi)) *fnGetStdHandle)(unsigned);
typedef int   (__attribute__((ms_abi)) *fnWriteFile)(void *, const void *, unsigned, unsigned *, void *);
typedef void  (__attribute__((ms_abi)) *fnGetSysTime)(void *);
typedef void  (__attribute__((ms_abi)) *fnExitProcess)(unsigned);

/* --- current time (for expiry) ------------------------------------------ */
int64_t vexor_now_unix(void) {
    fnGetSysTime GetSystemTimeAsFileTime =
        (fnGetSysTime) vexor_proc(vexor_k32(), H_GetSystemTimeAsFileTime);
    if (!GetSystemTimeAsFileTime) return 0;
    union { u64 q; u32 d[2]; } ft; ft.q = 0;
    GetSystemTimeAsFileTime(&ft);
    /* FILETIME: 100ns ticks since 1601-01-01; 116444736000000000 to 1970. */
    if (ft.q < 116444736000000000ULL) return 0;
    return (int64_t) ((ft.q - 116444736000000000ULL) / 10000000ULL);
}

/* --- message display ----------------------------------------------------- */
void vexor_show_message(const uint8_t *image_base, const VexorGuardConfig *cfg,
                        uint32_t rva, uint32_t len, int is_error) {
    if (!rva || !len || cfg->message_mode == VEXOR_MSG_NONE) return;
    const char *msg = (const char *) (image_base + rva); /* NUL-terminated by injector */

    if (cfg->message_mode == VEXOR_MSG_MESSAGEBOX) {
        u8 *u32mod = vexor_module(H_USER32_DLL);
        if (!u32mod) {
            /* user32 not loaded yet (e.g. console app): load it by name. */
            char dll[11]; const char *s = "user32.dll"; /* copied to stack below */
            for (int i = 0; i < 11; i++) dll[i] = s[i];
            fnLoadLibraryA LoadLibraryA =
                (fnLoadLibraryA) vexor_proc(vexor_k32(), H_LoadLibraryA);
            if (LoadLibraryA) u32mod = (u8 *) LoadLibraryA(dll);
        }
        fnMessageBoxA MessageBoxA = (fnMessageBoxA) vexor_proc(u32mod, H_MessageBoxA);
        if (MessageBoxA) {
            char title[6]; const char *t = "Vexor";
            for (int i = 0; i < 6; i++) title[i] = t[i];
            /* MB_ICONERROR 0x10 | MB_OK ; welcome uses MB_ICONINFORMATION 0x40 */
            MessageBoxA(0, msg, title, is_error ? 0x10u : 0x40u);
            return;
        }
        /* fall through to console if MessageBox couldn't be resolved */
    }

    /* console (and MessageBox fallback): WriteFile to the std handle. */
    fnGetStdHandle GetStdHandle = (fnGetStdHandle) vexor_proc(vexor_k32(), H_GetStdHandle);
    fnWriteFile    WriteFile    = (fnWriteFile) vexor_proc(vexor_k32(), H_WriteFile);
    if (GetStdHandle && WriteFile) {
        void *h = GetStdHandle(is_error ? (unsigned) -12 : (unsigned) -11); /* STD_ERROR/OUTPUT */
        unsigned wrote = 0;
        WriteFile(h, msg, len, &wrote, 0);
        char nl = '\n'; WriteFile(h, &nl, 1, &wrote, 0);
    }
}

/* --- clean terminate ----------------------------------------------------- */
void vexor_terminate(void) {
    fnExitProcess ExitProcess = (fnExitProcess) vexor_proc(vexor_k32(), H_ExitProcess);
    if (ExitProcess) ExitProcess(0xDEAD);
    for (;;) __builtin_trap();
}

/* ======================================================================== *
 *  stage 1b (report) + stage 3 (license): runtime values + WinHTTP          *
 * ======================================================================== */

typedef void (__attribute__((ms_abi)) *fnGetSystemTime)(void *);
typedef void *(__attribute__((ms_abi)) *fnCreateFileW)(const u16 *, u32, u32, void *, u32, u32, void *);
typedef int   (__attribute__((ms_abi)) *fnReadFile)(void *, void *, u32, u32 *, void *);
typedef int   (__attribute__((ms_abi)) *fnCloseHandle)(void *);
typedef int   (__attribute__((ms_abi)) *fnGetVolInfoW)(const u16 *, u16 *, u32, u32 *, u32 *, u32 *, u16 *, u32);
typedef void *(__attribute__((ms_abi)) *fnWhOpen)(const u16 *, u32, const u16 *, const u16 *, u32);
typedef void *(__attribute__((ms_abi)) *fnWhConnect)(void *, const u16 *, u16, u32);
typedef void *(__attribute__((ms_abi)) *fnWhOpenReq)(void *, const u16 *, const u16 *, const u16 *, const u16 *, const void *, u32);
typedef int   (__attribute__((ms_abi)) *fnWhSend)(void *, const u16 *, u32, void *, u32, u32, u64);
typedef int   (__attribute__((ms_abi)) *fnWhRecv)(void *, void *);
typedef int   (__attribute__((ms_abi)) *fnWhQueryHdr)(void *, u32, const u16 *, void *, u32 *, u32 *);
typedef int   (__attribute__((ms_abi)) *fnWhQueryData)(void *, u32 *);
typedef int   (__attribute__((ms_abi)) *fnWhRead)(void *, void *, u32, u32 *);
typedef int   (__attribute__((ms_abi)) *fnWhClose)(void *);

/* small freestanding string helpers (no libc) */
static u32 a2w(const char *a, u32 n, u16 *w, u32 cap) { /* ascii -> utf16, returns wchars */
    u32 i = 0;
    for (; i < n && i + 1 < cap; i++) w[i] = (u16) (unsigned char) a[i];
    w[i] = 0;
    return i;
}
static u32 astrlen(const char *s) { u32 n = 0; while (s[n]) n++; return n; }
static int u2dec(u32 v, char *o) {
    char t[12]; int n = 0, i;
    if (!v) { o[0] = '0'; o[1] = 0; return 1; }
    while (v) { t[n++] = (char) ('0' + v % 10); v /= 10; }
    for (i = 0; i < n; i++) o[i] = t[n - 1 - i];
    o[n] = 0;
    return n;
}
static void u2hex8(u32 v, char *o) {
    static const char hx[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 8; i++) o[i] = hx[(v >> ((7 - i) * 4)) & 0xF];
    o[8] = 0;
}
static void pad2(u32 v, char *o) {
    o[0] = (char) ('0' + (v / 10) % 10);
    o[1] = (char) ('0' + v % 10);
}

/* PEB->ProcessParameters->ImagePathName (UNICODE_STRING). Returns Buffer and
   sets *wlen to its length in wchars (0 on failure). x64 offsets:
   PEB+0x20 ProcessParameters; params+0x60 Length(u16), +0x68 Buffer. */
static const u16 *vexor_image_path(u32 *wlen) {
    u8 *peb = vexor_peb();
    *wlen = 0;
    if (!peb) return 0;
    u8 *pp = *(u8 **) (peb + 0x20);
    if (!pp) return 0;
    u16 blen = *(u16 *) (pp + 0x60);           /* ImagePathName.Length (bytes) */
    const u16 *buf = *(const u16 **) (pp + 0x68);
    if (!buf) return 0;
    *wlen = blen / 2;
    return buf;
}

/* C: volume serial number as the machine id (0 if unavailable). */
uint32_t vexor_machine_id(void) {
    fnGetVolInfoW GetVolumeInformationW =
        (fnGetVolInfoW) vexor_proc(vexor_k32(), H_GetVolumeInformationW);
    if (!GetVolumeInformationW) return 0;
    u16 root[4]; root[0] = 'C'; root[1] = ':'; root[2] = '\\'; root[3] = 0;
    u32 serial = 0;
    if (!GetVolumeInformationW(root, 0, 0, &serial, 0, 0, 0, 0)) return 0;
    return serial;
}

/* {app_name}: basename of the image path, ASCII, into o (cap bytes). */
static void vexor_app_name(char *o, u32 cap) {
    u32 wlen = 0, i, start = 0, j = 0;
    const u16 *p = vexor_image_path(&wlen);
    o[0] = 0;
    if (!p || !wlen) return;
    for (i = 0; i < wlen; i++) if (p[i] == '\\' || p[i] == '/') start = i + 1;
    for (i = start; i < wlen && j + 1 < cap; i++) o[j++] = (char) (p[i] & 0xFF);
    o[j] = 0;
}

/* {os_version}: "major.minor.build" from the PEB. x64 offsets 0x118/0x11C/0x120. */
static void vexor_os_version(char *o, u32 cap) {
    u8 *peb = vexor_peb();
    o[0] = 0;
    if (!peb || cap < 8) return;
    u32 maj = *(u32 *) (peb + 0x118);
    u32 min = *(u32 *) (peb + 0x11C);
    u32 bld = *(u16 *) (peb + 0x120);
    char *q = o;
    q += u2dec(maj, q); *q++ = '.';
    q += u2dec(min, q); *q++ = '.';
    q += u2dec(bld, q); *q = 0;
}

/* {timestamp_iso8601}: "YYYY-MM-DDTHH:MM:SSZ" (UTC) via GetSystemTime. */
static void vexor_timestamp_iso(char *o) {
    fnGetSystemTime GetSystemTime = (fnGetSystemTime) vexor_proc(vexor_k32(), H_GetSystemTime);
    o[0] = 0;
    if (!GetSystemTime) return;
    u16 st[8]; /* SYSTEMTIME: year,month,dow,day,hour,min,sec,ms */
    GetSystemTime(st);
    u32 y = st[0];
    o[0] = (char) ('0' + (y / 1000) % 10);
    o[1] = (char) ('0' + (y / 100) % 10);
    o[2] = (char) ('0' + (y / 10) % 10);
    o[3] = (char) ('0' + y % 10);
    o[4] = '-'; pad2(st[1], o + 5);
    o[7] = '-'; pad2(st[3], o + 8);
    o[10] = 'T'; pad2(st[4], o + 11);
    o[13] = ':'; pad2(st[5], o + 14);
    o[16] = ':'; pad2(st[6], o + 17);
    o[19] = 'Z'; o[20] = 0;
}

/* read up to cap bytes of a file by wide path; returns bytes read or -1. */
static int vexor_read_file_w(const u16 *path, u8 *out, u32 cap) {
    fnCreateFileW CreateFileW = (fnCreateFileW) vexor_proc(vexor_k32(), H_CreateFileW);
    fnReadFile    ReadFile    = (fnReadFile) vexor_proc(vexor_k32(), H_ReadFile);
    fnCloseHandle CloseHandle = (fnCloseHandle) vexor_proc(vexor_k32(), H_CloseHandle);
    if (!CreateFileW || !ReadFile || !CloseHandle) return -1;
    void *inval = (void *) (long long) -1;
    /* GENERIC_READ 0x80000000, FILE_SHARE_READ 1, OPEN_EXISTING 3 */
    void *h = CreateFileW(path, 0x80000000u, 1, 0, 3, 0x80, 0);
    if (h == inval || !h) return -1;
    u32 got = 0;
    int r = ReadFile(h, out, cap, &got, 0);
    CloseHandle(h);
    if (!r) return -1;
    return (int) got;
}

/* POST body to an http(s) URL. Returns 1 if the request completed; fills
   *status and up to *resplen (<= respcap) response bytes. Best effort. */
static int vexor_http_post(const char *url, u32 urllen, const u8 *body, u32 bodylen,
                           u32 *status, u8 *resp, u32 respcap, u32 *resplen) {
    vexor_url u;
    if (status) *status = 0;
    if (resplen) *resplen = 0;
    if (!vexor_url_parse(url, urllen, &u)) return 0;

    fnLoadLibraryA LoadLibraryA = (fnLoadLibraryA) vexor_proc(vexor_k32(), H_LoadLibraryA);
    u8 *wh = vexor_module(H_WINHTTP_DLL);
    if (!wh && LoadLibraryA) {
        char name[12]; const char *s = "winhttp.dll";
        int i; for (i = 0; i < 12; i++) name[i] = s[i];
        wh = (u8 *) LoadLibraryA(name);
    }
    if (!wh) return 0;

    fnWhOpen      WhOpen   = (fnWhOpen) vexor_proc(wh, H_WinHttpOpen);
    fnWhConnect   WhConn   = (fnWhConnect) vexor_proc(wh, H_WinHttpConnect);
    fnWhOpenReq   WhOpenR  = (fnWhOpenReq) vexor_proc(wh, H_WinHttpOpenRequest);
    fnWhSend      WhSend   = (fnWhSend) vexor_proc(wh, H_WinHttpSendRequest);
    fnWhRecv      WhRecv   = (fnWhRecv) vexor_proc(wh, H_WinHttpReceiveResponse);
    fnWhQueryHdr  WhQHdr   = (fnWhQueryHdr) vexor_proc(wh, H_WinHttpQueryHeaders);
    fnWhQueryData WhQData  = (fnWhQueryData) vexor_proc(wh, H_WinHttpQueryDataAvailable);
    fnWhRead      WhRead   = (fnWhRead) vexor_proc(wh, H_WinHttpReadData);
    fnWhClose     WhClose  = (fnWhClose) vexor_proc(wh, H_WinHttpCloseHandle);
    if (!WhOpen || !WhConn || !WhOpenR || !WhSend || !WhRecv || !WhClose) return 0;

    u16 agent[6]; { const char a[] = "Vexor"; a2w(a, 5, agent, 6); }
    u16 verb[5];  { const char a[] = "POST";  a2w(a, 4, verb, 5); }
    u16 whost[160]; a2w(u.host, astrlen(u.host), whost, 160);
    u16 wpath[512]; a2w(u.path, astrlen(u.path), wpath, 512);
    u16 whdr[48]; { const char a[] = "Content-Type: application/json\r\n";
                    a2w(a, (u32) sizeof(a) - 1, whdr, 48); }

    void *hs = WhOpen(agent, 0 /*DEFAULT_PROXY*/, 0, 0, 0);
    if (!hs) return 0;
    void *hc = WhConn(hs, whost, (u16) u.port, 0);
    if (!hc) { WhClose(hs); return 0; }
    u32 flags = u.secure ? 0x00800000u /*WINHTTP_FLAG_SECURE*/ : 0;
    void *hr = WhOpenR(hc, verb, wpath, 0, 0, 0, flags);
    if (!hr) { WhClose(hc); WhClose(hs); return 0; }

    int ok = WhSend(hr, whdr, 0xFFFFFFFFu, (void *) body, bodylen, bodylen, 0);
    if (ok) ok = WhRecv(hr, 0);
    if (ok) {
        if (status && WhQHdr) {
            u32 code = 0, sz = 4;
            /* WINHTTP_QUERY_STATUS_CODE 19 | WINHTTP_QUERY_FLAG_NUMBER 0x20000000 */
            if (WhQHdr(hr, 19u | 0x20000000u, 0, &code, &sz, 0)) *status = code;
        }
        if (resp && respcap && WhQData && WhRead) {
            u32 total = 0, avail = 0;
            while (WhQData(hr, &avail) && avail) {
                u32 want = avail;
                if (total + want > respcap) want = respcap - total;
                if (!want) break;
                u32 rd = 0;
                if (!WhRead(hr, resp + total, want, &rd) || !rd) break;
                total += rd;
                if (total >= respcap) break;
            }
            if (resplen) *resplen = total;
        }
    }
    WhClose(hr); WhClose(hc); WhClose(hs);
    return ok ? 1 : 0;
}

/* stage 1b: build the report body from cfg->report_tpl and POST it. */
void vexor_report_send(const uint8_t *image_base, const VexorGuardConfig *cfg,
                       const char *event, const char *reason) {
    if (!cfg->report_url_rva || !cfg->report_url_len) return;
    const char *url = (const char *) (image_base + cfg->report_url_rva);

    char app[260]; vexor_app_name(app, sizeof app);
    char osv[32];  vexor_os_version(osv, sizeof osv);
    char ts[24];   vexor_timestamp_iso(ts);
    char mid[9];   u2hex8(vexor_machine_id(), mid);

    vexor_kv kv[7];
    kv[0].key = "event";             kv[0].val = event ? event : "";
    kv[1].key = "reason";            kv[1].val = reason ? reason : "";
    kv[2].key = "app_name";          kv[2].val = app;
    kv[3].key = "app_version";       kv[3].val = "";  /* not resolvable sans import */
    kv[4].key = "machine_id";        kv[4].val = mid;
    kv[5].key = "os_version";        kv[5].val = osv;
    kv[6].key = "timestamp_iso8601"; kv[6].val = ts;

    char body[2048];
    int n;
    if (cfg->report_tpl_rva && cfg->report_tpl_len) {
        const char *tpl = (const char *) (image_base + cfg->report_tpl_rva);
        n = vexor_tpl_expand(tpl, cfg->report_tpl_len, kv, 7, body, sizeof body);
    } else {
        /* no template: send a minimal default object */
        const char *d = "{\"event\":\"";
        int o = 0; while (d[o]) { body[o] = d[o]; o++; }
        const char *e = event ? event : "";
        while (*e && o < (int) sizeof body - 4) body[o++] = *e++;
        body[o++] = '"'; body[o++] = '}'; body[o] = 0;
        n = o;
    }
    if (n <= 0) return;
    vexor_http_post(url, cfg->report_url_len, (const u8 *) body, (u32) n, 0, 0, 0, 0);
}

/* offline: read vexor.lic next to the exe and verify it. */
static int vexor_license_offline(const VexorGuardConfig *cfg) {
    u32 wlen = 0, i, cut = 0, j = 0;
    const u16 *ip = vexor_image_path(&wlen);
    if (!ip || !wlen) return 0;
    for (i = 0; i < wlen; i++) if (ip[i] == '\\' || ip[i] == '/') cut = i + 1;
    u16 path[560];
    for (i = 0; i < cut && j < 540; i++) path[j++] = ip[i];
    { const char *fn = "vexor.lic"; int k = 0; while (fn[k] && j < 558) path[j++] = (u16) fn[k++]; }
    path[j] = 0;

    u8 lic[1024];
    int got = vexor_read_file_w(path, lic, sizeof lic);
    if (got <= 0) return 0;
    return vexor_license_check(lic, (u32) got, cfg->license_pubkey,
                               vexor_machine_id(), vexor_now_unix());
}

/* online: POST {machine_id} to license_url. Tri-state result so the dispatcher
   can tell "server said no" (never excused) from "couldn't reach the server"
   (subject to license_fail_policy):
       1  = reached, HTTP 200, response contains "valid":true
       0  = reached, but denied (any other HTTP response)
      -1  = unreachable (could not send/receive at all)                        */
static int vexor_contains(const u8 *h, u32 hn, const char *n) {
    u32 nn = astrlen(n), i, k;
    if (nn == 0 || hn < nn) return 0;
    for (i = 0; i + nn <= hn; i++) {
        for (k = 0; k < nn; k++) if (h[i + k] != (u8) n[k]) break;
        if (k == nn) return 1;
    }
    return 0;
}
static int vexor_license_online(const uint8_t *image_base, const VexorGuardConfig *cfg) {
    if (!cfg->license_url_rva || !cfg->license_url_len) return -1;
    const char *url = (const char *) (image_base + cfg->license_url_rva);
    char mid[9]; u2hex8(vexor_machine_id(), mid);
    char app[260]; vexor_app_name(app, sizeof app);
    /* {"machine_id":"........","app":"...","event":"license_check"} */
    char body[512]; int o = 0;
    const char *a = "{\"machine_id\":\""; while (*a) body[o++] = *a++;
    { int k = 0; while (mid[k]) body[o++] = mid[k++]; }
    a = "\",\"app\":\""; while (*a) body[o++] = *a++;
    { int k = 0; while (app[k] && o < (int) sizeof body - 40) body[o++] = app[k++]; }
    a = "\",\"event\":\"license_check\"}"; while (*a) body[o++] = *a++;
    body[o] = 0;

    u32 status = 0, rlen = 0;
    u8 resp[1024];
    if (!vexor_http_post(url, cfg->license_url_len, (const u8 *) body, (u32) o,
                         &status, resp, sizeof resp, &rlen))
        return -1;                       /* no HTTP response => unreachable     */
    if (status == 200 && vexor_contains(resp, rlen, "\"valid\":true")) return 1;
    return 0;                            /* server answered but did not approve */
}

/* --- grace-period state ("<exe path>.vxs"): remember when the online check
   last succeeded, so GRACE can keep running for N days while the server is
   unreachable. Unsigned timestamp (best effort); a wrong/missing/failed state
   simply yields no grace, which denies -- the safe direction. */
typedef int (__attribute__((ms_abi)) *fnWriteFileT)(void *, const void *, u32, u32 *, void *);
#define VEXOR_STAT_MAGIC 0x54535856u /* 'VXST' */
static u32 vexor_state_path(const u16 *ip, u32 wlen, u16 *path, u32 cap) {
    u32 i, j = 0;
    if (!ip || !wlen) return 0;
    for (i = 0; i < wlen && j < cap - 6; i++) path[j++] = ip[i];
    { const char *s = ".vxs"; int k = 0; while (s[k] && j < cap - 1) path[j++] = (u16) s[k++]; }
    path[j] = 0;
    return j;
}
static int64_t vexor_state_read_last_ok(void) {
    u32 wlen = 0;
    const u16 *ip = vexor_image_path(&wlen);
    if (!ip || !wlen) return 0;
    u16 path[568];
    if (!vexor_state_path(ip, wlen, path, 568)) return 0;
    u8 buf[16];
    if (vexor_read_file_w(path, buf, sizeof buf) < 16) return 0;
    u32 magic = (u32) buf[0] | ((u32) buf[1] << 8) | ((u32) buf[2] << 16) | ((u32) buf[3] << 24);
    if (magic != VEXOR_STAT_MAGIC) return 0;
    int64_t t = 0; int i;
    for (i = 0; i < 8; i++) t |= (int64_t) buf[8 + i] << (8 * i);
    return t;
}
static void vexor_state_write_now(int64_t now) {
    if (now <= 0) return;
    u32 wlen = 0;
    const u16 *ip = vexor_image_path(&wlen);
    if (!ip || !wlen) return;
    u16 path[568];
    if (!vexor_state_path(ip, wlen, path, 568)) return;
    fnCreateFileW CreateFileW = (fnCreateFileW) vexor_proc(vexor_k32(), H_CreateFileW);
    fnWriteFileT  WriteFile   = (fnWriteFileT) vexor_proc(vexor_k32(), H_WriteFile);
    fnCloseHandle CloseHandle = (fnCloseHandle) vexor_proc(vexor_k32(), H_CloseHandle);
    if (!CreateFileW || !WriteFile || !CloseHandle) return;
    u8 buf[16]; int i;
    buf[0] = VEXOR_STAT_MAGIC & 0xFF; buf[1] = (VEXOR_STAT_MAGIC >> 8) & 0xFF;
    buf[2] = (VEXOR_STAT_MAGIC >> 16) & 0xFF; buf[3] = (VEXOR_STAT_MAGIC >> 24) & 0xFF;
    buf[4] = 1; buf[5] = 0; buf[6] = 0; buf[7] = 0;         /* version 1 */
    for (i = 0; i < 8; i++) buf[8 + i] = (u8) ((now >> (8 * i)) & 0xFF);
    /* GENERIC_WRITE 0x40000000, CREATE_ALWAYS 2, FILE_ATTRIBUTE_NORMAL 0x80 */
    void *h = CreateFileW(path, 0x40000000u, 0, 0, 2, 0x80, 0);
    if (h && h != (void *) (long long) -1) {
        u32 wrote = 0; WriteFile(h, buf, 16, &wrote, 0); CloseHandle(h);
    }
}

int vexor_license_ok(const uint8_t *image_base, const VexorGuardConfig *cfg) {
    if (cfg->license_mode == VEXOR_LICMODE_OFFLINE) return vexor_license_offline(cfg);
    if (cfg->license_mode == VEXOR_LICMODE_ONLINE) {
        int r = vexor_license_online(image_base, cfg);
        if (r == 1) { vexor_state_write_now(vexor_now_unix()); return 1; }
        if (r == 0) return 0;            /* server reached and denied -> stop   */
        /* r == -1: unreachable -> apply policy */
        if (cfg->license_fail_policy == VEXOR_LIC_FAIL_OPEN) return 1;
        if (cfg->license_fail_policy == VEXOR_LIC_FAIL_GRACE) {
            int64_t last = vexor_state_read_last_ok();
            int64_t now  = vexor_now_unix();
            int64_t win  = (int64_t) cfg->license_grace_days * 86400;
            if (last > 0 && now > 0 && now >= last && (now - last) <= win) return 1;
            return 0;
        }
        return 0;                        /* FAIL_CLOSED (default) */
    }
    return 1; /* no mode selected: don't block */
}
