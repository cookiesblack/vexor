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

/* ROR-13 export/module name hashes (precomputed with the same algorithm used
   below; see gen in the build notes). Module names hashed uppercased. */
#define H_KERNEL32_DLL              0x6E2BCA17U
#define H_USER32_DLL                0x32ADE206U
#define H_LoadLibraryA              0xEC0E4E8EU
#define H_MessageBoxA               0xBC4DA2A8U
#define H_GetStdHandle              0x7487D823U
#define H_WriteFile                 0xE80A791FU
#define H_GetSystemTimeAsFileTime   0x89D7610DU
#define H_ExitProcess               0x73E2D87EU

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

/* --- cached kernel32 resolver ------------------------------------------- */
static u8 *vexor_k32(void) {
    static u8 *k = 0;
    if (!k) k = vexor_module(H_KERNEL32_DLL);
    return k;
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
