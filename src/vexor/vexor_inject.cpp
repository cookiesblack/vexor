/* vexor_inject.cpp -- in-place protection injector for Vexor (PE/x64).

   Given an already-packed PE/x64 file (produced by the Vexor/UPX packer), this
   adds a ".vexg" section carrying the position-independent guard blob plus a
   VexorGuardConfig, and redirects the entry point to the guard. At run time the
   guard executes first (integrity / anti-debug / expiry / report / license),
   then tail-jumps to the original entry so the normal UPX unpacking proceeds.

   Design notes (why it is shaped this way):
     * The packed PE is locked to 3 sections with a full header (section table
       ends exactly at SizeOfHeaders). Adding a 4th section header needs room, so
       any section whose raw data sits inside the enlarged header area is moved to
       end-of-file and its PointerToRawData repointed. The trailing overlay and
       other sections are never moved, so offsets the stub may rely on stay put.
     * The guard verifies a CRC-32 of a payload region. Under ASLR the loader
       applies base relocations, which rewrite a few in-memory bytes. To keep the
       check reliable *and* keep ASLR on, the integrity region is the reloc-free
       prefix of the payload section (every relocated RVA is proven to lie outside
       it). The guard reads by image_base + RVA, so a random base is fine.

   This file is part of Vexor, a fork of the UPX executable compressor. All
   original UPX copyright and license notices are retained project-wide; see
   COPYING and LICENSE. Vexor additions (C) 2026 Edwin Rizal Pelleng.
 */
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "vexor_guard.h"
#include "guard_amd64_pe_blob.h"

namespace {

// ---- little-endian helpers (the host is x86-64 LE, as is the PE target) ----
inline uint16_t rd16(const uint8_t *p) { uint16_t v; std::memcpy(&v, p, 2); return v; }
inline uint32_t rd32(const uint8_t *p) { uint32_t v; std::memcpy(&v, p, 4); return v; }
inline uint64_t rd64(const uint8_t *p) { uint64_t v; std::memcpy(&v, p, 8); return v; }
inline void wr16(uint8_t *p, uint16_t v) { std::memcpy(p, &v, 2); }
inline void wr32(uint8_t *p, uint32_t v) { std::memcpy(p, &v, 4); }

inline uint32_t align_up(uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); }

struct Sec { uint32_t vsize, vaddr, rawsize, rawptr, chars; size_t hdr; };

} // namespace

struct VexorInjectOptions {
    uint16_t flags = 0;              // VEXOR_FLAG_* bitmask
    int64_t  expiry_unix = 0;        // 0 = no expiry
    std::string report_url;          // empty = none
    uint8_t  pubkey[32] = {0};       // Ed25519 license public key (0 = unused)
};

/* Returns true on success; on failure returns false and fills *err.
   On success *buf holds the injected PE. */
bool vexor_inject_pe(std::vector<uint8_t> *buf, const VexorInjectOptions &opt,
                     std::string *err) {
    auto fail = [&](const char *m) { if (err) *err = m; return false; };
    std::vector<uint8_t> &d = *buf;
    if (d.size() < 0x200) return fail("file too small");
    if (d[0] != 'M' || d[1] != 'Z') return fail("not MZ");
    uint32_t e = rd32(&d[0x3C]);
    if (e + 24 + 0xF0 > d.size()) return fail("bad e_lfanew");
    if (rd32(&d[e]) != 0x00004550) return fail("no PE signature");

    size_t coff = e + 4;
    size_t optn = e + 24;
    if (rd16(&d[optn]) != 0x020B) return fail("not PE32+ (x64 expected)");

    uint16_t nsec   = rd16(&d[coff + 2]);
    uint16_t sizeopt= rd16(&d[coff + 16]);
    size_t   sectab = optn + sizeopt;
    uint32_t secalign = rd32(&d[optn + 32]);
    uint32_t filealign= rd32(&d[optn + 36]);
    uint32_t sizehdr  = rd32(&d[optn + 60]);
    uint32_t oldentry = rd32(&d[optn + 16]);
    if (nsec == 0 || nsec > 96) return fail("insane section count");
    if (secalign == 0 || filealign == 0) return fail("bad alignment");
    if (sectab + (size_t)nsec * 40 > d.size()) return fail("truncated section table");

    // ---- read section table ------------------------------------------------
    std::vector<Sec> secs(nsec);
    uint32_t img_end = 0;
    int entry_sec = -1;
    for (uint16_t i = 0; i < nsec; i++) {
        size_t o = sectab + (size_t)i * 40;
        Sec &s = secs[i];
        s.hdr = o;
        s.vsize   = rd32(&d[o + 8]);
        s.vaddr   = rd32(&d[o + 12]);
        s.rawsize = rd32(&d[o + 16]);
        s.rawptr  = rd32(&d[o + 20]);
        s.chars   = rd32(&d[o + 36]);
        img_end = std::max(img_end, align_up(s.vaddr + std::max(s.vsize, s.rawsize), secalign));
        if (oldentry >= s.vaddr && oldentry < s.vaddr + std::max(s.vsize, s.rawsize))
            entry_sec = i;
    }
    if (entry_sec < 0) return fail("entry point not inside any section");

    // ---- integrity region = reloc-free prefix of the entry section ---------
    const Sec &ps = secs[entry_sec];
    uint32_t region_rva  = ps.vaddr;
    uint32_t region_size = ps.rawsize; // only file-backed bytes are byte-identical in memory
    if (region_size == 0) return fail("payload section has no raw data");

    // Walk base relocations (data dir 5); trim region to before the first
    // relocated RVA that falls inside it, so the CRC stays valid under ASLR.
    uint32_t reloc_rva = rd32(&d[optn + 112 + 5 * 8]);
    uint32_t reloc_sz  = rd32(&d[optn + 112 + 5 * 8 + 4]);
    auto rva2off = [&](uint32_t r) -> long {
        for (auto &s : secs)
            if (r >= s.vaddr && r < s.vaddr + std::max(s.vsize, s.rawsize))
                return (long)s.rawptr + (long)(r - s.vaddr);
        return -1;
    };
    if (reloc_rva && reloc_sz) {
        long ro = rva2off(reloc_rva);
        if (ro < 0 || (size_t)ro + reloc_sz > d.size()) return fail("bad reloc dir");
        size_t p = ro, end = ro + reloc_sz;
        while (p + 8 <= end) {
            uint32_t page = rd32(&d[p]);
            uint32_t blk  = rd32(&d[p + 4]);
            if (blk < 8 || p + blk > end) break;
            for (uint32_t j = 0; j < (blk - 8) / 2; j++) {
                uint16_t ent = rd16(&d[p + 8 + j * 2]);
                if ((ent >> 12) == 0) continue; // ABSOLUTE padding
                uint32_t tgt = page + (ent & 0xFFF);
                if (tgt >= region_rva && tgt < region_rva + region_size)
                    region_size = tgt - region_rva; // trim to reloc-free prefix
            }
            p += blk;
        }
    }
    if (region_size < 0x1000) return fail("reloc-free region too small; base-pin mode not yet implemented");

    // ---- compute CRC-32 of the region (on-disk == in-memory, base kept) ----
    uint32_t region_crc = vexor_crc32(&d[ps.rawptr], region_size);

    // ---- make room for a 4th section header --------------------------------
    size_t need_end = sectab + (size_t)(nsec + 1) * 40;        // header-table end
    uint32_t new_sizehdr = sizehdr;
    if (need_end > sizehdr) new_sizehdr = align_up((uint32_t)need_end, filealign);
    if (new_sizehdr > img_end) return fail("headers would exceed image");

    // Any section whose raw data intrudes into the (enlarged) header area is
    // moved to end-of-file; its RVA/content are unchanged, only PointerToRawData.
    auto append_aligned = [&](const uint8_t *src, uint32_t n, uint32_t rawsz) -> uint32_t {
        uint32_t at = align_up((uint32_t)d.size(), filealign);
        d.resize(at + rawsz, 0);
        if (src && n) std::memcpy(&d[at], src, n);
        return at;
    };
    for (auto &s : secs) {
        if (s.rawsize > 0 && s.rawptr < new_sizehdr) {
            std::vector<uint8_t> tmp(d.begin() + s.rawptr, d.begin() + s.rawptr + s.rawsize);
            uint32_t at = append_aligned(tmp.data(), s.rawsize, align_up(s.rawsize, filealign));
            s.rawptr = at;
            wr32(&d[s.hdr + 20], s.rawptr);
        } else if (s.rawsize == 0 && s.rawptr < new_sizehdr) {
            s.rawptr = 0;
            wr32(&d[s.hdr + 20], 0);
        }
    }
    // Clear the bytes between the new section-table end and SizeOfHeaders.
    for (size_t i = need_end; i < new_sizehdr && i < d.size(); i++) d[i] = 0;

    // ---- build the .vexg section content -----------------------------------
    uint32_t vexg_vaddr = img_end;
    uint32_t url_len = (uint32_t)opt.report_url.size();
    uint32_t cfg_off = VEXOR_GUARD_CFG_OFFSET;             // 0x600
    uint32_t url_off = cfg_off + (uint32_t)sizeof(VexorGuardConfig);
    uint32_t content_size = url_off + url_len;             // code + cfg + url
    if (vexor_guard_amd64_pe_blob_len > cfg_off) return fail("guard blob >= cfg offset");

    VexorGuardConfig cfg;
    std::memset(&cfg, 0, sizeof cfg);
    cfg.magic            = VEXOR_GUARD_MAGIC;
    cfg.abi_version      = VEXOR_GUARD_ABI_VERSION;
    cfg.flags            = opt.flags;
    cfg.original_oep_rva = oldentry;
    cfg.region_rva       = region_rva;
    cfg.region_size      = region_size;
    cfg.region_crc32     = region_crc;
    cfg.report_url_rva   = url_len ? (vexg_vaddr + url_off) : 0;
    cfg.report_url_len   = url_len;
    std::memcpy(cfg.license_pubkey, opt.pubkey, 32);
    cfg.expiry_unix      = opt.expiry_unix;

    std::vector<uint8_t> content(content_size, 0);
    std::memcpy(&content[0], vexor_guard_amd64_pe_blob, vexor_guard_amd64_pe_blob_len);
    std::memcpy(&content[cfg_off], &cfg, sizeof cfg);
    if (url_len) std::memcpy(&content[url_off], opt.report_url.data(), url_len);

    uint32_t vexg_rawsize = align_up(content_size, filealign);
    uint32_t vexg_rawptr  = append_aligned(content.data(), content_size, vexg_rawsize);

    // ---- write the 4th section header --------------------------------------
    size_t nh = sectab + (size_t)nsec * 40;
    std::memset(&d[nh], 0, 40);
    std::memcpy(&d[nh], ".vexg", 5);
    wr32(&d[nh + 8],  content_size);     // VirtualSize
    wr32(&d[nh + 12], vexg_vaddr);       // VirtualAddress
    wr32(&d[nh + 16], vexg_rawsize);     // SizeOfRawData
    wr32(&d[nh + 20], vexg_rawptr);      // PointerToRawData
    wr32(&d[nh + 36], 0x60000020);       // CODE | EXECUTE | READ

    // ---- patch the headers -------------------------------------------------
    wr16(&d[coff + 2], (uint16_t)(nsec + 1));                // NumberOfSections
    wr32(&d[optn + 16], vexg_vaddr);                         // AddressOfEntryPoint
    wr32(&d[optn + 56], align_up(vexg_vaddr + content_size, secalign)); // SizeOfImage
    wr32(&d[optn + 60], new_sizehdr);                        // SizeOfHeaders
    // DllCharacteristics left as-is: ASLR stays on (region is reloc-free).

    return true;
}

// Expose where the guard put the original entry, for the self-test re-parser.
extern "C" uint32_t vexor_inject_cfg_offset(void) { return VEXOR_GUARD_CFG_OFFSET; }

#ifdef VEXOR_INJECT_MAIN
#include <cstdio>
#include <cstdlib>
static bool readfile(const char *p, std::vector<uint8_t> &v) {
    FILE *f = std::fopen(p, "rb"); if (!f) return false;
    std::fseek(f, 0, SEEK_END); long n = std::ftell(f); std::fseek(f, 0, SEEK_SET);
    v.resize(n > 0 ? n : 0); size_t r = n > 0 ? std::fread(v.data(), 1, n, f) : 0;
    std::fclose(f); return r == v.size();
}
static bool writefile(const char *p, const std::vector<uint8_t> &v) {
    FILE *f = std::fopen(p, "wb"); if (!f) return false;
    size_t w = std::fwrite(v.data(), 1, v.size(), f); std::fclose(f); return w == v.size();
}
static void parsehex(const char *s, uint8_t out[32]) {
    for (int i = 0; i < 32 && s[2*i] && s[2*i+1]; i++) {
        auto hx=[](char c){return c<='9'?c-'0':(c|32)-'a'+10;};
        out[i]=(uint8_t)((hx(s[2*i])<<4)|hx(s[2*i+1]));
    }
}
int main(int argc, char **argv) {
    const char *in = nullptr, *out = nullptr;
    VexorInjectOptions o;
    o.flags = VEXOR_FLAG_INTEGRITY | VEXOR_FLAG_ANTIDEBUG | VEXOR_FLAG_CRASH_ONFAIL;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "-o" && i+1 < argc) out = argv[++i];
        else if (a == "--report-url" && i+1 < argc) { o.report_url = argv[++i]; o.flags |= VEXOR_FLAG_REPORT; }
        else if (a == "--expiry" && i+1 < argc) { o.expiry_unix = std::strtoll(argv[++i],nullptr,10); o.flags |= VEXOR_FLAG_EXPIRY; }
        else if (a == "--pubkey" && i+1 < argc) { parsehex(argv[++i], o.pubkey); o.flags |= VEXOR_FLAG_LICENSE; }
        else if (a == "--no-antidebug") o.flags &= ~(uint16_t)VEXOR_FLAG_ANTIDEBUG;
        else if (a[0] != '-') in = argv[i];
    }
    if (!in || !out) { std::fprintf(stderr, "usage: vexor-inject <packed.exe> -o <out.exe> [--report-url U] [--expiry UNIX] [--pubkey HEX64] [--no-antidebug]\n"); return 2; }
    std::vector<uint8_t> buf;
    if (!readfile(in, buf)) { std::fprintf(stderr, "cannot read %s\n", in); return 1; }
    std::string err;
    if (!vexor_inject_pe(&buf, o, &err)) { std::fprintf(stderr, "inject failed: %s\n", err.c_str()); return 1; }
    if (!writefile(out, buf)) { std::fprintf(stderr, "cannot write %s\n", out); return 1; }
    std::fprintf(stderr, "ok: %s (%zu bytes), flags=0x%02x\n", out, buf.size(), o.flags);
    return 0;
}
#endif
