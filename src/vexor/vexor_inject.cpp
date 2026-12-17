/* vexor_inject.cpp -- in-place protection injector for Vexor (PE/x64).

   Given an already-packed PE/x64 file (produced by the Vexor/UPX packer), this
   adds a ".vexg" section carrying the position-independent guard blob plus a
   VexorGuardConfig and its string table, and redirects the entry point to the
   guard. At run time the guard executes first (integrity / anti-debug / expiry,
   with custom messages; report and license are added later), then tail-jumps to
   the original entry so the normal UPX unpacking proceeds.

   Configuration comes from a JSON file (see docs/VEXOR_INJECT_CONFIG.md and
   vexor.sample.json). CLI flags override individual fields.

   Design notes (unchanged from the first cut):
     * The packed PE is locked to 3 sections with a full header; adding a 4th
       section header moves only the sections whose raw data intrudes into the
       enlarged header area to end-of-file (overlay and others stay put).
     * The integrity region is the reloc-free prefix of the payload section, so
       the CRC stays valid while ASLR remains enabled.

   This file is part of Vexor, a fork of the UPX executable compressor. All
   original UPX copyright and license notices are retained project-wide; see
   COPYING and LICENSE. Vexor additions (C) 2026 Edwin Rizal Pelleng.
 */
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include "vexor_guard.h"
#include "vexor_license.h"
#include "guard_amd64_pe_blob.h"

namespace {

inline uint16_t rd16(const uint8_t *p) { uint16_t v; std::memcpy(&v, p, 2); return v; }
inline uint32_t rd32(const uint8_t *p) { uint32_t v; std::memcpy(&v, p, 4); return v; }
inline void wr16(uint8_t *p, uint16_t v) { std::memcpy(p, &v, 2); }
inline void wr32(uint8_t *p, uint32_t v) { std::memcpy(p, &v, 4); }
inline uint32_t align_up(uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); }

struct Sec { uint32_t vsize, vaddr, rawsize, rawptr, chars; size_t hdr; };

} // namespace

struct VexorInjectOptions {
    uint16_t flags = 0;              // VEXOR_FLAG_* bitmask
    uint32_t message_mode = VEXOR_MSG_NONE;
    int64_t  expiry_unix = 0;        // 0 = use default_expired below
    int64_t  default_expired_secs = 30LL * 24 * 3600; // used when expiry unset
    bool     expiry_explicit = false;
    std::string report_url, license_url, report_template;
    std::string welcome_msg, tamper_msg, debugger_msg, expired_msg;
    uint8_t  pubkey[32] = {0};
    bool     have_pubkey = false;
    uint32_t license_mode = VEXOR_LICMODE_NONE; // offline / online / none
    uint32_t license_fail_policy = VEXOR_LIC_FAIL_CLOSED; // online: server unreachable
    uint32_t license_grace_days = 0; // grace window (policy == grace)
};

/* Returns true on success; on failure returns false and fills *err. */
bool vexor_inject_pe(std::vector<uint8_t> *buf, const VexorInjectOptions &opt,
                     std::string *err) {
    auto fail = [&](const char *m) { if (err) *err = m; return false; };
    std::vector<uint8_t> &d = *buf;
    if (d.size() < 0x200) return fail("file too small");
    if (d[0] != 'M' || d[1] != 'Z') return fail("not MZ");
    uint32_t e = rd32(&d[0x3C]);
    if (e + 24 + 0xF0 > d.size()) return fail("bad e_lfanew");
    if (rd32(&d[e]) != 0x00004550) return fail("no PE signature");
    size_t coff = e + 4, optn = e + 24;
    if (rd16(&d[optn]) != 0x020B) return fail("not PE32+ (x64 expected)");

    uint16_t nsec    = rd16(&d[coff + 2]);
    uint16_t sizeopt = rd16(&d[coff + 16]);
    size_t   sectab  = optn + sizeopt;
    uint32_t secalign = rd32(&d[optn + 32]);
    uint32_t filealign= rd32(&d[optn + 36]);
    uint32_t sizehdr  = rd32(&d[optn + 60]);
    uint32_t oldentry = rd32(&d[optn + 16]);
    if (nsec == 0 || nsec > 96) return fail("insane section count");
    if (secalign == 0 || filealign == 0) return fail("bad alignment");
    if (sectab + (size_t)nsec * 40 > d.size()) return fail("truncated section table");

    std::vector<Sec> secs(nsec);
    uint32_t img_end = 0;
    int entry_sec = -1;
    for (uint16_t i = 0; i < nsec; i++) {
        size_t o = sectab + (size_t)i * 40;
        Sec &s = secs[i]; s.hdr = o;
        s.vsize = rd32(&d[o+8]); s.vaddr = rd32(&d[o+12]);
        s.rawsize = rd32(&d[o+16]); s.rawptr = rd32(&d[o+20]); s.chars = rd32(&d[o+36]);
        img_end = std::max(img_end, align_up(s.vaddr + std::max(s.vsize, s.rawsize), secalign));
        if (oldentry >= s.vaddr && oldentry < s.vaddr + std::max(s.vsize, s.rawsize))
            entry_sec = i;
    }
    if (entry_sec < 0) return fail("entry point not inside any section");

    // integrity region = reloc-free prefix of the entry section
    const Sec &ps = secs[entry_sec];
    uint32_t region_rva = ps.vaddr, region_size = ps.rawsize;
    if (region_size == 0) return fail("payload section has no raw data");
    uint32_t reloc_rva = rd32(&d[optn + 112 + 5*8]);
    uint32_t reloc_sz  = rd32(&d[optn + 112 + 5*8 + 4]);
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
            uint32_t page = rd32(&d[p]), blk = rd32(&d[p + 4]);
            if (blk < 8 || p + blk > end) break;
            for (uint32_t j = 0; j < (blk - 8) / 2; j++) {
                uint16_t ent = rd16(&d[p + 8 + j*2]);
                if ((ent >> 12) == 0) continue;
                uint32_t tgt = page + (ent & 0xFFF);
                if (tgt >= region_rva && tgt < region_rva + region_size)
                    region_size = tgt - region_rva;
            }
            p += blk;
        }
    }
    if (region_size < 0x1000) return fail("reloc-free region too small; base-pin mode not yet implemented");
    uint32_t region_crc = vexor_crc32(&d[ps.rawptr], region_size);

    // --- make room for a 4th section header ---------------------------------
    size_t need_end = sectab + (size_t)(nsec + 1) * 40;
    uint32_t new_sizehdr = sizehdr;
    if (need_end > sizehdr) new_sizehdr = align_up((uint32_t)need_end, filealign);
    if (new_sizehdr > img_end) return fail("headers would exceed image");
    auto append_aligned = [&](const uint8_t *src, uint32_t n, uint32_t rawsz) -> uint32_t {
        uint32_t at = align_up((uint32_t)d.size(), filealign);
        d.resize(at + rawsz, 0);
        if (src && n) std::memcpy(&d[at], src, n);
        return at;
    };
    for (auto &s : secs) {
        if (s.rawsize > 0 && s.rawptr < new_sizehdr) {
            std::vector<uint8_t> tmp(d.begin() + s.rawptr, d.begin() + s.rawptr + s.rawsize);
            s.rawptr = append_aligned(tmp.data(), s.rawsize, align_up(s.rawsize, filealign));
            wr32(&d[s.hdr + 20], s.rawptr);
        } else if (s.rawsize == 0 && s.rawptr < new_sizehdr) {
            s.rawptr = 0; wr32(&d[s.hdr + 20], 0);
        }
    }
    for (size_t i = need_end; i < new_sizehdr && i < d.size(); i++) d[i] = 0;

    // --- build the .vexg content: [blob | pad | config | string table] ------
    uint32_t vexg_vaddr = img_end;
    uint32_t cfg_off = VEXOR_GUARD_CFG_OFFSET;
    if (vexor_guard_amd64_pe_blob_len > cfg_off) return fail("guard blob >= cfg offset");
    uint32_t tbl_off = cfg_off + (uint32_t)sizeof(VexorGuardConfig);

    // Lay out strings (each NUL-terminated); record (rva,len) with len w/o NUL.
    std::vector<uint8_t> strtab;
    auto put = [&](const std::string &s, uint32_t &rva, uint32_t &len) {
        if (s.empty()) { rva = 0; len = 0; return; }
        rva = vexg_vaddr + tbl_off + (uint32_t)strtab.size();
        len = (uint32_t)s.size();
        strtab.insert(strtab.end(), s.begin(), s.end());
        strtab.push_back(0);
    };
    VexorGuardConfig cfg; std::memset(&cfg, 0, sizeof cfg);
    cfg.magic = VEXOR_GUARD_MAGIC;
    cfg.abi_version = VEXOR_GUARD_ABI_VERSION;
    cfg.flags = opt.flags;
    cfg.original_oep_rva = oldentry;
    cfg.region_rva = region_rva; cfg.region_size = region_size; cfg.region_crc32 = region_crc;
    cfg.message_mode = opt.message_mode;
    cfg.license_mode = opt.license_mode;
    cfg.license_fail_policy = opt.license_fail_policy;
    cfg.license_grace_days = opt.license_grace_days;
    cfg.expiry_unix = opt.expiry_explicit ? opt.expiry_unix
                                          : (int64_t)std::time(nullptr) + opt.default_expired_secs;
    std::memcpy(cfg.license_pubkey, opt.pubkey, 32);
    put(opt.report_url,      cfg.report_url_rva,  cfg.report_url_len);
    put(opt.welcome_msg,     cfg.welcome_rva,     cfg.welcome_len);
    put(opt.tamper_msg,      cfg.tamper_rva,      cfg.tamper_len);
    put(opt.debugger_msg,    cfg.debugger_rva,    cfg.debugger_len);
    put(opt.expired_msg,     cfg.expired_rva,     cfg.expired_len);
    put(opt.license_url,     cfg.license_url_rva, cfg.license_url_len);
    put(opt.report_template, cfg.report_tpl_rva,  cfg.report_tpl_len);

    uint32_t content_size = tbl_off + (uint32_t)strtab.size();
    std::vector<uint8_t> content(content_size, 0);
    std::memcpy(&content[0], vexor_guard_amd64_pe_blob, vexor_guard_amd64_pe_blob_len);
    std::memcpy(&content[cfg_off], &cfg, sizeof cfg);
    if (!strtab.empty()) std::memcpy(&content[tbl_off], strtab.data(), strtab.size());

    uint32_t vexg_rawsize = align_up(content_size, filealign);
    uint32_t vexg_rawptr  = append_aligned(content.data(), content_size, vexg_rawsize);

    // --- write the 4th section header ---------------------------------------
    size_t nh = sectab + (size_t)nsec * 40;
    std::memset(&d[nh], 0, 40);
    std::memcpy(&d[nh], ".vexg", 5);
    wr32(&d[nh + 8],  content_size);
    wr32(&d[nh + 12], vexg_vaddr);
    wr32(&d[nh + 16], vexg_rawsize);
    wr32(&d[nh + 20], vexg_rawptr);
    wr32(&d[nh + 36], 0x60000020);   // CODE | EXECUTE | READ

    wr16(&d[coff + 2], (uint16_t)(nsec + 1));
    wr32(&d[optn + 16], vexg_vaddr);
    wr32(&d[optn + 56], align_up(vexg_vaddr + content_size, secalign));
    wr32(&d[optn + 60], new_sizehdr);
    return true;
}

#ifdef VEXOR_INJECT_MAIN
#include <cstdio>
#include <cstdlib>

// ---- tiny JSON reader (flat object: string/number/bool/null + one nested
//      object captured raw for report_template_json). Permissive, not strict. --
namespace vjson {
struct P { const char *s, *e; };
static void ws(P &p){ while(p.s<p.e && (*p.s==' '||*p.s=='\t'||*p.s=='\n'||*p.s=='\r'||*p.s==',')) p.s++; }
static bool str(P &p, std::string &out){
    ws(p); if(p.s>=p.e||*p.s!='"') return false; p.s++;
    out.clear();
    while(p.s<p.e && *p.s!='"'){
        char c=*p.s++;
        if(c=='\\' && p.s<p.e){ char n=*p.s++;
            switch(n){case 'n':out+='\n';break;case 't':out+='\t';break;case 'r':out+='\r';break;
                      case '"':out+='"';break;case '\\':out+='\\';break;case '/':out+='/';break;
                      case 'u':{ if(p.s+4<=p.e){ int v=(int)strtol(std::string(p.s,p.s+4).c_str(),0,16); p.s+=4;
                                   if(v<0x80)out+=(char)v; else if(v<0x800){out+=(char)(0xC0|(v>>6));out+=(char)(0x80|(v&0x3F));}
                                   else{out+=(char)(0xE0|(v>>12));out+=(char)(0x80|((v>>6)&0x3F));out+=(char)(0x80|(v&0x3F));} } break;}
                      default:out+=n;} }
        else out+=c;
    }
    if(p.s<p.e)p.s++; return true;
}
// capture a raw value span (for objects/arrays), compacting whitespace lightly
static bool rawvalue(P &p, std::string &out){
    ws(p); if(p.s>=p.e) return false;
    if(*p.s=='{'||*p.s=='['){
        char open=*p.s, close=(open=='{')?'}':']'; int depth=0; const char *start=p.s;
        bool instr=false;
        while(p.s<p.e){ char c=*p.s;
            if(instr){ if(c=='\\'){p.s+=2;continue;} if(c=='"')instr=false; }
            else { if(c=='"')instr=true; else if(c==open)depth++; else if(c==close){depth--; if(depth==0){p.s++;break;}} }
            p.s++;
        }
        out.assign(start, p.s); // raw JSON text (kept as-is for the template)
        return true;
    }
    std::string sv; if(*p.s=='"') { str(p,sv); out=sv; return true; }
    const char *start=p.s; while(p.s<p.e && *p.s!=','&&*p.s!='}'&&*p.s!=']'&&*p.s!='\n'&&*p.s!='\r') p.s++;
    out.assign(start,p.s); // number/bool/null token
    while(!out.empty()&&(out.back()==' '||out.back()=='\t')) out.pop_back();
    return true;
}
// parse flat object into key->raw value map (string values already unescaped)
static bool object(P &p, std::vector<std::pair<std::string,std::string>> &kv){
    ws(p); if(p.s>=p.e||*p.s!='{') return false; p.s++;
    while(true){ ws(p); if(p.s>=p.e) return false; if(*p.s=='}'){p.s++;return true;}
        std::string k; if(!str(p,k)) return false; ws(p); if(p.s>=p.e||*p.s!=':') return false; p.s++;
        std::string v; if(!rawvalue(p,v)) return false; kv.push_back({k,v});
    }
}
} // namespace vjson

static int b64val(int c){
    if(c>='A'&&c<='Z')return c-'A'; if(c>='a'&&c<='z')return c-'a'+26;
    if(c>='0'&&c<='9')return c-'0'+52; if(c=='+')return 62; if(c=='/')return 63; return -1;
}
static std::vector<uint8_t> b64decode(const std::string &in){
    std::vector<uint8_t> out; int buf=0,bits=0;
    for(char c: in){ if(c=='='||c=='\n'||c=='\r'||c==' ')continue; int v=b64val((unsigned char)c); if(v<0)continue;
        buf=(buf<<6)|v; bits+=6; if(bits>=8){bits-=8; out.push_back((uint8_t)((buf>>bits)&0xFF));} }
    return out;
}
// "30d" / "12h" / "45m" / "3600" (seconds) -> seconds
static int64_t parse_duration(const std::string &s){
    if(s.empty())return 0; char u=s.back(); long long n=atoll(s.c_str());
    switch(u){case 'd':case 'D':return n*86400; case 'h':case 'H':return n*3600;
              case 'm':case 'M':return n*60; case 's':case 'S':return n; default:return atoll(s.c_str());}
}
// unix integer or "YYYY-MM-DD[THH:MM:SS]" (UTC) -> unix seconds
static bool parse_when(const std::string &s, int64_t &out){
    if(s.empty()||s=="null")return false;
    bool alldig=true; for(char c:s) if(!isdigit((unsigned char)c)){alldig=false;break;}
    if(alldig){ out=atoll(s.c_str()); return true; }
    struct tm tmv; std::memset(&tmv,0,sizeof tmv);
    int y=0,mo=1,da=1,h=0,mi=0,se=0;
    if(sscanf(s.c_str(),"%d-%d-%dT%d:%d:%d",&y,&mo,&da,&h,&mi,&se)>=3 ||
       sscanf(s.c_str(),"%d-%d-%d %d:%d:%d",&y,&mo,&da,&h,&mi,&se)>=3){
        tmv.tm_year=y-1900; tmv.tm_mon=mo-1; tmv.tm_mday=da; tmv.tm_hour=h; tmv.tm_min=mi; tmv.tm_sec=se;
#if defined(_WIN32)
        out=(int64_t)_mkgmtime(&tmv);
#else
        out=(int64_t)timegm(&tmv);
#endif
        return out>0;
    }
    return false;
}

static bool readfile(const char *p, std::vector<uint8_t> &v){
    FILE *f=std::fopen(p,"rb"); if(!f)return false; std::fseek(f,0,SEEK_END); long n=std::ftell(f); std::fseek(f,0,SEEK_SET);
    v.resize(n>0?n:0); size_t r=n>0?std::fread(v.data(),1,n,f):0; std::fclose(f); return r==v.size();
}
static bool writefile(const char *p, const std::vector<uint8_t> &v){
    FILE *f=std::fopen(p,"wb"); if(!f)return false; size_t w=std::fwrite(v.data(),1,v.size(),f); std::fclose(f); return w==v.size();
}
static void sethex(const char *s, uint8_t out[32]){
    for(int i=0;i<32 && s[2*i] && s[2*i+1];i++){ auto hx=[](char c){return c<='9'?c-'0':((c|32)-'a'+10);};
        out[i]=(uint8_t)((hx(s[2*i])<<4)|hx(s[2*i+1])); }
}
// Accept Ed25519 pubkey as 64-hex, or base64 of raw 32 bytes, or base64 SPKI DER.
static bool set_pubkey(const std::string &s, uint8_t out[32]){
    if(s.size()==64){ bool hex=true; for(char c:s) if(!isxdigit((unsigned char)c)){hex=false;break;}
        if(hex){ sethex(s.c_str(),out); return true; } }
    std::vector<uint8_t> b=b64decode(s);
    if(b.size()==32){ std::memcpy(out,b.data(),32); return true; }
    if(b.size()>=44){ std::memcpy(out,&b[b.size()-32],32); return true; } // SPKI: key is last 32 bytes
    return false;
}

int main(int argc, char **argv){
    const char *in=nullptr,*out=nullptr,*cfgpath=nullptr;
    VexorInjectOptions o;
    o.message_mode = VEXOR_MSG_MESSAGEBOX;
    o.flags = VEXOR_FLAG_INTEGRITY | VEXOR_FLAG_ANTIDEBUG | VEXOR_FLAG_CRASH_ONFAIL;
    for(int i=1;i<argc;i++){ std::string a=argv[i];
        if(a=="-o"&&i+1<argc)out=argv[++i];
        else if(a=="--config"&&i+1<argc)cfgpath=argv[++i];
        else if(a=="--report-url"&&i+1<argc){o.report_url=argv[++i];o.flags|=VEXOR_FLAG_REPORT;}
        else if(a=="--expiry"&&i+1<argc){ if(parse_when(argv[++i],o.expiry_unix)){o.expiry_explicit=true;o.flags|=VEXOR_FLAG_EXPIRY;} }
        else if(a=="--pubkey"&&i+1<argc){ if(set_pubkey(argv[++i],o.pubkey)){o.have_pubkey=true;} }
        else if(a=="--license-mode"&&i+1<argc){ std::string m=argv[++i];
            o.license_mode = (m=="offline")?VEXOR_LICMODE_OFFLINE : (m=="online")?VEXOR_LICMODE_ONLINE : VEXOR_LICMODE_NONE; }
        else if(a=="--license-fail-policy"&&i+1<argc){ std::string m=argv[++i];
            o.license_fail_policy = (m=="fail-open"||m=="open")?VEXOR_LIC_FAIL_OPEN : (m=="grace")?VEXOR_LIC_FAIL_GRACE : VEXOR_LIC_FAIL_CLOSED; }
        else if(a=="--license-grace-days"&&i+1<argc){ std::string d=argv[++i]; uint32_t g=0;
            for(char c: d) if(c>='0'&&c<='9') g=g*10+(uint32_t)(c-'0'); o.license_grace_days=g; }
        else if(a=="--no-antidebug")o.flags&=~(uint16_t)VEXOR_FLAG_ANTIDEBUG;
        else if(a[0]!='-')in=argv[i];
    }
    if(cfgpath){
        std::vector<uint8_t> jb; if(!readfile(cfgpath,jb)){ std::fprintf(stderr,"cannot read config %s\n",cfgpath); return 1; }
        vjson::P p{ (const char*)jb.data(), (const char*)jb.data()+jb.size() };
        std::vector<std::pair<std::string,std::string>> kv;
        if(!vjson::object(p,kv)){ std::fprintf(stderr,"config: invalid JSON object\n"); return 1; }
        bool expiry_set=false; std::string default_expired;
        for(auto &e: kv){ const std::string &k=e.first,&v=e.second;
            if(k=="message_mode") o.message_mode = (v=="console")?VEXOR_MSG_CONSOLE : (v=="none")?VEXOR_MSG_NONE : VEXOR_MSG_MESSAGEBOX;
            else if(k=="welcome_message"){ o.welcome_msg=v; }
            else if(k=="temper_detect_message"||k=="tamper_detect_message"){ o.tamper_msg=v; }
            else if(k=="debuger_detect_message"||k=="debugger_detect_message"){ o.debugger_msg=v; }
            else if(k=="expired_message"){ o.expired_msg=v; }
            else if(k=="default_expired"){ default_expired=v; }
            else if(k=="expiry"){ if(v!="null"&&!v.empty()&&parse_when(v,o.expiry_unix)){expiry_set=true;} }
            else if(k=="report_url"){ if(v!="null"&&!v.empty()){o.report_url=v;o.flags|=VEXOR_FLAG_REPORT;} }
            else if(k=="license_check_url"){ if(v!="null"&&!v.empty())o.license_url=v; }
            else if(k=="pub_key"){ if(v!="null"&&!v.empty()&&set_pubkey(v,o.pubkey)){o.have_pubkey=true;} }
            else if(k=="license_mode"){ o.license_mode = (v=="offline")?VEXOR_LICMODE_OFFLINE : (v=="online")?VEXOR_LICMODE_ONLINE : VEXOR_LICMODE_NONE; }
            else if(k=="license_fail_policy"){ o.license_fail_policy = (v=="fail-open"||v=="open")?VEXOR_LIC_FAIL_OPEN : (v=="grace")?VEXOR_LIC_FAIL_GRACE : VEXOR_LIC_FAIL_CLOSED; }
            else if(k=="license_grace_days"){ uint32_t g=0; for(char c: v) if(c>='0'&&c<='9') g=g*10+(uint32_t)(c-'0'); o.license_grace_days=g; }
            else if(k=="report_template_json"){ if(v!="null")o.report_template=v; }
        }
        if(expiry_set){ o.expiry_explicit=true; o.flags|=VEXOR_FLAG_EXPIRY; }
        else if(!default_expired.empty() && default_expired!="null"){
            o.default_expired_secs = parse_duration(default_expired); o.flags|=VEXOR_FLAG_EXPIRY;
        }
        // messages present but mode defaulted? keep messagebox default already set.
    }
    // Resolve license mode -> VEXOR_FLAG_LICENSE. Default: a pubkey alone implies
    // offline. Offline needs a pubkey; online needs a license_check_url.
    if(o.license_mode==VEXOR_LICMODE_NONE && o.have_pubkey) o.license_mode=VEXOR_LICMODE_OFFLINE;
    if(o.license_mode==VEXOR_LICMODE_OFFLINE){
        if(o.have_pubkey) o.flags|=VEXOR_FLAG_LICENSE;
        else { std::fprintf(stderr,"warning: license_mode=offline but no pub_key; license check disabled\n");
               o.license_mode=VEXOR_LICMODE_NONE; }
    } else if(o.license_mode==VEXOR_LICMODE_ONLINE){
        if(!o.license_url.empty()) o.flags|=VEXOR_FLAG_LICENSE;
        else { std::fprintf(stderr,"warning: license_mode=online but no license_check_url; license check disabled\n");
               o.license_mode=VEXOR_LICMODE_NONE; }
    }
    if(o.license_mode==VEXOR_LICMODE_ONLINE && o.license_fail_policy==VEXOR_LIC_FAIL_GRACE && o.license_grace_days==0){
        std::fprintf(stderr,"warning: license_fail_policy=grace but license_grace_days=0; defaulting to 7\n");
        o.license_grace_days=7;
    }
    if(!in||!out){ std::fprintf(stderr,
        "usage: vexor-inject <packed.exe> -o <out.exe> [--config vexor.json]\n"
        "                    [--report-url U] [--expiry WHEN] [--pubkey HEX|B64]\n"
        "                    [--license-mode offline|online]\n"
        "                    [--license-fail-policy fail-closed|fail-open|grace]\n"
        "                    [--license-grace-days N] [--no-antidebug]\n"); return 2; }
    std::vector<uint8_t> buf; if(!readfile(in,buf)){ std::fprintf(stderr,"cannot read %s\n",in); return 1; }
    std::string err;
    if(!vexor_inject_pe(&buf,o,&err)){ std::fprintf(stderr,"inject failed: %s\n",err.c_str()); return 1; }
    if(!writefile(out,buf)){ std::fprintf(stderr,"cannot write %s\n",out); return 1; }
    std::fprintf(stderr,"ok: %s (%zu bytes) flags=0x%02x msg_mode=%u lic_mode=%u fail_policy=%u grace_days=%u expiry=%lld\n",
                 out,buf.size(),o.flags,o.message_mode,o.license_mode,
                 o.license_fail_policy,o.license_grace_days,
                 (long long)(o.expiry_explicit?o.expiry_unix:0));
    return 0;
}
#endif
