#!/usr/bin/env python3
# verify-inject.py -- static verification of a Vexor-injected PE/x64 (ABI v2).
# Usage: verify-inject.py <packed.exe> <protected.exe> [guard_amd64_pe.bin]
# Checks structure and the embedded VexorGuardConfig without executing the PE.
# Part of Vexor (a fork of UPX); original UPX notices retained project-wide.
import struct,sys
packed=open(sys.argv[1],"rb").read(); d=open(sys.argv[2],"rb").read()
blob=open(sys.argv[3] if len(sys.argv)>3 else "guard_amd64_pe.bin","rb").read()
CFG_OFF=0x4000
ok=True
def chk(c,m):
    global ok; print(("[PASS] " if c else "[FAIL] ")+m); ok=ok and bool(c)
def crc32(b):
    c=0xFFFFFFFF
    for x in b:
        c^=x
        for _ in range(8): c=(c>>1)^(0xEDB88320 & -(c&1))
    return c^0xFFFFFFFF
def sects(data):
    e=struct.unpack_from("<I",data,0x3C)[0];n=struct.unpack_from("<H",data,e+6)[0]
    so=struct.unpack_from("<H",data,e+20)[0];st=e+24+so;out={}
    for i in range(n):
        o=st+i*40;nm=data[o:o+8].rstrip(b'\0').decode('latin1');out[nm]=struct.unpack_from("<IIII",data,o+8)
    return out
def o4r(data,r):
    for nm,v in sects(data).items():
        if v[1]<=r<v[1]+max(v[0],v[2]): return v[3]+(r-v[1])
    return None
e=struct.unpack_from("<I",d,0x3C)[0];coff=e+4;optn=e+24
chk(struct.unpack_from("<H",d,optn)[0]==0x020B,"PE32+")
chk(struct.unpack_from("<H",d,coff+2)[0]==4,"4 sections")
S=sects(d); chk(".vexg" in S,".vexg present")
vs,va,rs,rp=S[".vexg"]; entry=struct.unpack_from("<I",d,optn+16)[0]
chk(entry==va,"entry -> .vexg")
chk(d[rp:rp+len(blob)]==blob,"guard blob at .vexg+0")
chk(len(blob)<=CFG_OFF,"blob fits under cfg offset")
c=rp+CFG_OFF
magic,abi,flags,oep,rrva,rsize,rcrc=struct.unpack_from("<IHHIIII",d,c)
mode=struct.unpack_from("<I",d,c+104)[0]
licmode=struct.unpack_from("<I",d,c+156)[0]
failpol,graced=struct.unpack_from("<II",d,c+160)
chk(magic==0x47584556 and abi==4,"config magic + abi v4")
chk(mode in (0,1,2),"message_mode valid (%d)"%mode)
chk(licmode in (0,1,2),"license_mode valid (%d)"%licmode)
chk(failpol in (0,1,2),"license_fail_policy valid (%d)"%failpol)
chk(graced<=3650,"license_grace_days sane (%d)"%graced)
pe=struct.unpack_from("<I",packed,struct.unpack_from("<I",packed,0x3C)[0]+24+16)[0]
chk(oep==pe,"original_oep == packed entry")
ro=o4r(d,rrva); chk(crc32(d[ro:ro+rsize])==rcrc,"region CRC matches")
# every string field: rva either 0/0 or points into .vexg and is NUL-terminated
names=["report_url","welcome","tamper","debugger","expired","license_url","report_tpl"]
offs=[(56,60),(108,112),(116,120),(124,128),(132,136),(140,144),(148,152)]
for nm,(ao,lo) in zip(names,offs):
    rva=struct.unpack_from("<I",d,c+ao)[0]; ln=struct.unpack_from("<I",d,c+lo)[0]
    if rva==0 and ln==0: chk(True,"%s unset"%nm); continue
    off=o4r(d,rva)
    chk(off is not None and va<=rva<va+vs and d[off+ln]==0,"%s in .vexg & NUL-term (len=%d)"%(nm,ln))
rr=struct.unpack_from("<I",d,optn+112+40)[0];rz=struct.unpack_from("<I",d,optn+112+44)[0];hits=0
if rr and rz:
    p=o4r(d,rr);end=p+rz
    while p+8<=end:
        page,blk=struct.unpack_from("<II",d,p)
        if blk<8:break
        for j in range((blk-8)//2):
            en=struct.unpack_from("<H",d,p+8+j*2)[0]
            if en>>12 and rrva<=page+(en&0xfff)<rrva+rsize: hits+=1
        p+=blk
chk(hits==0,"region reloc-free")
print("OVERALL:","ALL PASS" if ok else "FAIL"); sys.exit(0 if ok else 1)
