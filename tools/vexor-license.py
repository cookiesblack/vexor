#!/usr/bin/env python3
# vexor-license.py -- generate Vexor Ed25519 keys and sign offline licenses.
#
# The publisher runs this OFF-DEVICE with the private key. The matching public
# key is embedded into protected binaries (vexor.json "pub_key"); the guard
# verifies each license with it. Requires the `cryptography` package.
#
# Usage:
#   vexor-license.py keygen [--out NAME]
#       -> NAME.key (private, keep secret), prints pub_key for vexor.json
#   vexor-license.py sign --key NAME.key [--machine-id HEX] [--expiry WHEN]
#                         [--out vexor.lic]
#       WHEN = unix seconds | YYYY-MM-DD | YYYY-MM-DDTHH:MM:SS (UTC) | "none"
#       --machine-id = C: volume serial as hex (8 digits); omit/0 = unbound
#
# The license token written to vexor.lic is: base64(payload) "." base64(sig).
# payload is 48 bytes, little-endian:
#   u32 magic 'VXLC' | u32 version(1) | u32 machine_id | u32 pad
#   i64 issued_unix | i64 expiry_unix | 16 bytes reserved
#
# Part of Vexor (a fork of UPX); original UPX notices retained project-wide.
import argparse, base64, struct, sys, time, calendar

MAGIC = 0x434C5856  # 'VXLC'
VERSION = 1


def _need_crypto():
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey, Ed25519PublicKey)  # noqa: F401
        from cryptography.hazmat.primitives import serialization  # noqa: F401
        return True
    except Exception:
        sys.stderr.write("error: needs the `cryptography` package "
                         "(pip install cryptography)\n")
        return False


def parse_when(s):
    if s is None or s.lower() in ("none", "null", ""):
        return 0
    if s.isdigit():
        return int(s)
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return calendar.timegm(time.strptime(s, fmt))
        except ValueError:
            continue
    raise SystemExit("bad --expiry: %r" % s)


def keygen(args):
    if not _need_crypto():
        return 2
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    sk = Ed25519PrivateKey.generate()
    raw_sk = sk.private_bytes(serialization.Encoding.Raw,
                              serialization.PrivateFormat.Raw,
                              serialization.NoEncryption())
    pk = sk.public_key()
    raw_pk = pk.public_bytes(serialization.Encoding.Raw,
                             serialization.PublicFormat.Raw)
    spki = pk.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    with open(args.out + ".key", "wb") as f:
        f.write(raw_sk)
    print("wrote %s.key (PRIVATE -- keep secret)" % args.out)
    print()
    print("pub_key for vexor.json (base64 SPKI):")
    print('  "pub_key": "%s"' % base64.b64encode(spki).decode())
    print("public key (base64 raw 32):", base64.b64encode(raw_pk).decode())
    print("public key (hex 32):       ", raw_pk.hex())
    return 0


def sign(args):
    if not _need_crypto():
        return 2
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    raw_sk = open(args.key, "rb").read()
    if len(raw_sk) != 32:
        raise SystemExit("private key must be 32 raw bytes (from keygen)")
    sk = Ed25519PrivateKey.from_private_bytes(raw_sk)
    mid = int(args.machine_id, 16) if args.machine_id else 0
    expiry = parse_when(args.expiry)
    issued = int(time.time())
    payload = struct.pack("<IIIIqq16s", MAGIC, VERSION, mid & 0xFFFFFFFF, 0,
                          issued, expiry, b"\x00" * 16)
    assert len(payload) == 48, len(payload)
    sig = sk.sign(payload)
    token = (base64.b64encode(payload).decode() + "." +
             base64.b64encode(sig).decode())
    with open(args.out, "w") as f:
        f.write(token + "\n")
    print("wrote %s" % args.out)
    print("  machine_id: %s" % (("%08x" % mid) if mid else "unbound"))
    print("  expiry:     %s" % (expiry if expiry else "perpetual"))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Vexor license tool")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("keygen"); g.add_argument("--out", default="vexor_license")
    g.set_defaults(fn=keygen)
    s = sub.add_parser("sign")
    s.add_argument("--key", required=True)
    s.add_argument("--machine-id", default=None)
    s.add_argument("--expiry", default=None)
    s.add_argument("--out", default="vexor.lic")
    s.set_defaults(fn=sign)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
