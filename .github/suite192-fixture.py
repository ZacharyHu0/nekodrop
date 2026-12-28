"""Offline synthetic AP transcript; no live packets, network profiles or user keys."""
import hmac
import subprocess
from struct import pack

context = bytes.fromhex("020000000001020000000002") + bytes(range(64))
ptk = b"".join(hmac.digest(bytes(range(48)), pack("<H", i) + b"Pairwise key expansion" + context + pack("<H", 704), "sha384") for i in (1, 2))[:88]
ie = bytes.fromhex("301a0100000fac090100000fac090100000fac0cc0000000000fac0c")
gtk = bytes.fromhex("dd26000fac010100") + bytes(range(64,96))
igtk = bytes.fromhex("dd2c000fac090400010203040506") + bytes(range(96,128))
plain = ie + gtk + igtk + bytes.fromhex("dd0000000000")
wrapped = subprocess.check_output(["node","-e","""
const c = require("crypto").createCipheriv("id-aes256-wrap", Buffer.from(process.argv[1], "hex"), Buffer.alloc(8, 0xa6));
process.stdout.write(Buffer.concat([c.update(require("fs").readFileSync(0)),c.final()]));
""",ptk[24:56].hex()],input=plain)
def packet(info, seq, nonce, data):
    hdr = pack(">BBHBHHQ",2,3,103+len(data),2,info,32 if info & 0x80 else 0,seq)
    msg = hdr + nonce + bytes(32+24) + pack(">H",len(data)) + data
    return msg[:81]+hmac.digest(ptk[:24],msg,"sha384")[:24]+msg[105:]
print("SUITE192 ptk", ptk.hex())
print("SUITE192 m3",packet(0x13c8,2,bytes(range(32)),wrapped).hex())
print("SUITE192 m4",packet(0x308,2,bytes(32),b"").hex())
