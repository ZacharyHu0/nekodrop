# Independent offline fixture with fixed dummy material.
from subprocess import check_output
from hmac import digest
from hashlib import sha256

def enc(mode, k, iv, text):
    return check_output(["openssl", "enc", "-sm4-"+mode, "-e", "-nopad", "-nosalt",
                         "-K", k.hex(), "-iv", iv.hex()], input=text)
pn = bytes(range(1,17))[::-1]
for qos in [False, True]:
    ctrl = bytes.fromhex("8842" if qos else "0842")
    aad = ctrl + bytes(range(2,14)) + bytes(2) + bytes(range(14,20)) + bytes(6)
    aad += bytes(2 if qos else 0) + bytes.fromhex("00000011")
    data = bytes([90])*17
    padded = lambda x: x + bytes((-len(x)) % 16)
    mic = enc("cbc",bytes(range(16,32)),bytes(16),pn+padded(aad)+padded(data))[-16:]
    print("WPI fixture", qos, enc("ofb",bytes(range(16)),pn,data+mic).hex())

def kd(key, msg): return digest(key, msg, "sha256")
addr = bytes.fromhex("020000000001020000000002")
bk = kd(b"fixture-password",b"preshared key expansion for authentication and key negotiation")[:16]
bkid = kd(bk,addr)[:16]
a = bytes(range(32))
s = bytes(range(32,64))
ptk = kd(bk,addr+a+s+b"pairwise key expansion for unicast and additional keys and nonce")
ptk += kd(bk,ptk)
ie = bytes.fromhex("441601000100001472020100001472010014720100000000")
first = bytes(1) + bkid + bytes(1) + addr
def sign(body): return (body + kd(ptk[32:48],body)[:20]).hex()
print("WAI request", (first+a).hex())
print("WAI response", sign(first+s+a+ie))
print("WAI confirm", sign(first+s+ie[:-2].replace(bytes([68,22]),bytes([68,20]))))
iv = bytes(range(16))
wrapped = enc("ofb",ptk[48:64],iv,bytes(range(16,32)))
print("WAI group", sign(bytes(3)+addr+bytes.fromhex("365c"*8)+iv+bytes([16])+wrapped))
print("WAI ack", sign(bytes(3)+addr+iv))
