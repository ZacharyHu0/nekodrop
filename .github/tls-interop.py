import ssl, subprocess, tempfile
from pathlib import Path

def handshake(ver, curve, crt, key):
    c = ssl.create_default_context(cafile=str(crt))
    s = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    s.load_cert_chain(str(crt), str(key))
    for ctx in (s, c):
        ctx.minimum_version = ctx.maximum_version = ver
        ctx.set_ciphers("ECDHE-ECDSA-AES256-GCM-SHA384")
        ctx.set_ecdh_curve(curve)
    ci,co,si,so = [ssl.MemoryBIO() for _ in range(4)]
    cli = c.wrap_bio(ci,co,server_hostname="test.invalid")
    srv = s.wrap_bio(si,so,server_side=True)
    first = None
    for _ in range(10):
        for peer, out, dest in [(cli,co,si),(srv,so,ci)]:
            try:
                peer.do_handshake()
            except ssl.SSLWantReadError:
                pass
            if out.pending:
                packet = out.read()
                if peer is srv and first is None:
                    first = packet
                dest.write(packet)
        if srv.version() and cli.version():
            assert cli.cipher()[2] == 256 and cli.getpeercert()
            print(cli.version(), cli.cipher()[0], curve, flush=True)
            return first
    raise RuntimeError("local TLS handshake incomplete")

with tempfile.TemporaryDirectory() as tmp:
    p = Path(tmp)
    key, crt = p/"ephemeral.key", p/"cert.pem"
    subprocess.run(["openssl","req","-new","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:secp384r1","-sha384","-nodes","-keyout",str(key),"-out",str(crt),"-days","1","-subj","/CN=test.invalid","-addext","subjectAltName=DNS:test.invalid","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,digitalSignature,keyCertSign"],check=True)
    for ver in (ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3):
        for curve in ("secp384r1","secp521r1"):
            path = p/"flight.bin"
            path.write_bytes(handshake(ver,curve,crt,key))
            subprocess.run(["build/interop/tls_interop.exe",str(path),"accept" if curve == "secp384r1" else "reject"],check=True)
    print("PASS: 4 local TLS interoperability cases")
