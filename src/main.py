"""wuzev: sni fix.

Reads a PEM bundle and checks that each certificate can be reached by the
name in its subject CN through SNI, i.e. that the CN is covered by a
subjectAltName DNS entry (a leading ``*.`` covers one label).
``pass``: covered. ``note``: no SAN extension, or the CN is not covered.
``repair``: indentation or blank lines inside the PEM body; --write strips them.

>>> cn_covered("www.a.test", ["a.test", "*.a.test"])
True
>>> cn_covered("a.b.a.test", ["*.a.test"])
False
>>> inspect(CERT_DER)
('www.wuzev.test', ['www.wuzev.test', 'wuzev.test'])
>>> inspect(NO_SAN)
('www.wuzev.test', [])
>>> import tempfile, os
>>> p = os.path.join(tempfile.mkdtemp(), "b.pem")
>>> body = CERT_PEM.splitlines()
>>> messy = "\\n".join([body[0]] + ["  " + l for l in body[1:-1]] + ["", body[-1]]) + "\\n"
>>> _ = open(p, "w").write(CERT_PEM + messy + wrap(NO_SAN))
>>> run([p])
wuzev [pass] certificate #1: www.wuzev.test (SAN www.wuzev.test, wuzev.test)
wuzev [repair] certificate #2: www.wuzev.test (SAN www.wuzev.test, wuzev.test)
wuzev [note] certificate #3: www.wuzev.test (no SAN)
1
>>> run(["--fail-fast", p])
wuzev [pass] certificate #1: www.wuzev.test (SAN www.wuzev.test, wuzev.test)
wuzev [repair] certificate #2: www.wuzev.test (SAN www.wuzev.test, wuzev.test)
1
>>> run(["--limit", "1", p])
wuzev [pass] certificate #1: www.wuzev.test (SAN www.wuzev.test, wuzev.test)
0
>>> run(["--write", "--silent", p])
1
>>> open(p + ".fixed").read().count("  ")
0
>>> run([])
2
"""
import base64
import binascii
import re
import sys

VERSION = "0.3.6"
USAGE = "usage: wuzev [--fail-fast] [--silent] [--write] [--limit N] FILE|-"
CN_OID = b"\x06\x03\x55\x04\x03"
SAN_OID = b"\x06\x03\x55\x1d\x11"
PEM = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)


def _tlv(b, i):
    """Return (tag, value_start, value_end) of the DER element at i."""
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n, i = int.from_bytes(b[i : i + k], "big"), i + k
    return tag, i, i + n


def inspect(der):
    """Return (subject_cn, [dNSName, ...]) for a DER certificate."""
    _, s, _ = _tlv(der, 0)
    _, p, end = _tlv(der, s)
    spans = []
    while p < end:
        _, _, ve = _tlv(der, p)
        spans.append((p, ve))
        p = ve
    subject = spans[5 if der[spans[0][0]] == 0xA0 else 4]
    at = der.find(CN_OID, *subject)
    _, vs, ve = _tlv(der, at + len(CN_OID))
    names, at = [], der.find(SAN_OID)
    if at >= 0:
        pos = at + len(SAN_OID)
        pos += 3 if der[pos] == 0x01 else 0  # skip the critical flag
        _, vs2, _ = _tlv(der, pos)
        _, q, qend = _tlv(der, vs2)
        while q < qend:
            tag, a, b = _tlv(der, q)
            if tag == 0x82:
                names.append(der[a:b].decode("ascii", "replace"))
            q = b
    return der[vs:ve].decode("utf-8", "replace"), names


def cn_covered(cn, names):
    """True when cn equals a SAN name or matches a one-label wildcard."""
    cn = cn.lower()
    for n in (x.lower() for x in names):
        if n == cn or (n.startswith("*.") and cn.partition(".")[2] == n[2:] and "." in cn):
            return True
    return False


def wrap(der):
    b64 = base64.b64encode(der).decode()
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "\n".join(["-----BEGIN CERTIFICATE-----"] + lines + ["-----END CERTIFICATE-----"]) + "\n"


def run(argv):
    """Check the inputs named in argv and return an exit code."""
    fail_fast = silent = write = use_stdin = False
    limit, paths = None, []
    args = list(argv)
    while args:
        a = args.pop(0)
        if a == "--fail-fast":
            fail_fast = True
        elif a == "--silent":
            silent = True
        elif a == "--write":
            write = True
        elif a == "-":
            use_stdin = True
        elif a == "--limit":
            try:
                limit = int(args.pop(0))
                assert limit > 0
            except (IndexError, ValueError, AssertionError):
                print("wuzev: --limit needs a positive integer", file=sys.stderr)
                return 2
        elif a.startswith("--"):
            print("wuzev: unknown flag " + a, file=sys.stderr)
            return 2
        else:
            paths.append(a)
    if not use_stdin and len(paths) != 1:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        text = sys.stdin.read() if use_stdin else open(paths[0], encoding="utf-8").read()
    except (OSError, UnicodeDecodeError) as exc:
        print("wuzev: cannot read input: %s" % exc, file=sys.stderr)
        return 2
    out, findings = [], 0
    for n, m in enumerate(PEM.finditer(text), 1):
        if limit and n > limit:
            break
        lines = m.group(1).split("\n")[1:-1] if m.group(1).startswith("\n") else m.group(1).split("\n")
        try:
            der = base64.b64decode("".join(m.group(1).split()), validate=True)
            cn, names = inspect(der)
        except (binascii.Error, ValueError, IndexError):
            status, label, der = "note", "undecodable certificate", None
        else:
            tidy = all(l == l.strip() and l for l in lines)
            if not names or not cn_covered(cn, names):
                status = "note"
            else:
                status = "pass" if tidy else "repair"
            label = "%s (%s)" % (cn, "SAN " + ", ".join(names) if names else "no SAN")
        out.append(wrap(der) if der else m.group(0) + "\n")
        findings += status != "pass"
        if not silent:
            print("wuzev [%s] certificate #%d: %s" % (status, n, label[:70]))
        if fail_fast and status != "pass":
            break
    if write and not use_stdin:
        with open(paths[0] + ".fixed", "w", encoding="utf-8") as fh:
            fh.write("".join(out))
    return 1 if findings else 0

CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIBUzCB+qADAgECAgkAz4DCh2tbb+cwCgYIKoZIzj0EAwIwGTEXMBUGA1UEAwwO
d3d3Lnd1emV2LnRlc3QwIBcNMjYxMjE4MDg0MzQ3WhgPMjEyNjExMjQwODQzNDha
MBkxFzAVBgNVBAMMDnd3dy53dXpldi50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEH18cR8U68hqx9lcMcKXv0BbfLVkqtgg/EwoNZS4qrqX62lHF2izAG2sv
FLZu033ywX/9fqszczEFZ2nJ01fxjaMpMCcwJQYDVR0RBB4wHIIOd3d3Lnd1emV2
LnRlc3SCCnd1emV2LnRlc3QwCgYIKoZIzj0EAwIDSAAwRQIhAIfv0Anfrs+3O/pe
uRMNqgMZuR0J7zyzuCiWLQOUC98vAiBWH5QTg9XojUhk7YWu+dX1birZdjR/jc65
U7gQ+fybxw==
-----END CERTIFICATE-----
"""
CERT_DER = base64.b64decode("".join(CERT_PEM.split("-----")[2].split()))
NO_SAN = CERT_DER.replace(SAN_OID, b"\x06\x03\x55\x1d\x12")


if __name__ == "__main__":
    raise SystemExit(run(sys.argv[1:]))
