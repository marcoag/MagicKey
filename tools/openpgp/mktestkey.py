#!/usr/bin/env python3
"""Makes the RSA test vectors of tests/host/test_openpgp.c.

Runs openssl to make an RSA 2048 key, to sign a fixed message with it
(PKCS#1 v1.5, SHA-256) and prints C arrays: the key in the parts an
OpenPGP card takes at import, the modulus and the signature.

    tools/openpgp/mktestkey.py > /tmp/vectors.h

Every run gives a new key; the arrays in the test are one such output.
"""
import re
import subprocess
import sys
import tempfile

MESSAGE = b"sample"


def run(*args, data=None):
    return subprocess.run(args, input=data, check=True,
                          stdout=subprocess.PIPE).stdout


def field(text, name):
    m = re.search(name + r":\n((?:\s+[0-9a-f:]+\n)+)", text)
    value = bytes.fromhex(re.sub(r"[\s:]", "", m.group(1)))
    return value.lstrip(b"\0")


def array(name, value):
    lines = []
    for i in range(0, len(value), 12):
        lines.append("\t" + " ".join("0x%02x," % b for b in value[i:i + 12]))
    return "static const uint8_t %s[%d] = {\n%s\n};\n" % (
        name, len(value), "\n".join(lines))


def main():
    with tempfile.NamedTemporaryFile(suffix=".pem") as key:
        run("openssl", "genrsa", "-out", key.name, "2048")
        text = run("openssl", "rsa", "-in", key.name, "-noout",
                   "-text").decode()
        sig = run("openssl", "dgst", "-sha256", "-sign", key.name,
                  data=MESSAGE)
    out = [array("rsa_n", field(text, "modulus")),
           array("rsa_p", field(text, "prime1")),
           array("rsa_q", field(text, "prime2")),
           array("rsa_dp", field(text, "exponent1")),
           array("rsa_dq", field(text, "exponent2")),
           array("rsa_iq", field(text, "coefficient")),
           "/* PKCS#1 v1.5 signature over SHA-256(\"sample\") */\n" +
           array("rsa_sig_sample", sig)]
    sys.stdout.write("\n".join(out))


if __name__ == "__main__":
    main()
