#!/usr/bin/env python3
"""Worst-case stack depth of the OpenPGP applet on the target.

Build the firmware with stack usage files, then run this on the result:

    make BUILD_DIR=build-su OPT="-Os -fstack-usage"
    PREFIX=/path/to/riscv-none-embed- tools/openpgp/stackdepth.py build-su

The frame sizes come from the .su files of the compiler, the calls from
the relocations in the object files (objdump -dr), so static functions
of the same name in different files are kept apart. Calls through
pointers cannot be seen there; the ones below the applet are listed in
INDIRECT. A function with an indirect jump that is not listed is
reported, so that the table does not silently go stale. Functions without
a .su file (C library, WCH library) count as 0 and are reported too.

Printed are the deepest chains of calls, in bytes.
"""
import collections
import os
import re
import subprocess
import sys

OBJDUMP = os.environ.get("PREFIX", "riscv-none-embed-") + "objdump"

HASH = ["br_sha1_init", "br_sha1_update", "br_sha1_out",
        "br_sha224_init", "br_sha224_update", "br_sha224_out",
        "br_sha256_init", "br_sha256_out", "br_sha384_init",
        "br_sha384_update", "br_sha384_out", "br_sha512_init",
        "br_sha512_out", "br_sha1_state", "br_sha224_state",
        "br_sha384_state", "br_sha1_set_state", "br_sha224_set_state",
        "br_sha384_set_state"]
P256 = ["ec_p256_m31.o:api_mul", "ec_p256_m31.o:api_mulgen",
        "ec_p256_m31.o:api_order", "ec_p256_m31.o:api_generator"]
X25519 = ["ec_c25519_m31.o:api_mul", "ec_c25519_m31.o:api_mulgen",
          "ec_c25519_m31.o:api_order", "ec_c25519_m31.o:api_generator"]
KEYGEN_RNG = ["key.o:keygen_rng_generate"]

# Function -> what it reaches through a pointer. An empty list: the
# indirect jump is a switch table or a call that leads nowhere deeper.
INDIRECT = {
    # the way to the applet
    "ccid_task": ["openpgp.o:openpgp_process", "openpgp.o:openpgp_select",
                  "openpgp.o:session_reset"],
    "ccid.o:card_reset": ["openpgp.o:session_reset"],
    # callbacks of the applet
    "key.o:template_walk": ["key.o:rsa_take", "key.o:ec_take"],
    "key.o:rsa_take": [],
    "ui.o:render": [],
    "ui_confirm": ["openpgp_keepalive"],
    "openpgp.o:card_reset": [],
    "openpgp.o:do_value": [],
    "openpgp.o:openpgp_process": [],
    "key.o:ec_store": P256 + X25519,
    "key.o:ecdh": P256 + X25519,
    "key.o:p256_scalar_valid": P256,
    "openpgp_key_decipher": P256 + X25519,
    "openpgp_key_generate": P256 + X25519,
    "openpgp_key_import": P256 + X25519,
    # BearSSL: random numbers for the key generators
    "br_rsa_i31_keygen_inner": KEYGEN_RNG,
    "rsa_i31_keygen_inner.o:mkrand": KEYGEN_RNG,
    "rsa_i31_keygen_inner.o:mkprime": KEYGEN_RNG,
    "rsa_i31_keygen_inner.o:miller_rabin": KEYGEN_RNG,
    "br_ec_keygen": ["crypto_rng.o:prng_generate"] + P256 + X25519,
    # BearSSL: curves and hash functions behind their classes
    "br_ec_compute_pub": P256 + X25519,
    "br_ecdsa_i31_sign_raw": P256 + HASH,
    "br_hmac_key_init": HASH,
    "hmac.o:process_key": HASH,
    "br_hmac_init": HASH,
    "br_hmac_update": HASH,
    "br_hmac_out": HASH,
    "br_hmac_drbg_init": HASH,
    "br_hmac_drbg_generate": HASH,
    "br_hmac_drbg_update": HASH,
}

# Recursion: how often a function may be on one path
REPEAT = {"openpgp.o:do_value": 3, "openpgp.o:put_do": 2}

ENTRIES = [
    ("main loop down to the applet", "main", "openpgp.o:openpgp_process"),
    ("interrupt: display and tick", "TMR0_IRQHandler", None),
    ("interrupt: USB", "USB_IRQHandler", None),
    ("applet, any command", "openpgp.o:openpgp_process", None),
    ("sign, authenticate", "openpgp_key_sign", None),
    ("decipher", "openpgp_key_decipher", None),
    ("generate", "openpgp_key_generate", None),
    ("import", "openpgp_key_import", None),
    ("read public key", "openpgp_key_public", None),
    ("GET DATA", "openpgp.o:do_value", None),
    ("PIN check", "pin_verify", None),
    ("touch", "ui_confirm", None),
    ("random numbers", "rng_bytes", None),
    ("store write", "store_write", None),
    ("wiping the stack", "key.o:stack_wipe", None),
    ("BearSSL RSA private", "br_rsa_i31_private", None),
    ("BearSSL RSA public", "br_rsa_i31_public", None),
    ("BearSSL RSA keygen", "br_rsa_i31_keygen", None),
    ("BearSSL RSA modulus", "br_rsa_i31_compute_modulus", None),
    ("BearSSL ECDSA P-256", "br_ecdsa_i31_sign_raw", None),
    ("BearSSL P-256 multiply", "ec_p256_m31.o:api_mul", None),
    ("BearSSL X25519 multiply", "ec_c25519_m31.o:api_mul", None),
]


def base(name):
    """Name of a function without the suffixes of compiler clones."""
    return re.sub(r"\.(constprop|isra|part|cold)(\.\d+)?", "", name)


def read_object(path, graph, sizes, indirect, is_global):
    obj = os.path.basename(path)
    su = path[:-2] + ".su"
    local_sizes = {}
    if os.path.exists(su):
        for line in open(su):
            where, size, _ = line.rstrip("\n").split("\t")
            name = base(where.split(":")[-1])
            local_sizes[name] = max(local_sizes.get(name, 0), int(size))

    syms = subprocess.run([OBJDUMP, "-t", path], check=True,
                          stdout=subprocess.PIPE).stdout.decode()
    kinds = {}
    for line in syms.splitlines():
        m = re.match(r"[0-9a-f]+ (.)......\s+\S+\s+[0-9a-f]+\s+(?:\.hidden )?(\S+)$",
                     line)
        if m and " F " in line:
            kinds[base(m.group(2))] = m.group(1)

    def node(name):
        name = base(name)
        if name.startswith(".text."):
            name = name[6:]
        if kinds.get(name) == "l":
            return obj + ":" + name
        return name

    for name, size in local_sizes.items():
        sizes[node(name)] = size
    for name, kind in kinds.items():
        if kind != "l":
            is_global.add(name)

    text = subprocess.run([OBJDUMP, "-dr", path], check=True,
                          stdout=subprocess.PIPE).stdout.decode()
    func = None
    after_call = False
    for line in text.splitlines():
        m = re.match(r"[0-9a-f]+ <(.+)>:$", line)
        if m:
            if not m.group(1).startswith(".L"):
                func = node(m.group(1))
                graph[func]
                after_call = False
            continue
        if func is None:
            continue
        m = re.match(r"\s+[0-9a-f]+: (R_RISCV_\w+)\s+(\S+?)(\+0x[0-9a-f]+)?$",
                     line)
        if m:
            kind, sym = m.group(1), m.group(2)
            if kind in ("R_RISCV_CALL", "R_RISCV_CALL_PLT", "R_RISCV_JAL",
                        "R_RISCV_RVC_JUMP") and not sym.startswith(".L"):
                target = node(sym)
                if target != func:
                    graph[func].add(target)
                if kind.startswith("R_RISCV_CALL"):
                    after_call = True
            continue
        m = re.match(r"\s+[0-9a-f]+:\s+[0-9a-f]+\s+(\S+)", line)
        if not m:
            continue
        if m.group(1) in ("jalr", "jr"):
            if not after_call:
                indirect.add(func)
            after_call = False
        elif m.group(1) != "auipc":
            after_call = False


def callees(func, graph):
    out = set(graph.get(func, ()))
    out.update(INDIRECT.get(func, ()))
    return out


def deepest(func, goal, graph, sizes, onpath):
    """Deepest chain from func; with a goal, the deepest that ends there."""
    if func == goal:
        return 0, [func]
    if onpath[func] >= REPEAT.get(func, 1):
        return (None if goal else 0), []
    onpath[func] += 1
    best, chain = (None if goal else 0), []
    for callee in callees(func, graph):
        if callee not in graph:
            continue
        depth, sub = deepest(callee, goal, graph, sizes, onpath)
        if depth is not None and (best is None or depth > best or not chain):
            if depth >= (best or 0):
                best, chain = depth, sub
    onpath[func] -= 1
    if best is None:
        return None, []
    return sizes.get(func, 0) + best, [func] + chain


def reachable(func, graph, seen):
    if func in seen or func not in graph:
        return
    seen.add(func)
    for callee in callees(func, graph):
        reachable(callee, graph, seen)


def main():
    build = sys.argv[1] if len(sys.argv) > 1 else "build-su"
    graph = collections.defaultdict(set)
    sizes, indirect, is_global = {}, set(), set()
    for root, _, files in os.walk(build):
        if os.sep + "host" in root:
            continue
        for name in sorted(files):
            if name.endswith(".o"):
                read_object(os.path.join(root, name), graph, sizes,
                            indirect, is_global)
    sys.setrecursionlimit(10000)

    for title, entry, goal in ENTRIES:
        if entry not in graph:
            print("%-30s (not found)" % title)
            continue
        depth, chain = deepest(entry, goal, graph, sizes,
                               collections.defaultdict(int))
        if goal:
            chain = chain[:-1]
        print("%-30s %5d  %s" % (title, depth or 0, " > ".join(
            "%s(%d)" % (f.split(":")[-1], sizes.get(f, 0)) for f in chain)))

    seen = set()
    reachable("openpgp.o:openpgp_process", graph, seen)
    unknown = sorted(f for f in seen if f in indirect and f not in INDIRECT)
    nosize = sorted(c for f in seen for c in callees(f, graph)
                    if c not in sizes)
    if unknown:
        print("\nindirect jumps not in the table:", ", ".join(unknown))
    if nosize:
        print("\nno frame size known, counted as 0:",
              ", ".join(sorted(set(nosize))))


if __name__ == "__main__":
    main()
