#!/usr/bin/env python3
"""Writes the subset of the independent vectors that the product's tests run.

    sh fetch.sh
    python subset.py

It reads the files that fetch.sh downloads at pinned commits, refuses one
whose SHA-256 is not in SHA256SUMS, and writes
results/vectors/external-identity.txt and external-session.txt. The same
files give the same output. `--all` takes every case instead of a subset.

One case is one line: the primitive, the number of the case in its file
(tcId, or the line in the CCTV list), the result the source states, its
flags joined by commas, and the fields, in hexadecimal. "-" is an empty
field. An output that a test computes is given as its SHA-256.

The choice: cases are grouped by result, flags and, for ML-KEM, whose cases
carry few flags, by comment; digits in a comment do not count. Of each
group the first and the last case are taken, or as many as the table below
says, at equal distances.
"""

import gzip
import hashlib
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE.parent / "results" / "vectors"
EVERY = "--all" in sys.argv[1:]

SUMS = dict(
    reversed(line.split(" *")) for line in (HERE / "SHA256SUMS").read_text().splitlines()
)


def read(name):
    data = (HERE / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != SUMS[name]:
        sys.exit(f"{name} is not the pinned file: run fetch.sh")
    return data


def spread(items, count):
    """`count` of the items at equal distances, the first and last included."""
    if EVERY or len(items) <= count:
        return items
    return [items[i * (len(items) - 1) // (count - 1)] for i in range(count)]


def choose(name, count, by_comment=False):
    groups = {}
    for group in json.loads(read(name))["testGroups"]:
        for test in group["tests"]:
            comment = re.sub("[0-9]+", "", test.get("comment", "")) if by_comment else ""
            key = (test["result"], tuple(sorted(test.get("flags", []))), comment)
            groups.setdefault(key, []).append((group, test))
    chosen = [case for cases in groups.values() for case in spread(cases, count)]
    return sorted(chosen, key=lambda case: case[1]["tcId"])


def digest(text):
    return hashlib.sha256(bytes.fromhex(text)).hexdigest()


def line(primitive, test, *fields):
    flags = ",".join(test.get("flags", [])) or "-"
    head = [primitive, str(test["tcId"]), test["result"], flags]
    return " ".join(head + [field or "-" for field in fields])


def identity():
    for group, t in choose("ed25519_test.json", 4):
        yield line("ed25519", t, group["publicKey"]["pk"], t["msg"], t["sig"])
    for group, t in choose("mldsa_65_verify_test.json", 2):
        yield line("mldsa65-verify", t, group["publicKey"], t.get("ctx"), t["msg"], t["sig"])
    for group, t in choose("mldsa_65_sign_seed_test.json", 4):
        # Not the cases of the internal interface, which signs a digest the
        # caller made, nor those with a seed or a context of a wrong length.
        if t["result"] == "valid" and "Internal" not in t["flags"]:
            yield line(
                "mldsa65-sign", t, group["privateSeed"], t.get("ctx"), t.get("rnd"), t["msg"],
                digest(group["publicKey"]), digest(t["sig"]),
            )


def session():
    for _, t in choose("x25519_test.json", 4):
        yield line("x25519", t, t["private"], t["public"], t["shared"])
    for group, t in choose("chacha20_poly1305_test.json", 4):
        if group["ivSize"] == 96:
            yield line(
                "chacha20poly1305", t, t["key"], t["iv"], t["aad"], t["msg"], t["ct"] + t["tag"]
            )
    for _, t in choose("mlkem_1024_keygen_seed_test.json", 8):
        yield line("mlkem1024-keygen", t, t["seed"], digest(t["ek"]))
    for _, t in choose("mlkem_1024_encaps_test.json", 2, by_comment=True):
        valid = t["result"] == "valid"
        yield line("mlkem1024-encaps", t, t["ek"], t["m"], digest(t["c"]) if valid else "", t["K"])
    for _, t in choose("mlkem_1024_test.json", 2, by_comment=True):
        yield line("mlkem1024-decaps", t, t["seed"], t["c"], t["K"])
    keys = gzip.decompress(read("cctv_mlkem1024_modulus.txt.gz")).decode().split()
    for number, key in spread(list(enumerate(keys, 1)), 8):
        yield f"mlkem1024-modulus {number} invalid CCTV {key}"


def write(name, primitives, lines):
    text = f"""\
# {primitives}: cases of Wycheproof and CCTV, at the commits named in
# research/pq-lab/vectors/fetch.sh, chosen and converted by
# research/pq-lab/vectors/subset.py, which describes the format.
# Wycheproof is under the Apache License 2.0 (LICENSE-wycheproof), the CCTV
# list of ML-KEM keys under CC0 1.0.
"""
    (OUT / name).write_text(text + "\n".join(lines) + "\n", encoding="ascii", newline="\n")


write("external-identity.txt", "Ed25519 and ML-DSA-65", identity())
write("external-session.txt", "X25519, ChaCha20-Poly1305 and ML-KEM-1024", session())
