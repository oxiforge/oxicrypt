#!/usr/bin/env python3
"""Checks that every vector a TLS 1.2 C test compares with is the value of
the slot it names.

    check-tls12-vectors.py <test.c> <kat-slice.json> <independent-vectors.json>

The test names each vector in a define of one of two forms:

    #define ACVP_<tcId>_<FIELD> "<hex>"
        the field of that case in the NIST ACVP sample file;
    #define INDEPENDENT_SHA<bits>_PMS<n>_<FIELD> "<hex>"
        the field of the first vector of that hash with an n-byte
        pre-master secret and a 256-byte key block in the independently
        computed vector file.

<FIELD> is PRE_MASTER_SECRET, SESSION_HASH, CLIENT_RANDOM, SERVER_RANDOM,
MASTER_SECRET or KEY_BLOCK. The test must define every field of the six
ACVP cases in ACVP_CASES and of the three hashes at each pre-master secret
length in INDEPENDENT_PMS_LENS, each exactly once, and no
other quoted hexadecimal string of 24 digits or more, and ACVP_CASES must be
the first case of each group of the sample file, in group order. Exits 0
when every define equals its slot, 1 otherwise, naming each difference.
"""

import json
import re
import sys

# The first case of each of the six groups: 64-byte key blocks for
# SHA2-256, SHA2-384 and SHA2-512, then 128-byte key blocks for the same.
ACVP_CASES = (1, 21, 41, 61, 81, 101)
HASHES = {"SHA256": "SHA2-256", "SHA384": "SHA2-384", "SHA512": "SHA2-512"}
# One byte, which the extended master secret refuses; 14 bytes, the shortest
# it accepts; the length every ACVP case uses; and one byte over the
# 128-byte block of SHA-384 and SHA-512, past which HMAC hashes its key.
INDEPENDENT_PMS_LENS = (1, 14, 48, 129)
FIELDS = {
    "PRE_MASTER_SECRET": ("preMasterSecret", "pre_master_secret"),
    "SESSION_HASH": ("sessionHash", "session_hash"),
    "CLIENT_RANDOM": ("clientRandom", "client_random"),
    "SERVER_RANDOM": ("serverRandom", "server_random"),
    "MASTER_SECRET": ("masterSecret", "master_secret"),
    "KEY_BLOCK": ("keyBlock", "key_block"),
}
DEFINE = re.compile(r'^#define ((?:ACVP|INDEPENDENT)_[A-Z0-9_]+) "([0-9A-Fa-f]+)"$')
LONG_HEX = re.compile(r'"[0-9A-Fa-f]{24,}"')


def main() -> int:
    if len(sys.argv) != 4:
        print(
            "usage: check-tls12-vectors.py <test.c> <kat-slice.json> <independent-vectors.json>",
            file=sys.stderr,
        )
        return 1
    source, kat_path, independent_path = sys.argv[1:]
    with open(kat_path) as f:
        groups = json.load(f)["testGroups"]
    kat = {t["tcId"]: t for g in groups for t in g["tests"]}
    firsts = tuple(g["tests"][0]["tcId"] for g in groups)
    if firsts != ACVP_CASES:
        print(f"check-tls12-vectors: {kat_path}: the first cases of its groups are {firsts}")
        return 1
    with open(independent_path) as f:
        independent = {}
        for v in json.load(f)["vectors"]:
            if v["key_block_len"] == 256:
                independent.setdefault((v["hash"], v["pre_master_secret_len"]), v)

    want = {}
    for tc in ACVP_CASES:
        for field, (acvp_key, _) in FIELDS.items():
            want[f"ACVP_{tc}_{field}"] = kat[tc][acvp_key]
    for name, hash_alg in HASHES.items():
        for n in INDEPENDENT_PMS_LENS:
            for field, (_, key) in FIELDS.items():
                want[f"INDEPENDENT_{name}_PMS{n}_{field}"] = independent[(hash_alg, n)][key]

    errors = []
    got = {}
    with open(source) as f:
        for number, line in enumerate(f, 1):
            line = line.rstrip("\n")
            m = DEFINE.match(line)
            if m:
                name = m.group(1)
                if name in got:
                    errors.append(f"line {number}: {name} is defined twice")
                got[name] = m.group(2)
            elif LONG_HEX.search(line):
                errors.append(f"line {number}: a hexadecimal string outside a vector define")

    for name in sorted(set(want) - set(got)):
        errors.append(f"{name} is not defined")
    for name in sorted(set(got) - set(want)):
        errors.append(f"{name} names no slot")
    for name in sorted(set(want) & set(got)):
        if got[name].lower() != want[name].lower():
            errors.append(f"{name} differs from its slot")

    if errors:
        for e in errors:
            print(f"check-tls12-vectors: {source}: {e}")
        return 1
    print(f"check-tls12-vectors: {len(got)} vectors equal their slots")
    return 0


if __name__ == "__main__":
    sys.exit(main())
