#!/usr/bin/env python3
"""Write the vectors of test_rsa_verify.c as a C header.

Usage: rsa-vectors.py <repository>/vendor/nist > rsa_vectors.h

One row for each RSA verification function: the first case of the function's
vendored ACVP file whose signature NIST gives as valid. No value is typed in.

Exits 1 if a file has no such case, or a group of another scheme, size, hash
or salt length than its function's.
"""
import json
import sys
from pathlib import Path

DIRECTORY = 'acvp-server/gen-val/json-files/RSA-sigVer-FIPS186-5'
VECTORS = Path(sys.argv[1]) / DIRECTORY

arrays = []
rows = []


def array(data):
    """Declare `data` and return its name."""
    name = f'V{len(arrays)}'
    arrays.append(f'static const uint8_t {name}[] = {{{",".join(str(b) for b in data)}}};')
    return name


def add(scheme, bits, digest):
    """The row of one function."""
    name = f'{scheme}-{bits}-sha{digest}-slice.json'
    if name == 'pkcs1-2048-sha256-slice.json':
        name = 'kat-slice.json'
    pss = scheme == 'pss'
    for group in json.loads((VECTORS / name).read_text())['testGroups']:
        assert group['sigType'] == ('pss' if pss else 'pkcs1v1.5'), name
        assert group['modulo'] == bits and group['hashAlg'] == f'SHA2-{digest}', name
        assert not pss or group['saltLen'] == digest // 8, name
        for case in group['tests']:
            if case['testPassed']:
                n, message, signature = (
                    bytes.fromhex(value) for value in (group['n'], case['message'], case['signature'])
                )
                assert len(n) == len(signature) == bits // 8 and message, name
                function = f'oxi_rsa_{"pss" if pss else "pkcs1_v15"}_verify_{bits}_sha{digest}'
                rows.append(
                    f'    {{"{function}", {function}, "{name} tcId {case["tcId"]}", {array(n)}, {len(n)}, '
                    f'0x{group["e"]}, {array(message)}, {len(message)}, {array(signature)}}},'
                )
                return
    sys.exit(f'{name}: no valid signature')


def main():
    for scheme in ('pkcs1', 'pss'):
        for bits in (2048, 3072, 4096):
            for digest in (256, 384, 512):
                add(scheme, bits, digest)
    print('/* Written by rsa-vectors.py. */')
    print('#include "oxicrypt.h"')
    print('#include <stdint.h>')
    print('\n'.join(arrays))
    print('static const struct {')
    print('    const char *function;')
    print('    int (*verify)(const uint8_t *n, uint64_t e, const uint8_t *message, uintptr_t message_len,')
    print('                  const uint8_t *signature);')
    print('    const char *source;')
    print('    /* The modulus and the signature are n_len bytes each. */')
    print('    const uint8_t *n; uintptr_t n_len; uint64_t e;')
    print('    const uint8_t *message; uintptr_t message_len; const uint8_t *signature;')
    print('} VECTORS[] = {')
    print('\n'.join(rows))
    print('};')


main()
