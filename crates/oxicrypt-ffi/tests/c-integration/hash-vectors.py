#!/usr/bin/env python3
"""Write the vectors of test_hash_known_answers.c as a C header.

Usage: hash-vectors.py <repository>/vendor/nist > hash_vectors.h

Every vector is read from a vendored file, none is typed in:

- the digests and SHAKE outputs, one case NIST issued for each function: the CAVP long-message case
  whose length vendor/nist/MANIFEST.toml records for a SHA-2 function, the ACVP case for a SHA-3 or
  SHAKE function, and the FIPS 202 example of 1,600 bits for SHAKE;
- the MACs, every case of the function in HMAC-key-lengths/kat-slice.json, whose MAC is truncated, and
  independent/hmac-vectors.json: a 14-byte key, and keys of 14, B, B + 1, 4 x B and 65,536 bytes, B
  being the block length.

Exits 1 if a function ends up without a vector or a source does not have the expected form.
"""
import json
import sys
import tomllib
from pathlib import Path

VENDOR = Path(sys.argv[1])
JSON_FILES = VENDOR / 'acvp-server' / 'gen-val' / 'json-files'
MANIFEST = tomllib.loads((VENDOR / 'MANIFEST.toml').read_text())

SHA2 = {
    'oxi_sha224': 'SHA_224',
    'oxi_sha256': 'SHA_256',
    'oxi_sha384': 'SHA_384',
    'oxi_sha512': 'SHA_512',
    'oxi_sha512_224': 'SHA_512_224',
    'oxi_sha512_256': 'SHA_512_256',
}
KECCAK = {
    'oxi_sha3_224': 'SHA3-224-2.0',
    'oxi_sha3_256': 'SHA3-256-2.0',
    'oxi_sha3_384': 'SHA3-384-2.0',
    'oxi_sha3_512': 'SHA3-512-2.0',
    'oxi_shake128': 'SHAKE-128-FIPS202',
    'oxi_shake256': 'SHAKE-256-FIPS202',
}
HMAC = {
    'oxi_hmac_sha256': 'HMAC-SHA2-256',
    'oxi_hmac_sha384': 'HMAC-SHA2-384',
    'oxi_hmac_sha512': 'HMAC-SHA2-512',
    'oxi_hmac_sha3_224': 'HMAC-SHA3-224',
    'oxi_hmac_sha3_256': 'HMAC-SHA3-256',
    'oxi_hmac_sha3_384': 'HMAC-SHA3-384',
    'oxi_hmac_sha3_512': 'HMAC-SHA3-512',
}
PATTERN_KEY_MESSAGE_BYTES = 100

arrays = []
rows = []


def array(data):
    """Declare `data` and return its name."""
    name = f'V{len(arrays)}'
    body = ','.join(str(b) for b in data) or '0'
    arrays.append(f'static const uint8_t {name}[] = {{{body}}};')
    return name


def add(function, source, key, message, output):
    """Append a row. `key` is bytes, or a length of the byte pattern i mod 251."""
    if isinstance(key, int):
        key_ref, key_len = 'PATTERN', key
        message_ref, message_len = 'PATTERN', message
    else:
        key_ref, key_len = array(key), len(key)
        message_ref, message_len = array(message), len(message)
    rows.append(
        f'    {{"{function}", "{source}", {key_ref}, {key_len}, {message_ref}, {message_len}, '
        f'{array(output)}, {len(output)}}},'
    )


def cavp(function, row):
    """The case of `len_bits` bits in a CAVP long-message file."""
    entry = MANIFEST['cavp_shs']['vectors'][row]
    lines = [line.strip() for line in (VENDOR / entry['file']).read_text().splitlines()]
    at = lines.index(f'Len = {entry["len_bits"]}')
    message, digest = lines[at + 1], lines[at + 2]
    assert message.startswith('Msg = ') and digest.startswith('MD = ')
    message = bytes.fromhex(message.removeprefix('Msg = '))
    assert len(message) * 8 == entry['len_bits']
    add(function, f'CAVP {entry["len_bits"]} bits', b'', message, bytes.fromhex(digest[5:]))


def acvp(function, directory):
    """The one case of an ACVP slice."""
    document = json.loads((JSON_FILES / directory / 'kat-slice.json').read_text())
    [group] = document['testGroups']
    [case] = group['tests']
    message = bytes.fromhex(case['msg'])
    assert len(message) * 8 == case['len']
    add(function, f'ACVP tcId {case["tcId"]}', b'', message, bytes.fromhex(case['md']))


def main():
    for function, row in SHA2.items():
        cavp(function, row)
    for function, directory in KECCAK.items():
        acvp(function, directory)
    for function, name in (('oxi_shake128', 'SHAKE128'), ('oxi_shake256', 'SHAKE256')):
        example = json.loads((VENDOR / 'fips202-examples' / f'{name}_Msg1600.json').read_text())
        message, output = bytes.fromhex(example['msg']), bytes.fromhex(example['out'])
        assert len(message) == 200 and len(output) == 512
        add(function, 'FIPS 202 example, 1600 bits', b'', message, output)

    issued = json.loads((JSON_FILES / 'HMAC-key-lengths' / 'kat-slice.json').read_text())['tests']
    computed = json.loads((VENDOR / 'independent' / 'hmac-vectors.json').read_text())['vectors']
    for function, algorithm in HMAC.items():
        cases = [case for case in issued if case['algorithm'] == algorithm]
        assert cases, f'no NIST case for {algorithm}'
        for case in cases:
            key = bytes.fromhex(case['key'])
            assert len(key) * 8 == case['keyLen'] >= 112
            mac = bytes.fromhex(case['mac'])
            assert len(mac) * 8 == case['macLen']
            add(function, f'ACVP tcId {case["tcId"]}', key, bytes.fromhex(case['msg']), mac)
        [vector] = [vector for vector in computed if vector['algorithm'] == algorithm]
        cast = {field: bytes.fromhex(value) for field, value in vector['cast'].items()}
        assert len(cast['key']) == 14
        add(function, 'independent, 14-byte key', cast['key'], cast['msg'], cast['mac'])
        lengths = [entry['key_len'] for entry in vector['key_lengths']]
        assert lengths[0] == 14 and lengths[-1] == 65536 and len(lengths) == 5
        for entry in vector['key_lengths']:
            source = f'independent, {entry["key_len"]}-byte key'
            mac = bytes.fromhex(entry['mac'])
            add(function, source, entry['key_len'], PATTERN_KEY_MESSAGE_BYTES, mac)

    print('/* Written by hash-vectors.py. */')
    print('#include <stdint.h>')
    print('/* Byte i is i mod 251; the test fills it before it uses a row. */')
    print('static uint8_t PATTERN[65536];')
    print('\n'.join(arrays))
    print('static const struct {')
    print('    const char *function, *source;')
    print('    const uint8_t *key; uintptr_t key_len;')
    print('    const uint8_t *message; uintptr_t message_len;')
    print('    const uint8_t *output; uintptr_t output_len;')
    print('} VECTORS[] = {')
    print('\n'.join(rows))
    print('};')


main()
