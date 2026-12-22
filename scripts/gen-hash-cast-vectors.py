#!/usr/bin/env python3
"""Generate the HMAC and four-way SHAKE128 self-test vectors by an independent computation.

No HMAC case NIST publishes has a 14-byte key and a full-length MAC, so the power-up self-tests of
the eleven HMAC functions take their vectors from here. Every hash and SHAKE self-test has a
published case of the shape it needs, so this script generates none of those. The self-tests of the
four-way permutation compute SHAKE128 of four messages at once. The first is that of the SHAKE128
self-test. NIST publishes no other case with a message and an output of its lengths, both longer
than the rate, so the other three come from here.

HMAC is computed as FIPS 198-1 Section 4 states it, on byte strings, over the hash functions of
Python's `hashlib`. The script imports the standard library alone and runs no other program.

The anchors. Each row of `[independent.hmac]` in vendor/nist/MANIFEST.toml names, for one HMAC
function, a row of `[acvp_server.hmac]` and its test case. Before writing or checking anything the
script compares the SHA-256 of each vendored slice with the one its row records, and recomputes
that case, and every case of the `HMAC_key_lengths` row, over their leading `macLen` bits. If an
anchor row is missing, a slice is not the file its row records, a case is not the one its row
names, or a MAC differs, it names the case, exits 1 and writes nothing. The `SHAKE128` row of
`[independent.shake]` names a row of `[fips202_examples]`, which it holds to the same: the file has
the recorded SHA-256, and `hashlib` gives the output of its message.

The outputs:

  vendor/nist/independent/hmac-vectors.json
      for each function, `cast`: a 14-byte key, a 32-byte message and the full MAC; and
      `key_lengths`: the full MAC of the 100-byte message under a key of 14, B, B + 1, 4 x B and
      65,536 bytes, B being the block length. Byte i of that message and of each of those keys is
      i mod 251.
  crates/oxicrypt-test-vectors/src/hmac_casts.rs
      the `cast` vectors as Rust constants.
  crates/oxicrypt-test-vectors/src/shake_casts.rs
      the three further SHAKE128 cases as Rust constants, each with a message and an output of the
      lengths of the anchor.

The keys and messages of the `cast` vectors and the SHAKE128 messages are bytes of a SHA-256 counter
stream over an ASCII tag naming the function and the field, so regeneration is byte-identical.

Usage:
  gen-hash-cast-vectors.py            check the anchors, then write the three files; prints the
                                      SHA-256 for the `HMAC_vectors` row of the manifest
  gen-hash-cast-vectors.py --check    check the anchors, regenerate in memory and compare with the
                                      three files and with the SHA-256 of the row; writes nothing

Exit 0 = pass, 1 = failure.
"""
import argparse
import hashlib
import json
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
VENDOR = REPO / 'vendor' / 'nist'
JSON_FILES = VENDOR / 'acvp-server' / 'gen-val' / 'json-files'
RECORD = VENDOR / 'independent' / 'hmac-vectors.json'
CONSTANTS = REPO / 'crates' / 'oxicrypt-test-vectors' / 'src' / 'hmac_casts.rs'
SHAKE_CONSTANTS = REPO / 'crates' / 'oxicrypt-test-vectors' / 'src' / 'shake_casts.rs'
SOURCE = 'scripts/gen-hash-cast-vectors.py'

SHAKE_ANCHOR = 'SHAKE128_Msg1600'
SHAKE_CASES = 3
KEY_LENGTH_CASES = 18
CAST_KEY_BYTES = 14
CAST_MSG_BYTES = 32
PATTERN_MSG_BYTES = 100
LONGEST_KEY_BYTES = 65536

# Manifest row, ACVP name, hashlib name, block length in bytes (FIPS 180-4 Figure 1; for SHA-3 the
# rate of FIPS 202 Section 6.1).
FUNCTIONS = (
    ('HMAC_SHA_1', 'HMAC-SHA-1', 'sha1', 64),
    ('HMAC_SHA2_224', 'HMAC-SHA2-224', 'sha224', 64),
    ('HMAC_SHA2_256', 'HMAC-SHA2-256', 'sha256', 64),
    ('HMAC_SHA2_384', 'HMAC-SHA2-384', 'sha384', 128),
    ('HMAC_SHA2_512', 'HMAC-SHA2-512', 'sha512', 128),
    ('HMAC_SHA2_512_224', 'HMAC-SHA2-512/224', 'sha512_224', 128),
    ('HMAC_SHA2_512_256', 'HMAC-SHA2-512/256', 'sha512_256', 128),
    ('HMAC_SHA3_224', 'HMAC-SHA3-224', 'sha3_224', 144),
    ('HMAC_SHA3_256', 'HMAC-SHA3-256', 'sha3_256', 136),
    ('HMAC_SHA3_384', 'HMAC-SHA3-384', 'sha3_384', 104),
    ('HMAC_SHA3_512', 'HMAC-SHA3-512', 'sha3_512', 72),
)


def digest(name, data):
    return hashlib.new(name, data).digest()


def hmac(name, block, key, text):
    # FIPS 198-1 Section 4: K0, then H((K0 ^ opad) || H((K0 ^ ipad) || text)).
    k0 = digest(name, key) if len(key) > block else key
    k0 = k0.ljust(block, b'\0')
    inner = digest(name, bytes(b ^ 0x36 for b in k0) + text)
    return digest(name, bytes(b ^ 0x5C for b in k0) + inner)


def matches(name, block, case):
    """Whether HMAC gives the leading `macLen` bits of an ACVP case."""
    mac = bytes.fromhex(case['mac'])
    key = bytes.fromhex(case['key'])
    whole = len(mac) * 8 == case['macLen'] and len(key) * 8 == case['keyLen'] and mac != b''
    return whole and hmac(name, block, key, bytes.fromhex(case['msg']))[: len(mac)] == mac


def anchor(manifest):
    """Return a list of failure strings; empty means every NIST case matched."""
    failures = []
    acvp = manifest['acvp_server']['hmac']
    named = manifest.get('independent', {}).get('hmac', {})
    for row, algorithm, name, block in FUNCTIONS:
        case_row = acvp.get(row)
        if row not in named or case_row is None:
            failures.append(f'{row}: MANIFEST.toml names no anchor case')
            continue
        expected = {'anchor': f'acvp_server.hmac.{row}', 'tcId': case_row['tcId']}
        if named[row] != expected:
            failures.append(f'{row}: the anchor is {named[row]}, not {expected}')
            continue
        data = (JSON_FILES / case_row['dir'] / 'kat-slice.json').read_bytes()
        if hashlib.sha256(data).hexdigest() != case_row.get('slice_sha256'):
            failures.append(f'{row}: its slice does not have the recorded slice_sha256')
            continue
        doc = json.loads(data)
        cases = [(group['tgId'], case) for group in doc['testGroups'] for case in group['tests']]
        if doc['algorithm'] != algorithm or len(cases) != 1:
            failures.append(f'{row}: its slice is not one case of {algorithm}')
            continue
        group, case = cases[0]
        if (group, case['tcId']) != (case_row['tgId'], case_row['tcId']):
            failures.append(f'{row}: its slice holds tgId {group} tcId {case["tcId"]}')
        elif not matches(name, block, case):
            failures.append(f'{row}: tcId {case["tcId"]} does not match')

    lengths = acvp['HMAC_key_lengths']
    data = (JSON_FILES / lengths['dir'] / lengths['file']).read_bytes()
    if hashlib.sha256(data).hexdigest() != lengths['sha256']:
        failures.append('HMAC_key_lengths: its slice does not have the recorded sha256')
    cases = json.loads(data)['tests']
    if len(cases) != KEY_LENGTH_CASES:
        failures.append(f'{len(cases)} key length cases, expected {KEY_LENGTH_CASES}')
    functions = {algorithm: (name, block) for _, algorithm, name, block in FUNCTIONS}
    for case in cases:
        name, block = functions[case['algorithm']]
        if not matches(name, block, case):
            failures.append(f'{case["algorithm"]} tcId {case["tcId"]} does not match')
    return failures


def shake_anchor(manifest):
    """The failures of the SHAKE128 anchor, and its message and output lengths in bytes."""
    row = manifest['fips202_examples'].get(SHAKE_ANCHOR)
    named = manifest.get('independent', {}).get('shake', {}).get('SHAKE128', {})
    if row is None or named.get('anchor') != f'fips202_examples.{SHAKE_ANCHOR}':
        return ['SHAKE128: MANIFEST.toml names no anchor case'], (0, 0)
    data = (VENDOR / row['file']).read_bytes()
    if hashlib.sha256(data).hexdigest() != row['sha256']:
        return [f'{SHAKE_ANCHOR}: its file does not have the recorded sha256'], (0, 0)
    case = json.loads(data)
    msg, out = bytes.fromhex(case['msg']), bytes.fromhex(case['out'])
    lengths = (len(msg), len(out))
    if case['function'] != 'SHAKE128' or lengths != (row['msg_bytes'], row['out_bytes']):
        return [f'{SHAKE_ANCHOR}: its file is not the case its row names'], lengths
    if hashlib.shake_128(msg).digest(len(out)) != out:
        return [f'{SHAKE_ANCHOR} does not match'], lengths
    recorded = (named['cases'], named['msg_bytes'], named['out_bytes'])
    if recorded != (SHAKE_CASES, *lengths):
        return [f'SHAKE128: its row records {recorded}, not {(SHAKE_CASES, *lengths)}'], lengths
    return [], lengths


def stream(tag, length):
    """`length` bytes of SHA-256(tag || counter) for counter = 0, 1, ... as 4-byte big-endian."""
    out = b''
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(tag.encode('ascii') + counter.to_bytes(4, 'big')).digest()
        counter += 1
    return out[:length]


def pattern(length):
    return bytes(i % 251 for i in range(length))


def generate():
    vectors = []
    for row, algorithm, name, block in FUNCTIONS:
        key = stream(f'hmac-vectors/{algorithm}/key', CAST_KEY_BYTES)
        msg = stream(f'hmac-vectors/{algorithm}/msg', CAST_MSG_BYTES)
        text = pattern(PATTERN_MSG_BYTES)
        vectors.append(
            {
                'row': row,
                'algorithm': algorithm,
                'cast': {
                    'key': key.hex(),
                    'msg': msg.hex(),
                    'mac': hmac(name, block, key, msg).hex(),
                },
                'key_lengths': [
                    {'key_len': n, 'mac': hmac(name, block, pattern(n), text).hex()}
                    for n in (CAST_KEY_BYTES, block, block + 1, 4 * block, LONGEST_KEY_BYTES)
                ],
            }
        )
    return vectors


def record(vectors):
    doc = {
        'description': 'HMAC (FIPS 198-1) vectors. Not issued by NIST: computed over the hash '
                       'functions of the Python standard library, which share no code with the '
                       'module. Byte i of the key and of the 100-byte message of each '
                       '`key_lengths` entry is i mod 251.',
        'source': SOURCE,
        'vectors': vectors,
    }
    return (json.dumps(doc, indent=2) + '\n').encode('ascii')


def constants(vectors):
    lines = [
        '// SPDX-License-Identifier: Apache-2.0 OR MIT',
        '//',
        f'// @generated by {SOURCE} — DO NOT EDIT MANUALLY.',
        '//',
        '// The self-test vectors of the HMAC functions: the `cast` entries of',
        '// vendor/nist/independent/hmac-vectors.json. NIST does not issue them.',
    ]
    for vector in vectors:
        for field, what in (('key', 'key'), ('msg', 'message'), ('mac', 'MAC')):
            data = bytes.fromhex(vector['cast'][field])
            lines += [
                '',
                f'/// {vector["algorithm"]} {what} of the power-up self-test.',
                f'pub const {vector["row"]}_{field.upper()}: [u8; {len(data)}] = [',
            ]
            for at in range(0, len(data), 12):
                lines.append('    ' + ' '.join(f'0x{b:02x},' for b in data[at : at + 12]))
            lines.append('];')
    return ('\n'.join(lines) + '\n').encode('utf-8')


def shake_constants(msg_bytes, out_bytes):
    lines = [
        '// SPDX-License-Identifier: Apache-2.0 OR MIT',
        '//',
        f'// @generated by {SOURCE} — DO NOT EDIT MANUALLY.',
        '//',
        '// The SHAKE128 cases of the four-way permutation self-tests beside that of',
        '// `SHAKE128_MSG`. NIST does not issue them.',
    ]
    msgs = [stream(f'shake128-x4/{i}/msg', msg_bytes) for i in range(1, SHAKE_CASES + 1)]
    outs = [hashlib.shake_128(msg).digest(out_bytes) for msg in msgs]
    for name, what, values in (('MSGS', 'messages', msgs), ('OUTS', 'outputs', outs)):
        lines += [
            '',
            f'/// The {what} of the second, third and fourth SHAKE128 case.',
            f'pub const SHAKE128_X4_{name}: [[u8; {len(values[0])}]; {len(values)}] = [',
        ]
        for value in values:
            lines.append('    [')
            for at in range(0, len(value), 12):
                lines.append('        ' + ' '.join(f'0x{b:02x},' for b in value[at : at + 12]))
            lines.append('    ],')
        lines.append('];')
    return ('\n'.join(lines) + '\n').encode('utf-8')


def main():
    parser = argparse.ArgumentParser(description='Generate or check the self-test vectors.')
    parser.add_argument('--check', action='store_true',
                        help='compare the regenerated vectors with the files on disk; write nothing')
    args = parser.parse_args()

    manifest = tomllib.loads((VENDOR / 'MANIFEST.toml').read_text())
    failures = anchor(manifest)
    shake_failures, shake_lengths = shake_anchor(manifest)
    failures += shake_failures
    if failures:
        print('gen-hash-cast-vectors: NIST anchor FAILED', file=sys.stderr)
        for failure in failures:
            print(f'  - {failure}', file=sys.stderr)
        return 1
    print(f'gen-hash-cast-vectors: {len(FUNCTIONS)} anchor cases and {KEY_LENGTH_CASES} key '
          f'length cases of ACVP-Server and the FIPS 202 example {SHAKE_ANCHOR} matched')

    vectors = generate()
    files = (
        (RECORD, record(vectors)),
        (CONSTANTS, constants(vectors)),
        (SHAKE_CONSTANTS, shake_constants(*shake_lengths)),
    )
    sha256 = hashlib.sha256(files[0][1]).hexdigest()
    if not args.check:
        for path, data in files:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            print(f'gen-hash-cast-vectors: wrote {path.relative_to(REPO)}')
        print(f'gen-hash-cast-vectors: HMAC_vectors sha256 = "{sha256}"')
        return 0

    for path, data in files:
        if not path.is_file() or path.read_bytes() != data:
            failures.append(f'{path.relative_to(REPO)} differs from the regenerated vectors; '
                            f'run {SOURCE} to rewrite it')
    if manifest['independent']['hmac'].get('HMAC_vectors', {}).get('sha256') != sha256:
        failures.append(f'the `HMAC_vectors` row of MANIFEST.toml does not have sha256 {sha256}')
    for failure in failures:
        print(f'FAIL: {failure}', file=sys.stderr)
    if not failures:
        print(f'gen-hash-cast-vectors: the {len(files)} files are up to date')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
