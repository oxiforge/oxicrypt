#!/usr/bin/env python3
"""Generate the TLS 1.2 AES-GCM record vectors and the long AES-GCM vectors, independently.

The script holds its own AES and GHASH, written from the standards, and shares no code with the
module. It imports `argparse`, `json`, `struct` and `sys` alone and runs no other program.

  - AES encryption: FIPS 197 Section 5.1, with the S-box computed from its definition in
    Section 5.1.1 and the key expansion of Section 5.2;
  - AES-GCM encryption with a 96-bit IV and a 128-bit tag: SP 800-38D Section 7.1, over inc32
    (Section 6.2), the block multiplication (Section 6.3), GHASH (Section 6.4) and GCTR
    (Section 6.5);
  - a TLS 1.2 record: RFC 5246 Section 6.2.3.3 and RFC 5288 Section 3:
        nonce           = salt (4 bytes) || nonce_explicit (8 bytes)
        additional_data = seq_num || type || version || content length
        record          = type || version || length || nonce_explicit || ciphertext || tag

The anchor. Before writing or checking anything the script encrypts the three cases of
vendor/nist/cavp-gcm/, one for each AES key size, which are cut from the NIST CAVP response files
that `[cavp_gcm]` of vendor/nist/MANIFEST.toml names. Each has a 51-byte plaintext and 20 bytes of
associated data. If a case is missing, lacks a field the encryption needs, has other lengths, or
gives another ciphertext or tag, the script names it, exits 1 and writes nothing.

The outputs, in vendor/nist/independent/:

  gcm-long-messages.json
      for each AES key size, one AES-GCM encryption of 4,121 bytes, which is 257 blocks and 9
      bytes, with 20 bytes of associated data. The block counter passes from 0x000000ff to
      0x00000100 at the 255th block of the message.
  tls12-records.json
      `records`: for each of AES-128 and AES-256, under one key and salt, the records with sequence
      numbers 0, 1, 2 (no content), 0x01020304 and 0x0102030405060708, whose explicit nonce is the
      sequence number, and one with sequence number 0 and another explicit nonce. RFC 9325
      Section 4.4 recommends that one key seals at most 2^24.5 records. The fourth number is
      below that and the fifth above it. For each of the two, under a key and salt of its own, one
      more record with sequence number 0, whose version bytes are 3, 1 in the header and in the
      additional data. Every other record has 3, 3.
      `full_size_records`: for each of the two, under a key and salt of its own, the record with
      sequence number 0 and 2^14 bytes of content.
      `self_test`: one record under AES-256-GCM.

Byte i of a long message, and of the content of a full-size record, is i mod 251, and the files
give the length of these two alone. Every other key, salt, IV and content is drawn from AES-256 in
counter mode under a key that is the ASCII name of the field, so regeneration is byte-identical.

Usage:
  gen-tls12-record-vectors.py            check the anchor, then write the two files
  gen-tls12-record-vectors.py --check    check the anchor, regenerate in memory and compare with
                                         the two files byte for byte; writes nothing

Exit 0 = pass, 1 = failure.
"""
import argparse
import json
import struct
import sys

# The parent of this script's directory. `__file__` of a script is absolute.
REPO = __file__.rsplit('/', 2)[0]
ANCHORS = {
    bits: f'vendor/nist/cavp-gcm/gcmEncryptExtIV{bits}-slice.rsp' for bits in (128, 192, 256)}
LONG_MESSAGES = 'vendor/nist/independent/gcm-long-messages.json'
RECORDS = 'vendor/nist/independent/tls12-records.json'
SOURCE = 'scripts/gen-tls12-record-vectors.py'

# The lengths of the anchor cases in bits, by the names the response files use.
ANCHOR_LENGTHS = {'IVlen': 96, 'PTlen': 408, 'AADlen': 160, 'Taglen': 128}

LONG_MESSAGE_LENGTH = 257 * 16 + 9
LONG_MESSAGE_AAD_LENGTH = 20

# RFC 5246 Section 6.2.1.
VERSION = (3, 3)
MAX_CONTENT_LENGTH = 2 ** 14
ALERT, HANDSHAKE, APPLICATION_DATA = 21, 22, 23


# --- AES, FIPS 197 ---

def gf256_multiply(a, b):
    # Section 4.2: polynomials modulo x^8 + x^4 + x^3 + x + 1.
    product = 0
    while b:
        if b & 1:
            product ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11b
        b >>= 1
    return product


def s_box_entry(b):
    # Section 4.4: the inverse of b is b^254, which also takes 0 to 0, as equation 5.2 asks.
    inverse = 1
    for _ in range(254):
        inverse = gf256_multiply(inverse, b)
    # Equation 5.3.
    out = 0
    for i in range(8):
        bit = 0x63 >> i
        for offset in (0, 4, 5, 6, 7):
            bit ^= inverse >> ((i + offset) % 8)
        out |= (bit & 1) << i
    return out


S_BOX = [s_box_entry(b) for b in range(256)]
TIMES_2 = [gf256_multiply(b, 2) for b in range(256)]
TIMES_3 = [gf256_multiply(b, 3) for b in range(256)]


def expand_key(key):
    """The round keys, 16 bytes each. Section 5.2, Algorithm 2."""
    if len(key) not in (16, 24, 32):
        raise ValueError(f'an AES key of {len(key)} bytes')
    nk = len(key) // 4
    rounds = nk + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    round_constant = 1
    for i in range(nk, 4 * (rounds + 1)):
        temp = words[i - 1]
        if i % nk == 0:
            temp = [S_BOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= round_constant
            round_constant = gf256_multiply(round_constant, 2)
        elif nk > 6 and i % nk == 4:
            temp = [S_BOX[b] for b in temp]
        words.append([a ^ b for a, b in zip(words[i - nk], temp)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(rounds + 1)]


def encrypt_block(round_keys, block):
    """CIPHER(), Section 5.1, Algorithm 1. Byte r + 4c of the state is row r of column c."""
    state = [a ^ b for a, b in zip(block, round_keys[0])]
    for number, round_key in enumerate(round_keys[1:], 1):
        state = [S_BOX[b] for b in state]
        # SHIFTROWS(), equation 5.5.
        state = [state[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]
        if number < len(round_keys) - 1:
            # MIXCOLUMNS(), equation 5.8.
            mixed = []
            for c in range(0, 16, 4):
                s0, s1, s2, s3 = state[c:c + 4]
                mixed += [
                    TIMES_2[s0] ^ TIMES_3[s1] ^ s2 ^ s3,
                    s0 ^ TIMES_2[s1] ^ TIMES_3[s2] ^ s3,
                    s0 ^ s1 ^ TIMES_2[s2] ^ TIMES_3[s3],
                    TIMES_3[s0] ^ s1 ^ s2 ^ TIMES_2[s3],
                ]
            state = mixed
        state = [a ^ b for a, b in zip(state, round_key)]
    return bytes(state)


# --- AES-GCM, SP 800-38D ---

def inc32(block):
    # Section 6.2, with s = 32.
    (counter,) = struct.unpack('>I', block[12:])
    return block[:12] + struct.pack('>I', (counter + 1) % 2 ** 32)


def gctr(round_keys, block, data):
    # Section 6.5, Algorithm 3.
    out = b''
    for start in range(0, len(data), 16):
        part = data[start:start + 16]
        out += bytes(a ^ b for a, b in zip(part, encrypt_block(round_keys, block)))
        block = inc32(block)
    return out


def multiply_blocks(x, y):
    # Section 6.3, Algorithm 1, on integers whose most significant bit is bit 0 of the block.
    z, v = 0, y
    for i in range(128):
        if x >> (127 - i) & 1:
            z ^= v
        v = v >> 1 ^ (0xe1 << 120 if v & 1 else 0)
    return z


def ghash(h, data):
    # Section 6.4, Algorithm 2. `data` is a whole number of blocks.
    y = 0
    for start in range(0, len(data), 16):
        y = multiply_blocks(y ^ int.from_bytes(data[start:start + 16], 'big'), h)
    return y.to_bytes(16, 'big')


def pad16(data):
    return data + bytes(-len(data) % 16)


def gcm_encrypt(key, iv, aad, plaintext):
    """The ciphertext and the 16-byte tag. Section 7.1, Algorithm 4, for a 96-bit IV."""
    if len(iv) != 12:
        raise ValueError(f'an IV of {len(iv)} bytes')
    round_keys = expand_key(key)
    h = int.from_bytes(encrypt_block(round_keys, bytes(16)), 'big')
    j0 = iv + struct.pack('>I', 1)
    ciphertext = gctr(round_keys, inc32(j0), plaintext)
    lengths = struct.pack('>QQ', 8 * len(aad), 8 * len(ciphertext))
    s = ghash(h, pad16(aad) + pad16(ciphertext) + lengths)
    return ciphertext, gctr(round_keys, j0, s)


# --- TLS 1.2 records, RFC 5246 and RFC 5288 ---

def seal_record(key, salt, sequence_number, nonce_explicit, content_type, content,
                version=VERSION):
    """One TLSCiphertext as bytes."""
    if len(salt) != 4 or len(nonce_explicit) != 8 or len(content) > MAX_CONTENT_LENGTH:
        raise ValueError('a salt, explicit nonce or content of a length no record has')
    # RFC 5246 Section 6.2.3.3: seq_num, type, version and the length of the content.
    additional_data = struct.pack('>QBBBH', sequence_number, content_type, *version, len(content))
    ciphertext, tag = gcm_encrypt(key, salt + nonce_explicit, additional_data, content)
    fragment = nonce_explicit + ciphertext + tag
    return struct.pack('>BBBH', content_type, *version, len(fragment)) + fragment


# --- The anchor ---

def read_case(path):
    """The `name = value` lines of a CAVP slice, section lines in brackets included."""
    with open(f'{REPO}/{path}', encoding='ascii') as file:
        lines = [line.strip().strip('[]') for line in file]
    pairs = [line.split(' = ') for line in lines if ' = ' in line]
    if len(pairs) != len(dict(pairs)):
        raise ValueError('a name appears twice')
    return dict(pairs)


def anchor():
    """A list of failures. An empty list means that all three NIST cases were reproduced."""
    failures = []
    for bits, path in ANCHORS.items():
        try:
            case = read_case(path)
            stated = {name: int(case[name]) for name in ANCHOR_LENGTHS}
            key_bits = int(case['Keylen'])
            key, iv, plaintext, aad, ciphertext, tag = (
                bytes.fromhex(case[name]) for name in ('Key', 'IV', 'PT', 'AAD', 'CT', 'Tag'))
        except (OSError, ValueError, KeyError) as error:
            failures.append(f'{path}: cannot read the case: {error!r}')
            continue
        held = {'IVlen': 8 * len(iv), 'PTlen': 8 * len(plaintext), 'AADlen': 8 * len(aad),
                'Taglen': 8 * len(tag)}
        if not (stated == held == ANCHOR_LENGTHS and key_bits == 8 * len(key) == bits
                and len(ciphertext) == len(plaintext)):
            failures.append(f'{path}: the case does not have the lengths of the anchor')
            continue
        got_ciphertext, got_tag = gcm_encrypt(key, iv, aad, plaintext)
        if got_ciphertext != ciphertext:
            failures.append(f'{path}: got CT {got_ciphertext.hex()}, NIST {ciphertext.hex()}')
        if got_tag != tag:
            failures.append(f'{path}: got Tag {got_tag.hex()}, NIST {tag.hex()}')
    return failures


# --- The vectors ---

def drawn(name, length):
    """`length` bytes of AES-256 in counter mode under the key `name`, padded with zeros."""
    key = name.encode('ascii')
    if len(key) > 32:
        raise ValueError(f'the name {name} is longer than a key')
    return gctr(expand_key(key.ljust(32, b'\0')), bytes(16), bytes(length))


def pattern(length):
    return bytes(i % 251 for i in range(length))


def long_messages():
    vectors = []
    for bits in ANCHORS:
        key = drawn(f'gcm {bits} key', bits // 8)
        iv = drawn(f'gcm {bits} iv', 12)
        aad = drawn(f'gcm {bits} aad', LONG_MESSAGE_AAD_LENGTH)
        ciphertext, tag = gcm_encrypt(key, iv, aad, pattern(LONG_MESSAGE_LENGTH))
        vectors.append({
            'key_bits': bits,
            'key': key.hex(),
            'iv': iv.hex(),
            'aad': aad.hex(),
            'plaintext_len': LONG_MESSAGE_LENGTH,
            'ciphertext': ciphertext.hex(),
            'tag': tag.hex(),
        })
    return {
        'description': 'AES-GCM encryptions of 257 blocks and 9 bytes, computed independently of '
                       'the module. Byte i of a plaintext is i mod 251.',
        'source': SOURCE,
        'vectors': vectors,
    }


def record_vector(name, key, salt, sequence_number, nonce_explicit, content_type, content,
                  version=VERSION):
    record = seal_record(
        key, salt, sequence_number, nonce_explicit, content_type, content, version)
    return {
        'name': name,
        'key_bits': 8 * len(key),
        'key': key.hex(),
        'salt': salt.hex(),
        'sequence_number': sequence_number,
        'content_type': content_type,
        'content': content.hex(),
        'record': record.hex(),
    }


def tls12_records():
    records = []
    full_size_records = []
    for bits in (128, 256):
        key = drawn(f'tls12 {bits} key', bits // 8)
        salt = drawn(f'tls12 {bits} salt', 4)
        for name, sequence_number, content_type, length in (
                ('first', 0, HANDSHAKE, 40),
                ('second', 1, APPLICATION_DATA, 32),
                ('empty', 2, APPLICATION_DATA, 0),
                ('later', 0x01020304, ALERT, 2),
                ('high', 0x0102030405060708, APPLICATION_DATA, 17)):
            records.append(record_vector(
                name, key, salt, sequence_number, struct.pack('>Q', sequence_number),
                content_type, drawn(f'tls12 {bits} {name}', length)))
        records.append(record_vector(
            'other explicit nonce', key, salt, 0, drawn(f'tls12 {bits} explicit nonce', 8),
            APPLICATION_DATA, drawn(f'tls12 {bits} other', 21)))
        records.append(record_vector(
            'other version', drawn(f'tls12 {bits} version key', bits // 8),
            drawn(f'tls12 {bits} version salt', 4), 0, bytes(8), APPLICATION_DATA,
            drawn(f'tls12 {bits} version', 19), version=(3, 1)))

        key = drawn(f'tls12 {bits} full key', bits // 8)
        salt = drawn(f'tls12 {bits} full salt', 4)
        record = seal_record(key, salt, 0, bytes(8), APPLICATION_DATA, pattern(MAX_CONTENT_LENGTH))
        full_size_records.append({
            'key_bits': bits,
            'key': key.hex(),
            'salt': salt.hex(),
            'sequence_number': 0,
            'content_type': APPLICATION_DATA,
            'content_len': MAX_CONTENT_LENGTH,
            'record': record.hex(),
        })
    sequence_number = 0x1122334455667788
    self_test = record_vector(
        'self-test', drawn('tls12 self-test key', 32), drawn('tls12 self-test salt', 4),
        sequence_number, struct.pack('>Q', sequence_number), APPLICATION_DATA,
        drawn('tls12 self-test content', 37))
    return {
        'description': 'TLS 1.2 records under AES-GCM, computed independently of the module. Byte '
                       'i of the content of a full-size record is i mod 251. The version bytes of '
                       'the records named `other version` are 3, 1.',
        'source': SOURCE,
        'records': records,
        'full_size_records': full_size_records,
        'self_test': self_test,
    }


def main():
    parser = argparse.ArgumentParser(
        description='Generate or check the TLS 1.2 record vectors and the long AES-GCM vectors.')
    parser.add_argument('--check', action='store_true',
                        help='compare the regenerated vectors with the files on disk; write nothing')
    args = parser.parse_args()

    failures = anchor()
    if failures:
        print('gen-tls12-record-vectors: NIST anchor FAILED', file=sys.stderr)
        for failure in failures:
            print(f'  - {failure}', file=sys.stderr)
        return 1
    print(f'gen-tls12-record-vectors: NIST anchor matched {len(ANCHORS)} cases')

    status = 0
    for path, document in ((LONG_MESSAGES, long_messages()), (RECORDS, tls12_records())):
        data = (json.dumps(document, indent=2) + '\n').encode('ascii')
        if not args.check:
            with open(f'{REPO}/{path}', 'wb') as file:
                file.write(data)
            print(f'gen-tls12-record-vectors: wrote {path}')
            continue
        try:
            with open(f'{REPO}/{path}', 'rb') as file:
                recorded = file.read()
        except OSError as error:
            print(f'FAIL: cannot read {path}: {error}', file=sys.stderr)
            status = 1
            continue
        if recorded != data:
            print(f'FAIL: {path} differs from the regenerated vectors; run {SOURCE} to rewrite it',
                  file=sys.stderr)
            status = 1
            continue
        print(f'gen-tls12-record-vectors: {path} is up to date')
    return status


if __name__ == '__main__':
    sys.exit(main())
