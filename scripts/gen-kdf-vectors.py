#!/usr/bin/env python3
"""Generate the PBKDF2 ACVP slice and the key-derivation boundary vectors from an independent
reference computation.

Computes, with the Python standard library's `hashlib` and `hmac` only, sharing no code with the
module:

  - PBKDF2 (SP 800-132 Section 5.3) with `hashlib.pbkdf2_hmac`;
  - one-call HKDF (RFC 5869 Section 2, SP 800-56C Rev. 2 Section 5):
        PRK = HMAC(salt, IKM), T(i) = HMAC(PRK, T(i-1) || info || [i]_8), OKM = T(1) || T(2) || ...
  - the SP 800-108 Rev. 1 modes, with FixedData = Label || 0x00 || Context || [L]_32 and [L]_32 the
    output length in bits as a 32-bit big-endian integer:
        counter (Section 4.1), 32-bit counter before the fixed data:
            K(i) = PRF(K_IN, [i]_32 || FixedData)
        feedback (Section 4.2), no counter, IV = K(0) of exactly `H` bytes, the PRF output length:
            K(i) = PRF(K_IN, K(i-1) || FixedData)
        double pipeline (Section 4.3), no counter, A(0) = FixedData:
            A(i) = PRF(K_IN, A(i-1)), K(i) = PRF(K_IN, A(i) || FixedData)

Before writing or checking anything, the script requires these functions to reproduce NIST:

  - PBKDF2: ACVP-Server PBKDF-1.0 tgId 1 tcId 24 (HMAC-SHA2-224, 398 iterations), from
    vendor/nist/acvp-server/gen-val/json-files/PBKDF-1.0/cast-slice.json, whose `derivedKey` must
    also equal the value written in PBKDF2_CAST_EXPECTED below;
  - HKDF: ACVP-Server KDA-HKDF-Sp800-56Cr2 tgId 35 tcId 171 (SHA2-256), tgId 41 tcId 201
    (SHA2-384) and tgId 69 tcId 341 (SHA2-512), from
    vendor/nist/acvp-server/gen-val/json-files/KDA-HKDF-Sp800-56Cr2/kat-slice.json;
  - counter mode: ACVP-Server KDF-1.0 tgId 641 tcId 1281 (HMAC-SHA2-256), tgId 736 tcId 1471
    (HMAC-SHA2-384) and tgId 822 tcId 1643 (HMAC-SHA2-512), from
    vendor/nist/acvp-server/gen-val/json-files/KDF-1.0/kat-slice.json;
  - feedback mode with no counter and an IV of `H` bytes: KDF-1.0 tgId 2603 tcId 5205
    (HMAC-SHA2-256), tgId 2793 tcId 5585 (HMAC-SHA2-384) and tgId 3001 tcId 6001 (HMAC-SHA2-512),
    from the same file;
  - double-pipeline mode with no counter: KDF-1.0 tgId 4989 tcId 9977 (HMAC-SHA2-256), tgId 5090
    tcId 10179 (HMAC-SHA2-384) and tgId 5194 tcId 10387 (HMAC-SHA2-512), from the same file;
  - multi-block counter mode: KDF-1.0 tgId 642 tcId 1283 (HMAC-SHA2-256, 4 blocks), tgId 644
    tcId 1287 (HMAC-SHA2-256, 2 blocks, the last partial) and tgId 823 tcId 1645 (HMAC-SHA2-512,
    2 blocks), from vendor/nist/acvp-server/gen-val/json-files/KDF-1.0/counter-multiblock-slice.json.
    No multi-block HMAC-SHA2-384 case is held.

Each HKDF and KBKDF anchor carries its output length in bits as a literal, and an anchor whose NIST
answer is empty or of another length is refused before any comparison. `fixed_data` is also
checked against bytes derived by hand from SP 800-108 Rev. 1 Section 4.

Every NIST feedback and double-pipeline case held has an 8-bit output, one PRF block, so
multi-block chaining of the feedback and double-pipeline forms is checked against SP 800-108 Rev. 1
Section 4.2 and Section 4.3 only; no multi-block NIST case for these forms is held.

If any check fails, the script names it, exits 1 and writes nothing. The shape checks of the slice
and of the boundary vectors compare with literals written apart from the generator's constants.

Every generated input is deterministic: bytes are drawn from a SHA-256 counter stream over an ASCII
tag naming the vector and the field. Nothing is random, so regeneration is byte-identical.

Files written:

  vendor/nist/acvp-server/gen-val/json-files/PBKDF-1.0/kat-slice.json
      An ACVP PBKDF 1.0 prompt with its answers, in the shape the ACVP harness reads: eleven
      groups, one per hash in the order SHA-1, SHA2-224, SHA2-256, SHA2-384, SHA2-512,
      SHA2-512/224, SHA2-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512, of three cases each.
      `password` is an ASCII string, `salt` and `derivedKey` are upper-case hex, `keyLen` is in
      bits. Case 1 of each group has every minimum: password 10 bytes, salt 16 bytes, 1,000
      iterations, output 14 bytes. Cases 2 and 3 have password 128 bytes, salt 512 bytes, 1,001
      iterations, and outputs of `H` and 512 bytes. The top-level `_source` object names this
      script and states that the file is not issued by NIST.

  crates/oxicrypt-kdf/tests/data/kdf_boundary_vectors.json
      {"description", "source", "vectors": [...]}. Each vector has `name`, `function` (one of
      `pbkdf2`, `hkdf`, `kbkdf_counter`, `kbkdf_feedback`, `kbkdf_double_pipeline`), `hash`
      (SHA2-256, SHA2-384 or SHA2-512), `hash_len`, the inputs of its function as lower-case hex
      (`password` and `salt`; `salt`, `ikm` and `info`; `key`, `label`, `context` and, for
      feedback, `iv`), `iterations` for PBKDF2, `out_len` in bytes and `out` as lower-case hex.
      Values are objects, arrays, strings without escapes and integers only. Per hash: the
      all-minimum PBKDF2 case of the slice, PBKDF2 at 16,320 bytes with 1,000 iterations,
      one-call HKDF at 255 x `H` bytes, and each SP 800-108 mode at 1 and 16,320 bytes, nine
      vectors per hash and 27 in all.

  crates/oxicrypt-ffi/tests/c-integration/kdf_boundary_vectors.h
      The same 27 vectors as `static const uint8_t` arrays, and the table
      `KDF_BOUNDARY_VECTORS` of `struct kdf_boundary_vector`, `KDF_BOUNDARY_VECTOR_COUNT` entries
      in the order of the JSON file. A field the function does not take is NULL with length 0.

Usage:
  gen-kdf-vectors.py            run the NIST anchors, then write the three files
  gen-kdf-vectors.py --check    run the NIST anchors, check the slice and the boundary vectors on
                                disk (the slice's case counts and lengths, and every answer
                                recomputed from its own inputs), regenerate all three in memory
                                and compare them with the files on disk byte for byte; writes
                                nothing
  --root DIR                    read and write the three files under DIR instead of the repository
                                root; the NIST files are always read from the repository

Exit 0 = pass, 1 = failure.
"""
import argparse
import hashlib
import hmac
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SOURCE = 'scripts/gen-kdf-vectors.py'
JSON_FILES = REPO / 'vendor' / 'nist' / 'acvp-server' / 'gen-val' / 'json-files'
NIST_PBKDF2_CAST = JSON_FILES / 'PBKDF-1.0' / 'cast-slice.json'
NIST_KDA_HKDF = JSON_FILES / 'KDA-HKDF-Sp800-56Cr2' / 'kat-slice.json'
NIST_KDF = JSON_FILES / 'KDF-1.0' / 'kat-slice.json'

SLICE = Path('vendor/nist/acvp-server/gen-val/json-files/PBKDF-1.0/kat-slice.json')
BOUNDARY_JSON = Path('crates/oxicrypt-kdf/tests/data/kdf_boundary_vectors.json')
BOUNDARY_HEADER = Path('crates/oxicrypt-ffi/tests/c-integration/kdf_boundary_vectors.h')

# The expected answer of ACVP-Server PBKDF-1.0 tgId 1 tcId 24, the PBKDF2_HMAC_SHA2_224_CAST row
# of vendor/nist/MANIFEST.toml.
PBKDF2_CAST_EXPECTED = '3A6D456A339E2D9BE7E9932745FC11EF36490BD1480B451885624732F8F5'
PBKDF2_CAST_CASE = (1, 24)
# (tgId, tcId, output length in bits) per hash, the cases the kda_hkdf and kbkdf_counter tables
# of vendor/nist/MANIFEST.toml name. The pinned length makes an emptied or shortened NIST answer
# a refusal, not a match.
KDA_HKDF_CASES = {'SHA2-256': (35, 171, 1024), 'SHA2-384': (41, 201, 1024),
                  'SHA2-512': (69, 341, 1024)}
KDF_COUNTER_CASES = {'HMAC-SHA2-256': (641, 1281, 8), 'HMAC-SHA2-384': (736, 1471, 8),
                     'HMAC-SHA2-512': (822, 1643, 8)}
# (tgId, tcId, output length in bits) per hash, the no-counter cases the kbkdf_feedback and
# kbkdf_double_pipeline tables of vendor/nist/MANIFEST.toml name.
KDF_FEEDBACK_CASES = {'HMAC-SHA2-256': (2603, 5205, 8), 'HMAC-SHA2-384': (2793, 5585, 8),
                      'HMAC-SHA2-512': (3001, 6001, 8)}
NIST_KDF_MULTIBLOCK = JSON_FILES / 'KDF-1.0' / 'counter-multiblock-slice.json'
# (tgId, tcId, output length in bits, PRF blocks) of the multi-block counter cases the
# `multiblock` row of vendor/nist/MANIFEST.toml names. The vendored files hold none over
# HMAC-SHA2-384.
KDF_COUNTER_MULTIBLOCK_CASES = {'HMAC-SHA2-256': ((642, 1283, 1024, 4), (644, 1287, 480, 2)),
                                'HMAC-SHA2-512': ((823, 1645, 1024, 2),)}
KDF_DOUBLE_PIPELINE_CASES = {'HMAC-SHA2-256': (4989, 9977, 8), 'HMAC-SHA2-384': (5090, 10179, 8),
                             'HMAC-SHA2-512': (5194, 10387, 8)}


def answer_length_refusal(where, pinned_bits, stated_bits, expected_hex):
    """A failure string if a NIST answer is empty or its length is not the pinned one, else None."""
    if not expected_hex:
        return f'{where}: NIST answer is empty'
    if stated_bits != pinned_bits or len(expected_hex) * 4 != pinned_bits:
        return (f'{where}: stated length {stated_bits} bits and answer of {len(expected_hex) * 4} '
                f'bits, expected {pinned_bits} bits')
    return None

# ACVP hash name and hashlib name, in the order of the slice's groups.
SLICE_HASHES = (
    ('SHA-1', 'sha1'),
    ('SHA2-224', 'sha224'),
    ('SHA2-256', 'sha256'),
    ('SHA2-384', 'sha384'),
    ('SHA2-512', 'sha512'),
    ('SHA2-512/224', 'sha512_224'),
    ('SHA2-512/256', 'sha512_256'),
    ('SHA3-224', 'sha3_224'),
    ('SHA3-256', 'sha3_256'),
    ('SHA3-384', 'sha3_384'),
    ('SHA3-512', 'sha3_512'),
)
HASHLIB = dict(SLICE_HASHES)
BOUNDARY_HASHES = ('SHA2-256', 'SHA2-384', 'SHA2-512')

# SP 800-132 Section 5 and the module's password minimum.
MIN_PASSWORD = 10
MIN_SALT = 16
MIN_ITERATIONS = 1000
MIN_KEY_BITS = 112
# ACVP PBKDF 1.0 maxima: passwordLen 128 characters, saltLen and keyLen 4,096 bits.
MAX_PASSWORD = 128
MAX_SALT = 512
MAX_KEY = 512
MAX_CASE_ITERATIONS = 1001
SLICE_CASES = 33
CASES_PER_GROUP = 3

# The C library's bound on the PBKDF2 and KBKDF outputs, 255 x 64.
C_MAX_OUT = 16320
KBKDF_KEY_LEN = 14
KBKDF_LABEL = b'oxicrypt KBKDF boundary'
ALPHANUMERIC = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'


def digest_size(hash_alg):
    return hashlib.new(HASHLIB[hash_alg]).digest_size


def prf(hash_alg, key, data):
    return hmac.new(key, data, HASHLIB[hash_alg]).digest()


def pbkdf2(hash_alg, password, salt, iterations, length):
    return hashlib.pbkdf2_hmac(HASHLIB[hash_alg], password, salt, iterations, length)


def hkdf(hash_alg, salt, ikm, info, length):
    # RFC 5869 Section 2.2 and 2.3.
    prk = prf(hash_alg, salt, ikm)
    out = b''
    block = b''
    i = 1
    while len(out) < length:
        block = prf(hash_alg, prk, block + info + bytes([i]))
        out += block
        i += 1
    return out[:length]


def fixed_data(label, context, length):
    # SP 800-108 Rev. 1 Section 4: Label || 0x00 || Context || [L]_32, L in bits.
    return label + b'\x00' + context + (length * 8).to_bytes(4, 'big')


def fixed_data_anchor():
    """`fixed_data` against bytes derived by hand. Return failure strings."""
    # SP 800-108 Rev. 1 Section 4, fixed input data Label || 0x00 || Context || [L]_32, for
    # Label "ab", Context 01 02 03 and an output of 16 bytes:
    #   Label        61 62         ("ab" in ASCII)
    #   separator    00            (the all-zero octet between Label and Context)
    #   Context      01 02 03
    #   [L]_32       00 00 00 80   (L = 16 bytes = 128 bits = 0x80, 32-bit big-endian)
    expected = '61620001020300000080'
    got = fixed_data(b'ab', b'\x01\x02\x03', 16).hex()
    if got != expected:
        return [f'fixed_data("ab", 010203, 16 bytes) is {got}, expected {expected}']
    return []


def kbkdf_counter_with_fixed_data(hash_alg, key, data, length):
    # SP 800-108 Rev. 1 Section 4.1, 32-bit counter before the fixed data.
    out = b''
    i = 1
    while len(out) < length:
        out += prf(hash_alg, key, i.to_bytes(4, 'big') + data)
        i += 1
    return out[:length]


def kbkdf_counter(hash_alg, key, label, context, length):
    return kbkdf_counter_with_fixed_data(hash_alg, key, fixed_data(label, context, length), length)


def kbkdf_feedback_with_fixed_data(hash_alg, key, iv, data, length):
    # SP 800-108 Rev. 1 Section 4.2 with no counter: K(0) = IV, K(i) = PRF(K_IN, K(i-1) || FixedData).
    out = b''
    k = iv
    while len(out) < length:
        k = prf(hash_alg, key, k + data)
        out += k
    return out[:length]


def kbkdf_feedback(hash_alg, key, iv, label, context, length):
    return kbkdf_feedback_with_fixed_data(hash_alg, key, iv, fixed_data(label, context, length),
                                          length)


def kbkdf_double_pipeline_with_fixed_data(hash_alg, key, data, length):
    # SP 800-108 Rev. 1 Section 4.3 with no counter: A(0) = FixedData, A(i) = PRF(K_IN, A(i-1)),
    # K(i) = PRF(K_IN, A(i) || FixedData).
    out = b''
    a = data
    while len(out) < length:
        a = prf(hash_alg, key, a)
        out += prf(hash_alg, key, a + data)
    return out[:length]


def kbkdf_double_pipeline(hash_alg, key, label, context, length):
    return kbkdf_double_pipeline_with_fixed_data(hash_alg, key, fixed_data(label, context, length),
                                                 length)


def find_case(doc, tg_id, tc_id):
    for group in doc['testGroups']:
        if group['tgId'] == tg_id:
            for case in group['tests']:
                if case['tcId'] == tc_id:
                    return group, case
    raise KeyError(f'tgId {tg_id} tcId {tc_id} not found')


def kda_fixed_info(case, l_bits):
    # FixedInfo (SP 800-56C Rev. 2 Section 5.1) as the ACVP fixedInfoPattern
    # uPartyInfo||vPartyInfo||l in concatenation encoding, each party's info being
    # partyId || ephemeralData.
    out = b''
    for party in ('fixedInfoPartyU', 'fixedInfoPartyV'):
        info = case[party]
        out += bytes.fromhex(info['partyId']) + bytes.fromhex(info.get('ephemeralData', ''))
    return out + l_bits.to_bytes(4, 'big')


def anchors():
    """Return (failures, count); an empty failure list means every NIST case matched."""
    failures = []
    count = 0
    try:
        cast_doc = json.loads(NIST_PBKDF2_CAST.read_text())
        kda_doc = json.loads(NIST_KDA_HKDF.read_text())
        kdf_doc = json.loads(NIST_KDF.read_text())
        multiblock_doc = json.loads(NIST_KDF_MULTIBLOCK.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return [f'cannot read a NIST file: {exc}'], 0

    fixed_data_failures = fixed_data_anchor()
    failures += fixed_data_failures
    count += 0 if fixed_data_failures else 1

    for mac_mode, cases in KDF_COUNTER_MULTIBLOCK_CASES.items():
        hash_alg = mac_mode.removeprefix('HMAC-')
        for tg_id, tc_id, bits, blocks in cases:
            where = f'KDF-1.0 counter-multiblock tgId {tg_id} tcId {tc_id} ({mac_mode})'
            try:
                group, case = find_case(multiblock_doc, tg_id, tc_id)
                if (group['kdfMode'], group['counterLocation'], group['counterLength'],
                        group['macMode']) != ('counter', 'before fixed data', 32, mac_mode):
                    failures.append(f'{where}: not a 32-bit counter-before-fixed-data case')
                    continue
                refusal = answer_length_refusal(where, bits, group['keyOutLength'],
                                                case['keyOut'])
                if refusal:
                    failures.append(refusal)
                    continue
                length = group['keyOutLength'] // 8
                if -(-length // digest_size(hash_alg)) != blocks:
                    failures.append(f'{where}: {length} bytes is not {blocks} PRF blocks')
                    continue
                got = kbkdf_counter_with_fixed_data(hash_alg, bytes.fromhex(case['keyIn']),
                                                    bytes.fromhex(case['fixedData']), length)
                if got != bytes.fromhex(case['keyOut']):
                    failures.append(f'{where}: got {got.hex().upper()}, NIST {case["keyOut"]}')
                count += 1
            except (KeyError, ValueError) as exc:
                failures.append(f'{where}: {exc}')

    try:
        group, case = find_case(cast_doc, *PBKDF2_CAST_CASE)
        where = f'PBKDF-1.0 tgId {PBKDF2_CAST_CASE[0]} tcId {PBKDF2_CAST_CASE[1]}'
        if case['derivedKey'].upper() != PBKDF2_CAST_EXPECTED:
            failures.append(f'{where}: NIST derivedKey {case["derivedKey"]} is not '
                            f'{PBKDF2_CAST_EXPECTED}')
        got = pbkdf2(group['hmacAlg'], case['password'].encode('ascii'),
                     bytes.fromhex(case['salt']), case['iterationCount'], case['keyLen'] // 8)
        if got.hex().upper() != PBKDF2_CAST_EXPECTED:
            failures.append(f'{where}: got {got.hex().upper()}, NIST {PBKDF2_CAST_EXPECTED}')
        count += 1
    except (KeyError, ValueError) as exc:
        failures.append(f'PBKDF-1.0 CAST case: {exc}')

    for hash_alg, (tg_id, tc_id, bits) in KDA_HKDF_CASES.items():
        where = f'KDA-HKDF-Sp800-56Cr2 tgId {tg_id} tcId {tc_id} ({hash_alg})'
        try:
            group, case = find_case(kda_doc, tg_id, tc_id)
            p = case['kdfParameter']
            if p['hmacAlg'] != hash_alg or not group.get('usesHybridSharedSecret'):
                failures.append(f'{where}: not a hybrid {hash_alg} case')
                continue
            refusal = answer_length_refusal(where, bits, p['l'], case['dkm'])
            if refusal:
                failures.append(refusal)
                continue
            if p['fixedInfoPattern'] != 'uPartyInfo||vPartyInfo||l':
                failures.append(f'{where}: fixedInfoPattern {p["fixedInfoPattern"]}')
                continue
            # SP 800-56C Rev. 2 Section 2: the hybrid shared secret is Z' = Z || T.
            ikm = bytes.fromhex(p['z']) + bytes.fromhex(p['t'])
            got = hkdf(hash_alg, bytes.fromhex(p['salt']), ikm, kda_fixed_info(case, p['l']),
                       p['l'] // 8)
            if got != bytes.fromhex(case['dkm']):
                failures.append(f'{where}: got {got.hex().upper()}, NIST {case["dkm"]}')
            count += 1
        except (KeyError, ValueError) as exc:
            failures.append(f'{where}: {exc}')

    for mac_mode, (tg_id, tc_id, bits) in KDF_COUNTER_CASES.items():
        where = f'KDF-1.0 tgId {tg_id} tcId {tc_id} ({mac_mode})'
        try:
            group, case = find_case(kdf_doc, tg_id, tc_id)
            if (group['kdfMode'], group['counterLocation'], group['counterLength'],
                    group['macMode']) != ('counter', 'before fixed data', 32, mac_mode):
                failures.append(f'{where}: not a 32-bit counter-before-fixed-data case')
                continue
            refusal = answer_length_refusal(where, bits, group['keyOutLength'], case['keyOut'])
            if refusal:
                failures.append(refusal)
                continue
            length = group['keyOutLength'] // 8
            got = kbkdf_counter_with_fixed_data(mac_mode.removeprefix('HMAC-'),
                                                bytes.fromhex(case['keyIn']),
                                                bytes.fromhex(case['fixedData']), length)
            if got != bytes.fromhex(case['keyOut']):
                failures.append(f'{where}: got {got.hex().upper()}, NIST {case["keyOut"]}')
            count += 1
        except (KeyError, ValueError) as exc:
            failures.append(f'{where}: {exc}')

    for mode, cases in (('feedback', KDF_FEEDBACK_CASES),
                        ('double pipeline iteration', KDF_DOUBLE_PIPELINE_CASES)):
        for mac_mode, (tg_id, tc_id, bits) in cases.items():
            where = f'KDF-1.0 tgId {tg_id} tcId {tc_id} ({mode}, {mac_mode})'
            try:
                group, case = find_case(kdf_doc, tg_id, tc_id)
                if (group['kdfMode'], group['counterLocation'], group['counterLength'],
                        group['macMode']) != (mode, 'none', 0, mac_mode):
                    failures.append(f'{where}: not a no-counter {mode} case')
                    continue
                refusal = answer_length_refusal(where, bits, group['keyOutLength'],
                                                case['keyOut'])
                if refusal:
                    failures.append(refusal)
                    continue
                hash_alg = mac_mode.removeprefix('HMAC-')
                key = bytes.fromhex(case['keyIn'])
                data = bytes.fromhex(case['fixedData'])
                length = group['keyOutLength'] // 8
                if mode == 'feedback':
                    iv = bytes.fromhex(case['iv'])
                    if len(iv) != digest_size(hash_alg):
                        failures.append(f'{where}: IV is {len(iv)} bytes, not the hash length')
                        continue
                    got = kbkdf_feedback_with_fixed_data(hash_alg, key, iv, data, length)
                else:
                    got = kbkdf_double_pipeline_with_fixed_data(hash_alg, key, data, length)
                if got != bytes.fromhex(case['keyOut']):
                    failures.append(f'{where}: got {got.hex().upper()}, NIST {case["keyOut"]}')
                count += 1
            except (KeyError, ValueError) as exc:
                failures.append(f'{where}: {exc}')
    return failures, count


def stream(tag, length):
    """`length` bytes of SHA-256(tag || counter) for counter = 0, 1, ... as 4-byte big-endian."""
    out = b''
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(tag.encode('ascii') + counter.to_bytes(4, 'big')).digest()
        counter += 1
    return out[:length]


def password(tag, length):
    """An ASCII password of `length` letters and digits: ACVP carries `password` as a string."""
    return bytes(ALPHANUMERIC[b % len(ALPHANUMERIC)] for b in stream(tag, length))


def slice_case_inputs(hash_alg, case_no):
    """(password, salt, iterations, key length in bytes) of case 1, 2 or 3 of a group."""
    tag = f'kdf-vectors/pbkdf2-slice/{hash_alg}/case{case_no}'
    if case_no == 1:
        return (password(f'{tag}/password', MIN_PASSWORD), stream(f'{tag}/salt', MIN_SALT),
                MIN_ITERATIONS, MIN_KEY_BITS // 8)
    key_len = digest_size(hash_alg) if case_no == 2 else MAX_KEY
    return (password(f'{tag}/password', MAX_PASSWORD), stream(f'{tag}/salt', MAX_SALT),
            MAX_CASE_ITERATIONS, key_len)


def generate_slice():
    groups = []
    tc_id = 0
    for tg_id, (hash_alg, _) in enumerate(SLICE_HASHES, 1):
        tests = []
        for case_no in range(1, CASES_PER_GROUP + 1):
            pw, salt, iterations, key_len = slice_case_inputs(hash_alg, case_no)
            tc_id += 1
            tests.append({
                'tcId': tc_id,
                'password': pw.decode('ascii'),
                'salt': salt.hex().upper(),
                'iterationCount': iterations,
                'keyLen': key_len * 8,
                'derivedKey': pbkdf2(hash_alg, pw, salt, iterations, key_len).hex().upper(),
            })
        groups.append({'tgId': tg_id, 'testType': 'AFT', 'hmacAlg': hash_alg, 'tests': tests})
    return {
        '_source': {
            'generator': SOURCE,
            'note': 'Computed with the Python standard library (hashlib.pbkdf2_hmac), '
                    'independently of the module. Not issued by NIST.',
        },
        'algorithm': 'PBKDF',
        'revision': '1.0',
        'testGroups': groups,
    }


# The checks below use literals written apart from the generator's constants, so that a wrong
# constant is refused rather than reproduced. PRF output length in bytes per ACVP hash name.
SHAPE_L = {'SHA-1': 20, 'SHA2-224': 28, 'SHA2-256': 32, 'SHA2-384': 48, 'SHA2-512': 64,
           'SHA2-512/224': 28, 'SHA2-512/256': 32, 'SHA3-224': 28, 'SHA3-256': 32,
           'SHA3-384': 48, 'SHA3-512': 64}
SHAPE_SLICE_ORDER = ['SHA-1', 'SHA2-224', 'SHA2-256', 'SHA2-384', 'SHA2-512', 'SHA2-512/224',
                     'SHA2-512/256', 'SHA3-224', 'SHA3-256', 'SHA3-384', 'SHA3-512']


def slice_assertions(doc):
    """The slice's shape against literals: 11 groups in hash order, three cases each, case 1
    at every minimum, cases 2 and 3 with password 128 bytes, salt 512 bytes and 1,001
    iterations. Return failure strings."""
    failures = []
    groups = doc.get('testGroups', [])
    cases = [c for g in groups for c in g.get('tests', [])]
    if len(cases) != 33:
        failures.append(f'slice has {len(cases)} cases, expected 33')
    names = [g.get('hmacAlg') for g in groups]
    if names != SHAPE_SLICE_ORDER:
        failures.append(f'slice groups are {names}, expected one per hash in SHAPE_SLICE_ORDER')
    for g in groups:
        hash_alg = g.get('hmacAlg')
        tests = g.get('tests', [])
        where = f'slice group tgId {g.get("tgId")} ({hash_alg})'
        if len(tests) != 3:
            failures.append(f'{where}: {len(tests)} cases, expected 3')
        if not tests or hash_alg not in SHAPE_L:
            failures.append(f'{where}: no cases or an unknown hash')
            continue
        shapes = []
        for c in tests:
            pw_len = len(c['password'].encode('ascii'))
            salt_len = len(bytes.fromhex(c['salt']))
            shape = (pw_len, salt_len, c['iterationCount'], c['keyLen'])
            shapes.append(shape)
            if pw_len < 10 or salt_len < 16 or c['iterationCount'] < 1000 or c['keyLen'] < 112:
                failures.append(f'{where} tcId {c["tcId"]}: password {pw_len} bytes, salt '
                                f'{salt_len} bytes, {c["iterationCount"]} iterations, key '
                                f'{c["keyLen"]} bits is under a minimum')
        if shapes[0] != (10, 16, 1000, 14 * 8):
            failures.append(f'{where}: case 1 is {shapes[0]}, expected password 10, salt 16, '
                            f'1,000 iterations, output 14 bytes')
        for key_len in (SHAPE_L[hash_alg], 512):
            if (128, 512, 1001, key_len * 8) not in shapes:
                failures.append(f'{where}: no case with password 128, salt 512 bytes, '
                                f'1,001 iterations and output {key_len} bytes')
    return failures


def boundary_assertions(doc):
    """The boundary set's shape against literals. Return failure strings."""
    failures = []
    vectors = doc.get('vectors', [])
    if len(vectors) != 27:
        failures.append(f'boundary set has {len(vectors)} vectors, expected 27')
    want = {}
    for hash_alg in ('SHA2-256', 'SHA2-384', 'SHA2-512'):
        h = SHAPE_L[hash_alg]
        want[(hash_alg, 'pbkdf2')] = [14, 16320]
        want[(hash_alg, 'hkdf')] = [255 * h]
        for f in ('kbkdf_counter', 'kbkdf_feedback', 'kbkdf_double_pipeline'):
            want[(hash_alg, f)] = [1, 16320]
    got = {}
    for v in vectors:
        try:
            k = (v['hash'], v['function'])
            got.setdefault(k, []).append(v['out_len'])
            where = f'boundary vector {v.get("name")}'
            h = SHAPE_L.get(v['hash'])
            if v['hash_len'] != h:
                failures.append(f'{where}: hash_len {v["hash_len"]}, expected {h}')
            if v['function'] == 'pbkdf2':
                shape = (len(bytes.fromhex(v['password'])), len(bytes.fromhex(v['salt'])),
                         v['iterations'])
                if shape != (10, 16, 1000):
                    failures.append(f'{where}: password, salt and iterations {shape}, '
                                    f'expected (10, 16, 1000)')
            if v['function'].startswith('kbkdf_'):
                if len(bytes.fromhex(v['key'])) < 14:
                    failures.append(f'{where}: key under 14 bytes')
                if 0 in bytes.fromhex(v['label']):
                    failures.append(f'{where}: label contains a 0x00 byte')
            if v['function'] == 'kbkdf_feedback' and len(bytes.fromhex(v.get('iv', ''))) != h:
                failures.append(f'{where}: feedback IV is not exactly {h} bytes')
            if v['function'] == 'hkdf' and not v['ikm']:
                failures.append(f'{where}: empty input keying material')
        except (KeyError, ValueError, TypeError) as exc:
            failures.append(f'boundary vector {v.get("name")}: malformed: {exc!r}')
    if {k: sorted(x) for k, x in got.items()} != want:
        failures.append(f'boundary set functions, hashes and output lengths are '
                        f'{ {k: sorted(x) for k, x in got.items()} }, expected {want}')
    return failures


def slice_answers(doc):
    """Recompute every derivedKey of the slice from its own inputs. Return failure strings."""
    failures = []
    for g in doc.get('testGroups', []):
        hash_alg = g.get('hmacAlg')
        if hash_alg not in HASHLIB:
            continue
        for c in g.get('tests', []):
            got = pbkdf2(hash_alg, c['password'].encode('ascii'), bytes.fromhex(c['salt']),
                         c['iterationCount'], c['keyLen'] // 8)
            if got.hex().upper() != c['derivedKey'].upper():
                failures.append(f'slice tgId {g["tgId"]} tcId {c["tcId"]} ({hash_alg}): '
                                f'derivedKey differs from PBKDF2 of its inputs')
    return failures


def boundary_vectors():
    vectors = []
    for hash_alg in BOUNDARY_HASHES:
        h = digest_size(hash_alg)
        pw, salt, iterations, key_len = slice_case_inputs(hash_alg, 1)
        for length in (key_len, C_MAX_OUT):
            vectors.append({
                'name': f'{hash_alg} pbkdf2 {length}',
                'function': 'pbkdf2',
                'hash': hash_alg,
                'hash_len': h,
                'password': pw.hex(),
                'salt': salt.hex(),
                'iterations': iterations,
                'out_len': length,
                'out': pbkdf2(hash_alg, pw, salt, iterations, length).hex(),
            })
        length = 255 * h
        tag = f'kdf-vectors/boundary/{hash_alg}/hkdf'
        hkdf_salt = stream(f'{tag}/salt', h)
        ikm = stream(f'{tag}/ikm', h)
        info = stream(f'{tag}/info', 16)
        vectors.append({
            'name': f'{hash_alg} hkdf {length}',
            'function': 'hkdf',
            'hash': hash_alg,
            'hash_len': h,
            'salt': hkdf_salt.hex(),
            'ikm': ikm.hex(),
            'info': info.hex(),
            'out_len': length,
            'out': hkdf(hash_alg, hkdf_salt, ikm, info, length).hex(),
        })
        for function in ('kbkdf_counter', 'kbkdf_feedback', 'kbkdf_double_pipeline'):
            for length in (1, C_MAX_OUT):
                tag = f'kdf-vectors/boundary/{hash_alg}/{function}/{length}'
                key = stream(f'{tag}/key', KBKDF_KEY_LEN)
                context = stream(f'{tag}/context', 16)
                v = {
                    'name': f'{hash_alg} {function} {length}',
                    'function': function,
                    'hash': hash_alg,
                    'hash_len': h,
                    'key': key.hex(),
                    'label': KBKDF_LABEL.hex(),
                    'context': context.hex(),
                }
                if function == 'kbkdf_counter':
                    out = kbkdf_counter(hash_alg, key, KBKDF_LABEL, context, length)
                elif function == 'kbkdf_feedback':
                    iv = stream(f'{tag}/iv', h)
                    v['iv'] = iv.hex()
                    out = kbkdf_feedback(hash_alg, key, iv, KBKDF_LABEL, context, length)
                else:
                    out = kbkdf_double_pipeline(hash_alg, key, KBKDF_LABEL, context, length)
                v['out_len'] = length
                v['out'] = out.hex()
                vectors.append(v)
    return vectors


def recompute(v):
    """The output of boundary vector `v`, recomputed from its own inputs."""
    x = {k: bytes.fromhex(v[k]) for k in ('password', 'salt', 'ikm', 'info', 'key', 'label',
                                         'context', 'iv') if k in v}
    f, hash_alg, length = v['function'], v['hash'], v['out_len']
    if f == 'pbkdf2':
        return pbkdf2(hash_alg, x['password'], x['salt'], v['iterations'], length)
    if f == 'hkdf':
        return hkdf(hash_alg, x['salt'], x['ikm'], x['info'], length)
    if f == 'kbkdf_counter':
        return kbkdf_counter(hash_alg, x['key'], x['label'], x['context'], length)
    if f == 'kbkdf_feedback':
        return kbkdf_feedback(hash_alg, x['key'], x['iv'], x['label'], x['context'], length)
    if f == 'kbkdf_double_pipeline':
        return kbkdf_double_pipeline(hash_alg, x['key'], x['label'], x['context'], length)
    raise ValueError(f'unknown function {f}')


def boundary_answers(doc):
    """Recompute every boundary output from its own inputs. Return failure strings."""
    failures = []
    for v in doc.get('vectors', []):
        try:
            if recompute(v).hex() != v['out'].lower() or len(v['out']) != 2 * v['out_len']:
                failures.append(f'boundary vector {v["name"]}: out differs from its inputs')
        except (KeyError, ValueError) as exc:
            failures.append(f'boundary vector {v.get("name")}: {exc}')
    return failures


def boundary_json(vectors):
    doc = {
        'description': 'Key-derivation boundary vectors for HMAC-SHA-256, -384 and -512: '
                       'PBKDF2 (SP 800-132) at the all-minimum case and at 16,320 bytes, '
                       'one-call HKDF (RFC 5869) at 255 x H bytes, and the SP 800-108 Rev. 1 '
                       'counter, feedback and double-pipeline modes at 1 and 16,320 bytes, '
                       'with fixed data Label || 0x00 || Context || [L]_32, a 32-bit counter '
                       'before the fixed data in counter mode, no counter in the other two, and '
                       'a feedback IV of H bytes. Computed with the Python standard library '
                       '(hashlib, hmac), independently of the module. Fields are described in '
                       'the docstring of the source script.',
        'source': SOURCE,
        'vectors': vectors,
    }
    return (json.dumps(doc, indent=2) + '\n').encode('ascii')


def slice_json(doc):
    return (json.dumps(doc, indent=2) + '\n').encode('ascii')


C_FIELDS = (
    ('secret', ('password', 'ikm', 'key')),
    ('salt', ('salt',)),
    ('info', ('info',)),
    ('label', ('label',)),
    ('context', ('context',)),
    ('iv', ('iv',)),
    ('out', ('out',)),
)
C_FUNCTION = {
    'pbkdf2': 'KDF_BV_PBKDF2',
    'hkdf': 'KDF_BV_HKDF',
    'kbkdf_counter': 'KDF_BV_KBKDF_COUNTER',
    'kbkdf_feedback': 'KDF_BV_KBKDF_FEEDBACK',
    'kbkdf_double_pipeline': 'KDF_BV_KBKDF_DOUBLE_PIPELINE',
}


def c_array(name, data):
    lines = [f'static const uint8_t {name}[{len(data)}] = {{']
    for i in range(0, len(data), 16):
        lines.append('    ' + ','.join(f'0x{b:02x}' for b in data[i:i + 16]) + ',')
    lines.append('};')
    return lines


def boundary_header(vectors):
    out = [
        '/*',
        ' * Generated by scripts/gen-kdf-vectors.py; do not edit. --check compares this file',
        ' * with the generator\'s output byte for byte.',
        ' *',
        ' * The key-derivation boundary vectors of',
        ' * crates/oxicrypt-kdf/tests/data/kdf_boundary_vectors.json, in the same order, computed',
        ' * with the Python standard library independently of the module. KDF_BOUNDARY_VECTORS',
        ' * holds one entry per vector. `secret` is the PBKDF2 password, the HKDF input keying',
        ' * material or the SP 800-108 key-derivation key. `salt` is the PBKDF2 or HKDF salt,',
        ' * `info` the HKDF info, `label` and `context` the SP 800-108 label and context, and `iv`',
        ' * the feedback-mode IV of `hash_len` bytes. `iterations` is the PBKDF2 iteration count.',
        ' * A field the function does not take is NULL with length 0, and `iterations` is 0. `out`',
        ' * is the expected output of `out_len` bytes.',
        ' */',
        '#ifndef OXICRYPT_KDF_BOUNDARY_VECTORS_H',
        '#define OXICRYPT_KDF_BOUNDARY_VECTORS_H',
        '',
        '#include <stddef.h>',
        '#include <stdint.h>',
        '',
        'enum kdf_boundary_function {',
        '    KDF_BV_PBKDF2,',
        '    KDF_BV_HKDF,',
        '    KDF_BV_KBKDF_COUNTER,',
        '    KDF_BV_KBKDF_FEEDBACK,',
        '    KDF_BV_KBKDF_DOUBLE_PIPELINE,',
        '};',
        '',
        'struct kdf_boundary_vector {',
        '    const char *name;',
        '    enum kdf_boundary_function function;',
        '    size_t hash_len;',
        '    const uint8_t *secret;',
        '    size_t secret_len;',
        '    const uint8_t *salt;',
        '    size_t salt_len;',
        '    const uint8_t *info;',
        '    size_t info_len;',
        '    const uint8_t *label;',
        '    size_t label_len;',
        '    const uint8_t *context;',
        '    size_t context_len;',
        '    const uint8_t *iv;',
        '    size_t iv_len;',
        '    uint32_t iterations;',
        '    const uint8_t *out;',
        '    size_t out_len;',
        '};',
        '',
    ]
    entries = []
    for i, v in enumerate(vectors):
        fields = {}
        for field, keys in C_FIELDS:
            key = next((k for k in keys if k in v), None)
            if key is None:
                fields[field] = ('NULL', 0)
                continue
            name = f'KDF_BV_{i}_{field.upper()}'
            data = bytes.fromhex(v[key])
            out.extend(c_array(name, data))
            fields[field] = (name, len(data))
        out.append('')
        entry = [f'    {{"{v["name"]}", {C_FUNCTION[v["function"]]}, {v["hash_len"]},']
        for field, _ in C_FIELDS[:-1]:
            entry.append(f'     {fields[field][0]}, {fields[field][1]},')
        entry.append(f'     {v.get("iterations", 0)},')
        entry.append(f'     {fields["out"][0]}, {fields["out"][1]}}},')
        entries.extend(entry)
    out.append('static const struct kdf_boundary_vector KDF_BOUNDARY_VECTORS[] = {')
    out.extend(entries)
    out.append('};')
    out.append('')
    out.append(f'#define KDF_BOUNDARY_VECTOR_COUNT {len(vectors)}')
    out.append('')
    out.append('#endif')
    return ('\n'.join(out) + '\n').encode('ascii')


def main():
    parser = argparse.ArgumentParser(
        description='Generate or check the PBKDF2 slice and the KDF boundary vectors.')
    parser.add_argument('--check', action='store_true',
                        help='check the files on disk against the regenerated ones; write nothing')
    parser.add_argument('--root', type=Path, default=REPO,
                        help='directory the three files are read from and written under '
                             '(default: the repository root)')
    args = parser.parse_args()

    failures, count = anchors()
    if failures:
        print('gen-kdf-vectors: NIST anchor FAILED', file=sys.stderr)
        for f in failures:
            print(f'  - {f}', file=sys.stderr)
        return 1
    print(f'gen-kdf-vectors: NIST anchors matched {count} cases '
          f'(fixed data; PBKDF2 CAST; HKDF and the counter, feedback and double-pipeline modes '
          f'over SHA2-256, SHA2-384 and SHA2-512; multi-block counter mode over SHA2-256 and '
          f'SHA2-512)')

    slice_doc = generate_slice()
    vectors = boundary_vectors()
    failures = (slice_assertions(slice_doc) + boundary_assertions({'vectors': vectors})
                + boundary_answers({'vectors': vectors}))
    if failures:
        print('gen-kdf-vectors: generated vectors FAILED', file=sys.stderr)
        for f in failures:
            print(f'  - {f}', file=sys.stderr)
        return 1
    files = {
        SLICE: slice_json(slice_doc),
        BOUNDARY_JSON: boundary_json(vectors),
        BOUNDARY_HEADER: boundary_header(vectors),
    }

    if args.check:
        for rel in (SLICE, BOUNDARY_JSON):
            path = args.root / rel
            try:
                doc = json.loads(path.read_text())
            except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                failures.append(f'cannot read {path}: {exc}')
                continue
            try:
                if rel == SLICE:
                    failures += slice_assertions(doc) + slice_answers(doc)
                else:
                    failures += boundary_assertions(doc) + boundary_answers(doc)
            except (KeyError, ValueError, TypeError, AttributeError) as exc:
                failures.append(f'{path}: malformed: {exc!r}')
        for rel, data in files.items():
            path = args.root / rel
            if not path.is_file():
                failures.append(f'{path} not found')
            elif path.read_bytes() != data:
                failures.append(f'{path} differs from the regenerated file; run {SOURCE} to '
                                f'rewrite it')
        if failures:
            print('gen-kdf-vectors: check FAILED', file=sys.stderr)
            for f in failures:
                print(f'  - {f}', file=sys.stderr)
            return 1
        print(f'gen-kdf-vectors: {SLICE_CASES} slice cases and {len(vectors)} boundary vectors '
              f'recomputed; all three files are up to date')
        return 0

    for rel, data in files.items():
        path = args.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        print(f'gen-kdf-vectors: wrote {path}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
