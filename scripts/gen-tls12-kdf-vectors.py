#!/usr/bin/env python3
"""Generate the TLS 1.2 key-derivation test vectors from an independent reference computation.

Computes, with the Python standard library's HMAC only:

  - the TLS 1.2 PRF of RFC 5246 Section 5:
        P_hash(secret, seed) = HMAC_hash(secret, A(1) + seed) + HMAC_hash(secret, A(2) + seed) + ...
        A(0) = seed, A(i) = HMAC_hash(secret, A(i-1))
        PRF(secret, label, seed) = P_<hash>(secret, label + seed)
  - the extended master secret of RFC 7627 Section 4:
        master_secret = PRF(pre_master_secret, "extended master secret", session_hash)[0..47]
  - the key block of RFC 5246 Section 6.3:
        key_block = PRF(master_secret, "key expansion", server_random + client_random)

Before writing or checking anything, the script recomputes `masterSecret` and `keyBlock` for every
case of the vendored NIST ACVP sample (TLS-v1.2-KDF-RFC7627, kat-slice.json) and requires all 18
to match. If any case differs, or the case count is not 18, it names the case, exits 1 and writes
nothing. The generated vectors are trusted only because the same functions reproduce NIST.

Every generated input is deterministic: bytes are drawn from a SHA-256 counter stream over an ASCII
tag naming the hash, the field and the length. Nothing is random, so regeneration is byte-identical.

Usage:
  gen-tls12-kdf-vectors.py            run the NIST anchor, then write the vector file
  gen-tls12-kdf-vectors.py --check    run the NIST anchor, regenerate in memory and compare with
                                      the file on disk byte for byte; writes nothing
  --path PATH                         use PATH instead of the default vector file

Exit 0 = pass, 1 = failure.
"""
import argparse
import hashlib
import hmac
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NIST_SLICE = (REPO / 'vendor' / 'nist' / 'acvp-server' / 'gen-val' / 'json-files'
              / 'TLS-v1.2-KDF-RFC7627' / 'kat-slice.json')
VECTORS = REPO / 'crates' / 'oxicrypt-tls-kdf' / 'tests' / 'data' / 'tls12_kdf_vectors.json'
SOURCE = 'scripts/gen-tls12-kdf-vectors.py'

NIST_CASE_COUNT = 18
HASHES = {'SHA2-256': hashlib.sha256, 'SHA2-384': hashlib.sha384, 'SHA2-512': hashlib.sha512}
PRE_MASTER_SECRET_LENGTHS = (1, 14, 48, 129, 512)
RANDOM_LENGTH = 32
MASTER_SECRET_LENGTH = 48
KEY_BLOCK_LENGTH = 256


def p_hash(digest, secret, seed, length):
    # RFC 5246 Section 5: A(0) = seed, A(i) = HMAC(secret, A(i-1)); output HMAC(secret, A(i) + seed).
    out = b''
    a = seed
    while len(out) < length:
        a = hmac.new(secret, a, digest).digest()
        out += hmac.new(secret, a + seed, digest).digest()
    return out[:length]


def prf(digest, secret, label, seed, length):
    # RFC 5246 Section 5: PRF(secret, label, seed) = P_<hash>(secret, label + seed).
    return p_hash(digest, secret, label + seed, length)


def extended_master_secret(digest, pre_master_secret, session_hash):
    # RFC 7627 Section 4.
    return prf(digest, pre_master_secret, b'extended master secret', session_hash,
               MASTER_SECRET_LENGTH)


def key_block(digest, master_secret, server_random, client_random, length):
    # RFC 5246 Section 6.3: server_random precedes client_random.
    return prf(digest, master_secret, b'key expansion', server_random + client_random, length)


def anchor():
    """Return a list of failure strings; empty means all NIST cases matched."""
    try:
        doc = json.loads(NIST_SLICE.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return [f'cannot read NIST sample {NIST_SLICE}: {exc}']
    failures = []
    compared = 0
    for group in doc['testGroups']:
        hash_alg = group['hashAlg']
        if hash_alg not in HASHES:
            failures.append(f'tgId {group["tgId"]}: unsupported hashAlg {hash_alg}')
            continue
        digest = HASHES[hash_alg]
        # keyBlockLength is in bits.
        kb_len = group['keyBlockLength'] // 8
        for case in group['tests']:
            where = f'tgId {group["tgId"]} tcId {case["tcId"]} ({hash_alg})'
            ms = extended_master_secret(digest, bytes.fromhex(case['preMasterSecret']),
                                        bytes.fromhex(case['sessionHash']))
            kb = key_block(digest, ms, bytes.fromhex(case['serverRandom']),
                           bytes.fromhex(case['clientRandom']), kb_len)
            expected_ms = bytes.fromhex(case['masterSecret'])
            expected_kb = bytes.fromhex(case['keyBlock'])
            if ms != expected_ms:
                failures.append(f'{where}: masterSecret mismatch: got {ms.hex()}, '
                                f'NIST {expected_ms.hex()}')
            if kb != expected_kb:
                failures.append(f'{where}: keyBlock mismatch: got {kb.hex()}, '
                                f'NIST {expected_kb.hex()}')
            compared += 1
    if compared != NIST_CASE_COUNT:
        failures.append(f'compared {compared} NIST cases, expected {NIST_CASE_COUNT}')
    return failures


def stream(tag, length):
    """`length` bytes of SHA-256(tag || counter) for counter = 0, 1, ... as 4-byte big-endian."""
    out = b''
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(tag.encode('ascii') + counter.to_bytes(4, 'big')).digest()
        counter += 1
    return out[:length]


def generate():
    vectors = []
    for hash_alg, digest in HASHES.items():
        hash_len = digest().digest_size
        for pms_len in PRE_MASTER_SECRET_LENGTHS:
            def field(name, length):
                return stream(f'tls12-kdf-vectors/{hash_alg}/pms{pms_len}/{name}/{length}', length)
            pms = field('pre_master_secret', pms_len)
            session_hash = field('session_hash', hash_len)
            server_random = field('server_random', RANDOM_LENGTH)
            client_random = field('client_random', RANDOM_LENGTH)
            ms = extended_master_secret(digest, pms, session_hash)
            kb = key_block(digest, ms, server_random, client_random, KEY_BLOCK_LENGTH)
            vectors.append({
                'hash': hash_alg,
                'pre_master_secret_len': pms_len,
                'session_hash_len': hash_len,
                'key_block_len': KEY_BLOCK_LENGTH,
                'pre_master_secret': pms.hex(),
                'session_hash': session_hash.hex(),
                'server_random': server_random.hex(),
                'client_random': client_random.hex(),
                'master_secret': ms.hex(),
                'key_block': kb.hex(),
            })
    doc = {
        'description': 'TLS 1.2 extended master secret (RFC 7627 Section 4) and key block '
                       '(RFC 5246 Section 6.3) vectors, computed with an independent '
                       'standard-library HMAC implementation of the RFC 5246 Section 5 PRF.',
        'source': SOURCE,
        'vectors': vectors,
    }
    return (json.dumps(doc, indent=2) + '\n').encode('ascii')


def main():
    parser = argparse.ArgumentParser(description='Generate or check the TLS 1.2 KDF vectors.')
    parser.add_argument('--check', action='store_true',
                        help='compare the regenerated vectors with the file on disk; write nothing')
    parser.add_argument('--path', type=Path, default=VECTORS,
                        help='vector file to write or check (default: %(default)s)')
    args = parser.parse_args()

    failures = anchor()
    if failures:
        print('gen-tls12-kdf-vectors: NIST anchor FAILED', file=sys.stderr)
        for f in failures:
            print(f'  - {f}', file=sys.stderr)
        return 1
    print(f'gen-tls12-kdf-vectors: NIST anchor matched {NIST_CASE_COUNT} cases')

    data = generate()
    if args.check:
        if not args.path.is_file():
            print(f'FAIL: {args.path} not found', file=sys.stderr)
            return 1
        if args.path.read_bytes() != data:
            print(f'FAIL: {args.path} differs from the regenerated vectors; '
                  f'run {SOURCE} to rewrite it', file=sys.stderr)
            return 1
        print(f'gen-tls12-kdf-vectors: {args.path} is up to date')
        return 0

    args.path.parent.mkdir(parents=True, exist_ok=True)
    args.path.write_bytes(data)
    print(f'gen-tls12-kdf-vectors: wrote {args.path}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
