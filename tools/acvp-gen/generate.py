#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""
Generator for oxicrypt NIST-derived power-up KAT constants.

This tool produces:
  - crates/oxicrypt-test-vectors/src/generated.rs
  - vendor/nist/acvp-server/gen-val/json-files/<dir>/kat-slice.json (slim)
  - vendor/nist/acvp-server/gen-val/json-files/HMAC-key-lengths/kat-slice.json
  - vendor/nist/fips202-examples/<function>_Msg1600.json
  - vendor/nist/cavp-shs/shabytetestvectors/<file>.rsp (copied as found)
  - vendor/nist/MANIFEST.toml

Sources:
  - CAVP Secure Hash Standard byte test vectors (SHA-1, SHA-2 family)
    https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip
  - NIST ACVP-Server internalProjection.json at a pinned commit
    https://github.com/usnistgov/ACVP-Server
  - NIST example values for FIPS 202, one PDF for each function and message
    length, read with `pdftotext`; `FIPS202_EXAMPLES_URL` below

Selection policy: for each hash, MAC and KDF variant we pick a single
byte-aligned AFT (Algorithm Functional Test) or long-message case, for
SHA-3 the shortest above the rate and for SHA-1 and SHA-2 the shortest that
takes every path of `update` in the self-test; the AES slices keep
the cases their `pick_aes_*` function describes. No SHAKE128 case of
ACVP-Server or CAVP has both a message and an output longer than the rate,
so the SHAKE self-tests use the FIPS 202 examples with a 1600-bit message,
and the ACVP cases serve the harness alone. No HMAC case of ACVP-Server has
a full-length MAC, so the HMAC self-tests take their vectors from
scripts/gen-hash-cast-vectors.py, which anchors itself on the HMAC slices
written here. Where ACVP tests a truncated KBKDF output, the KAT in
Rust derives the ACVP keyOutLength and no more, so it validates the
primitive with an unmodified NIST vector.

Re-run from the repo root with the working cache directories:
  python3 tools/acvp-gen/generate.py \\
      --acvp-cache /tmp/acvp \\
      --cavp-shs /tmp/shs/shabytetestvectors \\
      --fips202-examples /tmp/fips202

ACVP-Server is pinned by `ACVP_COMMIT` below; the generator writes that
commit into vendor/nist/MANIFEST.toml.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

# ACVP-Server commit pinned for this generator run.
ACVP_COMMIT = "3611942ea10c070dd8bc6afec5682d56c307de8a"

# Where NIST publishes its example values for FIPS 202.
FIPS202_EXAMPLES_URL = (
    "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines"
    "/documents/examples/"
)

# The bytes a hash self-test feeds in its first update: `CAST_SPLIT` of
# crates/oxicrypt-sha/src/lib.rs.
CAST_SPLIT = 100

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def rust_byte_array(name: str, data: bytes, comment: str) -> str:
    """Emit a `pub const NAME: [u8; N] = [ .. ];` Rust declaration."""
    lines = [f"/// {comment}", f"pub const {name}: [u8; {len(data)}] = ["]
    for i in range(0, len(data), 12):
        chunk = data[i : i + 12]
        lines.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
    lines.append("];")
    return "\n".join(lines)


def rust_empty_array(name: str, comment: str) -> str:
    return (
        f"/// {comment}\n"
        f"pub const {name}: [u8; 0] = [];"
    )


def rust_usize_const(name: str, value: int, comment: str) -> str:
    return f"/// {comment}\npub const {name}: usize = {value};"


def parse_shs_rsp(path: Path) -> list[dict]:
    """Parse a CAVS message-test .rsp file into a list of {Len, Msg, MD}."""
    out: list[dict] = []
    current: dict = {}
    with path.open() as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("["):
                continue
            if "=" in line:
                k, _, v = line.partition("=")
                k = k.strip()
                v = v.strip()
                if k == "Len":
                    current = {"Len": int(v)}
                elif k == "Msg":
                    current["Msg"] = v
                elif k == "MD":
                    current["MD"] = v
                    out.append(current)
                    current = {}
    return out


def takes_every_path(msg_bytes: int, block_bytes: int) -> bool:
    """Whether a message fed as `CAST_SPLIT` bytes and the rest completes a
    buffered block, passes a whole block that is not buffered, and leaves a
    remainder."""
    first, second = CAST_SPLIT, msg_bytes - CAST_SPLIT
    if second <= 0:
        return False
    buffered = first % block_bytes
    fill = block_bytes - buffered
    if buffered == 0 or second < fill:
        return False
    direct = first // block_bytes + (second - fill) // block_bytes
    return direct > 0 and (second - fill) % block_bytes > 0


def pick_shs_vector(path: Path, block_bytes: int) -> dict:
    """Pick the shortest byte-aligned case that `takes_every_path` accepts."""
    tests = [
        tc
        for tc in parse_shs_rsp(path)
        if tc["Len"] % 8 == 0 and takes_every_path(tc["Len"] // 8, block_bytes)
    ]
    if not tests:
        raise RuntimeError(f"no case of {path} takes every path of the self-test")
    tc = min(tests, key=lambda t: t["Len"])
    tc["msg_bytes"] = bytes.fromhex(tc["Msg"])
    tc["md_bytes"] = bytes.fromhex(tc["MD"])
    return tc


def pick_sha3_vector(json_path: Path, rate_bytes: int) -> dict:
    """Pick the shortest byte-aligned AFT case whose message is longer than
    the rate, so that the self-test permutes while absorbing."""
    d = json.loads(json_path.read_text())
    tg = d["testGroups"][0]
    if tg["testType"] != "AFT":
        raise RuntimeError(f"the first group of {json_path} is not AFT")
    tests = [
        tc
        for tc in tg["tests"]
        if int(tc["len"]) % 8 == 0 and int(tc["len"]) > 8 * rate_bytes
    ]
    if not tests:
        raise RuntimeError(f"no byte-aligned case above {rate_bytes} bytes in {json_path}")
    tc = min(tests, key=lambda t: (int(t["len"]), int(t["tcId"])))
    return {
        "algorithm": d["algorithm"],
        "revision": d["revision"],
        "tgId": tg["tgId"],
        "tcId": tc["tcId"],
        "len_bits": int(tc["len"]),
        "msg_bytes": bytes.fromhex(tc["msg"]),
        "md_bytes": bytes.fromhex(tc["md"]),
    }


def pick_shake_vector(json_path: Path, prefer_max_out: int = 600) -> dict:
    d = json.loads(json_path.read_text())
    tg = d["testGroups"][0]
    candidates = []
    for tc in tg["tests"]:
        ml = int(tc["len"])
        ol = int(tc["outLen"])
        if ml > 0 and ml % 8 == 0 and ol > 0 and ol % 8 == 0:
            candidates.append(tc)
    if not candidates:
        raise RuntimeError(f"no byte-aligned SHAKE tests in {json_path}")
    # Prefer small message AND small output below the preferred cap.
    filtered = [tc for tc in candidates if int(tc["outLen"]) <= prefer_max_out]
    pool = filtered if filtered else candidates
    pool.sort(key=lambda t: (int(t["len"]), int(t["outLen"]), int(t["tcId"])))
    tc = pool[0]
    return {
        "algorithm": d["algorithm"],
        "revision": d["revision"],
        "tgId": tg["tgId"],
        "tcId": int(tc["tcId"]),
        "msg_len_bits": int(tc["len"]),
        "out_len_bits": int(tc["outLen"]),
        "msg_bytes": bytes.fromhex(tc["msg"]),
        "md_bytes": bytes.fromhex(tc["md"]),
    }


def pick_hmac_vector(json_path: Path) -> dict:
    """Pick the byte-aligned HMAC AFT test with the smallest key and
    message, taking the first test of each group."""
    d = json.loads(json_path.read_text())
    alg = d["algorithm"]
    best = None
    best_tg = None
    for tg in d["testGroups"]:
        if tg.get("testType") != "AFT":
            continue
        # Per-group params (ACVP 1.0 HMAC) carry keyLen/msgLen/macLen.
        grp_key_len = tg.get("keyLen")
        grp_msg_len = tg.get("msgLen")
        grp_mac_len = tg.get("macLen")
        if (
            grp_key_len is None
            or grp_msg_len is None
            or grp_mac_len is None
            or grp_key_len % 8 != 0
            or grp_msg_len % 8 != 0
            or grp_mac_len % 8 != 0
            or grp_key_len == 0
            or grp_msg_len == 0
        ):
            continue
        for tc in tg["tests"]:
            key = bytes.fromhex(tc["key"])
            msg = bytes.fromhex(tc["msg"])
            mac = bytes.fromhex(tc["mac"])
            total = len(key) + len(msg)
            if best is None or total < best["_total"]:
                best = {
                    "algorithm": alg,
                    "tgId": tg["tgId"],
                    "tcId": tc["tcId"],
                    "key_len_bits": grp_key_len,
                    "msg_len_bits": grp_msg_len,
                    "mac_len_bits": grp_mac_len,
                    "key_bytes": key,
                    "msg_bytes": msg,
                    "mac_prefix_bytes": mac,
                    "_total": total,
                }
                best_tg = tg
            break  # smallest per group is its first tc
    if best is None:
        raise RuntimeError(f"no HMAC AFT vector in {json_path}")
    best.pop("_total")
    return best


def pick_hmac_key_length_cases(json_path: Path, block_bytes: int) -> list[dict]:
    """The first test of every byte-aligned AFT group whose key has one of the
    lengths the unit tests of `oxicrypt-hmac` use: 14 bytes, the block
    length, one byte more, four blocks and 65,536 bytes."""
    lengths = {8 * n for n in (14, block_bytes, block_bytes + 1, 4 * block_bytes, 65536)}
    d = json.loads(json_path.read_text())
    cases = []
    for tg in d["testGroups"]:
        if tg["testType"] != "AFT" or tg["keyLen"] not in lengths:
            continue
        if tg["msgLen"] % 8 != 0 or tg["macLen"] % 8 != 0:
            continue
        tc = tg["tests"][0]
        cases.append(
            {
                "algorithm": d["algorithm"],
                "tgId": tg["tgId"],
                "tcId": tc["tcId"],
                "keyLen": tg["keyLen"],
                "msgLen": tg["msgLen"],
                "macLen": tg["macLen"],
                "key": tc["key"],
                "msg": tc["msg"],
                "mac": tc["mac"],
            }
        )
    return cases


def read_fips202_example(pdf: Path) -> tuple[bytes, bytes]:
    """The message and the output of one SHAKE example. The message is
    printed as bits, the first bit of each byte the least significant one
    (FIPS 202 Appendix B.1), and the output as bytes."""
    text = subprocess.run(
        ["pdftotext", "-layout", str(pdf), "-"], check=True, capture_output=True, text=True
    ).stdout
    _, _, rest = text.partition("Msg as bit string")
    bits = re.sub(r"\s", "", re.split(r"[^01\s]", rest, maxsplit=1)[0])
    _, _, out = text.rpartition("Output val is")
    if len(bits) != 1600:
        raise RuntimeError(f"no 1600-bit message in {pdf}")
    msg = bytes(int(bits[i : i + 8][::-1], 2) for i in range(0, len(bits), 8))
    return msg, bytes.fromhex("".join(out.split()))


def pick_kbkdf_counter_vector(kdf_json: dict, mac_mode: str) -> dict:
    """Pick a counter-mode, before-fixed-data, counterLength=32 AFT test case
    for the given macMode. Groups whose keyOutLength is zero or not a
    multiple of 8 are skipped; of the rest, the one with the smallest
    keyOutLength wins."""
    best = None
    for tg in kdf_json["testGroups"]:
        if (
            tg.get("kdfMode") == "counter"
            and tg.get("counterLocation") == "before fixed data"
            and tg.get("counterLength") == 32
            and tg.get("macMode") == mac_mode
            and tg.get("testType") == "AFT"
        ):
            key_out_len = tg.get("keyOutLength", 0)
            if key_out_len == 0 or key_out_len % 8 != 0:
                continue
            for tc in tg["tests"]:
                key_in = bytes.fromhex(tc["keyIn"])
                fixed = bytes.fromhex(tc["fixedData"])
                key_out = bytes.fromhex(tc["keyOut"])
                if best is None or key_out_len < best["key_out_len_bits"]:
                    best = {
                        "macMode": mac_mode,
                        "tgId": tg["tgId"],
                        "tcId": int(tc["tcId"]),
                        "key_out_len_bits": key_out_len,
                        "key_in_bytes": key_in,
                        "fixed_data_bytes": fixed,
                        "key_out_bytes": key_out,
                    }
                break  # one tc per group is enough
    if best is None:
        raise RuntimeError(f"no KDF counter AFT for {mac_mode}")
    return best


def pick_kbkdf_feedback_vector(kdf_json: dict, mac_mode: str) -> dict:
    """Pick a feedback-mode AFT test case for the given macMode.

    Selection criteria — match SP 800-108 §4.2 in its simplest byte-
    aligned form so the Rust power-up KAT stays short and the PRF loop
    is the only thing being exercised:

      * kdfMode == "feedback"
      * counterLocation == "none"          (no counter block)
      * zeroLengthIv == False              (IV path is exercised)
      * keyOutLength > 0 and a multiple of 8 (byte-aligned output)

    Prefer the smallest byte-aligned output available (usually 8 bits
    = a single-byte `keyOut`, which still requires a full PRF block and
    then truncation)."""
    best = None
    for tg in kdf_json["testGroups"]:
        if (
            tg.get("kdfMode") == "feedback"
            and tg.get("counterLocation") == "none"
            and tg.get("zeroLengthIv") is False
            and tg.get("macMode") == mac_mode
            and tg.get("testType") == "AFT"
        ):
            key_out_len = tg.get("keyOutLength", 0)
            if key_out_len == 0 or key_out_len % 8 != 0:
                continue
            for tc in tg["tests"]:
                if not tc.get("iv"):
                    continue
                key_in = bytes.fromhex(tc["keyIn"])
                iv = bytes.fromhex(tc["iv"])
                fixed = bytes.fromhex(tc["fixedData"])
                key_out = bytes.fromhex(tc["keyOut"])
                if best is None or key_out_len < best["key_out_len_bits"]:
                    best = {
                        "macMode": mac_mode,
                        "tgId": tg["tgId"],
                        "tcId": int(tc["tcId"]),
                        "key_out_len_bits": key_out_len,
                        "key_in_bytes": key_in,
                        "iv_bytes": iv,
                        "fixed_data_bytes": fixed,
                        "key_out_bytes": key_out,
                    }
                break  # one tc per group is enough
    if best is None:
        raise RuntimeError(f"no KDF feedback AFT for {mac_mode}")
    return best


def pick_kbkdf_double_pipeline_vector(kdf_json: dict, mac_mode: str) -> dict:
    """Pick a double-pipeline-iteration AFT test case for the given macMode.

    Selection criteria — match SP 800-108 §4.3 in its simplest byte-
    aligned form:

      * kdfMode == "double pipeline iteration"
      * counterLocation == "none"          (no counter block)
      * keyOutLength > 0 and a multiple of 8 (byte-aligned output)

    Per §4.3 the IV is unused (the inner pipeline seeds `A(0) = FixedData`),
    so `zeroLengthIv` does not matter for output agreement. Prefer the
    smallest byte-aligned output available."""
    best = None
    for tg in kdf_json["testGroups"]:
        if (
            tg.get("kdfMode") == "double pipeline iteration"
            and tg.get("counterLocation") == "none"
            and tg.get("macMode") == mac_mode
            and tg.get("testType") == "AFT"
        ):
            key_out_len = tg.get("keyOutLength", 0)
            if key_out_len == 0 or key_out_len % 8 != 0:
                continue
            for tc in tg["tests"]:
                key_in = bytes.fromhex(tc["keyIn"])
                fixed = bytes.fromhex(tc["fixedData"])
                key_out = bytes.fromhex(tc["keyOut"])
                if best is None or key_out_len < best["key_out_len_bits"]:
                    best = {
                        "macMode": mac_mode,
                        "tgId": tg["tgId"],
                        "tcId": int(tc["tcId"]),
                        "key_out_len_bits": key_out_len,
                        "key_in_bytes": key_in,
                        "fixed_data_bytes": fixed,
                        "key_out_bytes": key_out,
                    }
                break  # one tc per group is enough
    if best is None:
        raise RuntimeError(f"no KDF double-pipeline AFT for {mac_mode}")
    return best


# SP 800-56C Rev 2 §5 Two-Step KDF using HKDF, in "hybrid" form:
#
#     PRK = HMAC(salt, Z || T)       (Extract)
#     OKM = HKDF-Expand(PRK, FixedInfo, L)
#
# where T is an auxiliary shared secret (SP 800-56Cr2 §2) and
# FixedInfo (§5.1) is assembled from the pattern declared in the ACVP
# test group's `kdfConfiguration.fixedInfoPattern`. The power-up KAT
# runs it through the one-call `Hkdf*::derive_internal` with
# `ikm = Z || T` and `info = FixedInfo`.
#
# The FixedInfo encoder is evaluated here in Python so that the Rust
# KAT can consume a single pre-encoded `FIXED_INFO` byte string.


def _encode_party_info(party: dict) -> bytes:
    """ACVP fixedInfoPattern component: partyInfo = partyId || ephemeralData?."""
    out = bytes.fromhex(party["partyId"])
    if "ephemeralData" in party and party["ephemeralData"]:
        out += bytes.fromhex(party["ephemeralData"])
    return out


def encode_fixed_info(pattern: str, tc: dict, tg: dict) -> bytes:
    """Evaluate an ACVP fixedInfoPattern (FixedInfo, SP 800-56Cr2 §5.1)
    into raw bytes.

    Only the components we actually see in KDA-HKDF-Sp800-56Cr2 test
    groups are supported; adding a new one is a matter of extending
    the match below. Unknown components raise."""
    parts = [p for p in pattern.split("||") if p]
    kdf_cfg = tg["kdfConfiguration"]
    blob = b""
    for token in parts:
        if token == "uPartyInfo":
            blob += _encode_party_info(tc["fixedInfoPartyU"])
        elif token == "vPartyInfo":
            blob += _encode_party_info(tc["fixedInfoPartyV"])
        elif token == "l":
            # `l` encodes the output length in bits as a 32-bit
            # big-endian integer.
            blob += int(kdf_cfg["l"]).to_bytes(4, "big")
        elif token == "algorithmId":
            blob += bytes.fromhex(kdf_cfg.get("algorithmId", ""))
        elif token == "context":
            blob += bytes.fromhex(kdf_cfg.get("context", ""))
        elif token == "label":
            blob += bytes.fromhex(kdf_cfg.get("label", ""))
        elif token.startswith("literal[") and token.endswith("]"):
            blob += bytes.fromhex(token[len("literal[") : -1])
        else:
            raise RuntimeError(f"unsupported fixedInfo token: {token!r}")
    return blob


_HASH_BY_HMAC_ALG = {
    "SHA2-224": "sha224",
    "SHA2-256": "sha256",
    "SHA2-384": "sha384",
    "SHA2-512": "sha512",
    "SHA2-512/224": "sha512_224",
    "SHA2-512/256": "sha512_256",
    "SHA3-224": "sha3_224",
    "SHA3-256": "sha3_256",
    "SHA3-384": "sha3_384",
    "SHA3-512": "sha3_512",
}


def _hkdf_reference(salt: bytes, ikm: bytes, info: bytes, length: int, alg: str) -> bytes:
    """Python-side HKDF that every candidate test case must match before selection."""
    import hashlib
    import hmac as _hmac

    h_name = _HASH_BY_HMAC_ALG[alg]
    # Use hashlib.new(name) which handles sha512_224/256 via "sha512_224"
    # OpenSSL name when the direct attribute isn't exposed.
    def _hfn(data: bytes = b""):
        return hashlib.new(h_name, data)

    prk = _hmac.new(salt, ikm, _hfn).digest()
    out = b""
    prev = b""
    counter = 1
    while len(out) < length:
        prev = _hmac.new(prk, prev + info + bytes([counter]), _hfn).digest()
        out += prev
        counter += 1
    return out[:length]


def pick_kda_hkdf_vector(kda_doc: dict, hmac_alg: str) -> dict:
    """Pick a hybrid SP 800-56Cr2 KDA-HKDF test case for the given hmacAlg.

    Policy:
      * only testType=AFT, multiExpansion=False, fixedInfoEncoding=concatenation
      * only usesHybridSharedSecret=True (the ACVP-Server
        KDA-HKDF-Sp800-56Cr2 family ships no non-hybrid groups)
      * only `fixedInfoPattern` components we actually support
      * output length must be a whole byte multiple
      * prefer the smallest (z + t + fixedInfo + dkm) to keep generated.rs
        manageable; break ties by (tgId, tcId) for reproducibility
      * the selected vector is re-derived in Python and must agree
        with the expected `dkm` byte-for-byte, otherwise we abort
    """
    best: dict | None = None
    for tg in kda_doc["testGroups"]:
        if "kdfConfiguration" not in tg:
            continue
        if tg.get("testType") != "AFT":
            continue
        if tg.get("multiExpansion"):
            continue
        if not tg.get("usesHybridSharedSecret"):
            continue
        cfg = tg["kdfConfiguration"]
        if cfg.get("kdfType") != "hkdf":
            continue
        if cfg.get("hmacAlg") != hmac_alg:
            continue
        if cfg.get("fixedInfoEncoding") != "concatenation":
            continue
        l_bits = int(cfg["l"])
        if l_bits <= 0 or l_bits % 8 != 0:
            continue
        pattern = cfg["fixedInfoPattern"]
        # Check that every component of the pattern is one we support
        # before attempting encoding.
        supported = {"uPartyInfo", "vPartyInfo", "l", "algorithmId", "context", "label"}
        parts = [p for p in pattern.split("||") if p]
        if not all(
            p in supported or (p.startswith("literal[") and p.endswith("]"))
            for p in parts
        ):
            continue
        for tc in tg["tests"]:
            kp = tc["kdfParameter"]
            z = bytes.fromhex(kp["z"])
            t = bytes.fromhex(kp.get("t", ""))
            salt = bytes.fromhex(kp["salt"])
            dkm = bytes.fromhex(tc["dkm"])
            try:
                fixed_info = encode_fixed_info(pattern, tc, tg)
            except RuntimeError:
                continue
            total = len(z) + len(t) + len(fixed_info) + len(dkm)
            # Sanity check against a reference HKDF computation.
            reference = _hkdf_reference(
                salt, z + t, fixed_info, l_bits // 8, hmac_alg
            )
            if reference != dkm:
                raise RuntimeError(
                    f"KDA-HKDF vector mismatch for {hmac_alg} "
                    f"tgId={tg['tgId']} tcId={tc['tcId']} — "
                    f"check encoder or upstream data"
                )
            cand = {
                "hmacAlg": hmac_alg,
                "tgId": tg["tgId"],
                "tcId": int(tc["tcId"]),
                "fixedInfoPattern": pattern,
                "l_bits": l_bits,
                "salt_bytes": salt,
                "z_bytes": z,
                "t_bytes": t,
                "ikm_bytes": z + t,  # hybrid: IKM = Z || T
                "fixed_info_bytes": fixed_info,
                "dkm_bytes": dkm,
                "party_u": tc["fixedInfoPartyU"],
                "party_v": tc["fixedInfoPartyV"],
                "_total": total,
            }
            if best is None or cand["_total"] < best["_total"] or (
                cand["_total"] == best["_total"]
                and (cand["tgId"], cand["tcId"]) < (best["tgId"], best["tcId"])
            ):
                best = cand
            # one tc per group is enough for the "smallest" heuristic
            break
    if best is None:
        raise RuntimeError(f"no KDA-HKDF vector for {hmac_alg}")
    best.pop("_total")
    return best


def write_sha3_slice(out_dir: Path, algo_dir: str, tc: dict, src_sha256: str) -> None:
    d = out_dir / "acvp-server" / "gen-val" / "json-files" / algo_dir
    d.mkdir(parents=True, exist_ok=True)
    slim = {
        "_source": {
            "repo": "usnistgov/ACVP-Server",
            "commit": ACVP_COMMIT,
            "path": f"gen-val/json-files/{algo_dir}/internalProjection.json",
            "internalProjection_sha256": src_sha256,
            "selected_tgId": tc["tgId"],
            "selected_tcId": tc["tcId"],
        },
        "algorithm": tc["algorithm"],
        "revision": tc["revision"],
        "testGroups": [
            {
                "tgId": tc["tgId"],
                "testType": "AFT",
                "tests": [
                    {
                        "tcId": tc["tcId"],
                        "len": tc["len_bits"],
                        "msg": tc["msg_bytes"].hex().upper(),
                        "md": tc["md_bytes"].hex().upper(),
                    }
                ],
            }
        ],
    }
    (d / "kat-slice.json").write_text(json.dumps(slim, indent=2) + "\n")


def write_shake_slice(out_dir: Path, algo_dir: str, tc: dict, src_sha256: str) -> None:
    d = out_dir / "acvp-server" / "gen-val" / "json-files" / algo_dir
    d.mkdir(parents=True, exist_ok=True)
    slim = {
        "_source": {
            "repo": "usnistgov/ACVP-Server",
            "commit": ACVP_COMMIT,
            "path": f"gen-val/json-files/{algo_dir}/internalProjection.json",
            "internalProjection_sha256": src_sha256,
            "selected_tgId": tc["tgId"],
            "selected_tcId": tc["tcId"],
        },
        "algorithm": tc["algorithm"],
        "revision": tc["revision"],
        "testGroups": [
            {
                "tgId": tc["tgId"],
                "testType": "AFT",
                "tests": [
                    {
                        "tcId": tc["tcId"],
                        "len": tc["msg_len_bits"],
                        "outLen": tc["out_len_bits"],
                        "msg": tc["msg_bytes"].hex().upper(),
                        "md": tc["md_bytes"].hex().upper(),
                    }
                ],
            }
        ],
    }
    (d / "kat-slice.json").write_text(json.dumps(slim, indent=2) + "\n")


def write_hmac_slice(out_dir: Path, algo_dir: str, tc: dict, src_sha256: str) -> str:
    """Write the slice of one case and return its SHA-256."""
    d = out_dir / "acvp-server" / "gen-val" / "json-files" / algo_dir
    d.mkdir(parents=True, exist_ok=True)
    slim = {
        "_source": {
            "repo": "usnistgov/ACVP-Server",
            "commit": ACVP_COMMIT,
            "path": f"gen-val/json-files/{algo_dir}/internalProjection.json",
            "internalProjection_sha256": src_sha256,
            "selected_tgId": tc["tgId"],
            "selected_tcId": tc["tcId"],
        },
        "algorithm": tc["algorithm"],
        "revision": "1.0",
        "testGroups": [
            {
                "tgId": tc["tgId"],
                "testType": "AFT",
                "keyLen": tc["key_len_bits"],
                "msgLen": tc["msg_len_bits"],
                "macLen": tc["mac_len_bits"],
                "tests": [
                    {
                        "tcId": tc["tcId"],
                        "keyLen": tc["key_len_bits"],
                        "msgLen": tc["msg_len_bits"],
                        "macLen": tc["mac_len_bits"],
                        "key": tc["key_bytes"].hex().upper(),
                        "msg": tc["msg_bytes"].hex().upper(),
                        "mac": tc["mac_prefix_bytes"].hex().upper(),
                    }
                ],
            }
        ],
    }
    path = d / "kat-slice.json"
    path.write_text(json.dumps(slim, indent=2) + "\n")
    return sha256_file(path)


def write_kdf_slice(
    out_dir: Path,
    algo_dir: str,
    counter_picks: list[dict],
    feedback_picks: list[dict],
    double_pipeline_picks: list[dict],
    src_sha256: str,
) -> None:
    d = out_dir / "acvp-server" / "gen-val" / "json-files" / algo_dir
    d.mkdir(parents=True, exist_ok=True)
    groups: list[dict] = []
    for p in counter_picks:
        groups.append(
            {
                "tgId": p["tgId"],
                "kdfMode": "counter",
                "counterLocation": "before fixed data",
                "counterLength": 32,
                "macMode": p["macMode"],
                "keyOutLength": p["key_out_len_bits"],
                "testType": "AFT",
                "tests": [
                    {
                        "tcId": p["tcId"],
                        "keyIn": p["key_in_bytes"].hex().upper(),
                        "fixedData": p["fixed_data_bytes"].hex().upper(),
                        "keyOut": p["key_out_bytes"].hex().upper(),
                    }
                ],
            }
        )
    for p in feedback_picks:
        groups.append(
            {
                "tgId": p["tgId"],
                "kdfMode": "feedback",
                "counterLocation": "none",
                "counterLength": 0,
                "zeroLengthIv": False,
                "macMode": p["macMode"],
                "keyOutLength": p["key_out_len_bits"],
                "testType": "AFT",
                "tests": [
                    {
                        "tcId": p["tcId"],
                        "keyIn": p["key_in_bytes"].hex().upper(),
                        "iv": p["iv_bytes"].hex().upper(),
                        "fixedData": p["fixed_data_bytes"].hex().upper(),
                        "keyOut": p["key_out_bytes"].hex().upper(),
                    }
                ],
            }
        )
    for p in double_pipeline_picks:
        groups.append(
            {
                "tgId": p["tgId"],
                "kdfMode": "double pipeline iteration",
                "counterLocation": "none",
                "counterLength": 0,
                "macMode": p["macMode"],
                "keyOutLength": p["key_out_len_bits"],
                "testType": "AFT",
                "tests": [
                    {
                        "tcId": p["tcId"],
                        "keyIn": p["key_in_bytes"].hex().upper(),
                        "fixedData": p["fixed_data_bytes"].hex().upper(),
                        "keyOut": p["key_out_bytes"].hex().upper(),
                    }
                ],
            }
        )
    slim = {
        "_source": {
            "repo": "usnistgov/ACVP-Server",
            "commit": ACVP_COMMIT,
            "path": f"gen-val/json-files/{algo_dir}/internalProjection.json",
            "internalProjection_sha256": src_sha256,
        },
        "algorithm": "KDF",
        "revision": "1.0",
        "testGroups": groups,
    }
    (d / "kat-slice.json").write_text(json.dumps(slim, indent=2) + "\n")


def pick_aes_aft_groups(
    doc: dict,
    *,
    tests_per_group: int = 3,
    require_byte_aligned: bool = False,
) -> list[dict]:
    """Pick one AFT group per (direction, keyLen) and trim each to
    ``tests_per_group`` tests.

    For modes with non-byte-aligned bit payloads (CTR), set
    ``require_byte_aligned=True`` to filter each group to tests whose
    ``payloadLen`` is a multiple of 8; this keeps the slice compatible
    with byte-oriented crypto primitives while still exercising the
    handler dispatch path.
    """
    picked: dict[tuple[str, int], dict] = {}
    for g in doc["testGroups"]:
        if g.get("testType") != "AFT":
            continue
        key = (g["direction"], g["keyLen"])
        if key in picked:
            continue
        tests = g["tests"]
        if require_byte_aligned:
            tests = [t for t in tests if t.get("payloadLen", 0) % 8 == 0]
        tests = tests[:tests_per_group]
        if not tests:
            continue
        trimmed = {k: v for k, v in g.items() if k != "tests"}
        trimmed["tests"] = tests
        picked[key] = trimmed
    # Return groups in deterministic order: encrypt first, then decrypt,
    # each ordered by keyLen.
    order = [
        ("encrypt", 128),
        ("encrypt", 192),
        ("encrypt", 256),
        ("decrypt", 128),
        ("decrypt", 192),
        ("decrypt", 256),
    ]
    return [picked[k] for k in order if k in picked]


def write_aes_slice(
    out_dir: Path,
    algo_dir: str,
    algorithm: str,
    groups: list[dict],
    src_sha256: str,
    *,
    revision: str = "1.0",
    selection: str | None = None,
) -> None:
    """Write the slice. ``selection`` says which cases of the source it
    keeps, for a slice that a filter makes."""
    d = out_dir / "acvp-server" / "gen-val" / "json-files" / algo_dir
    d.mkdir(parents=True, exist_ok=True)
    source = {
        "repo": "usnistgov/ACVP-Server",
        "commit": ACVP_COMMIT,
        "path": f"gen-val/json-files/{algo_dir}/internalProjection.json",
        "internalProjection_sha256": src_sha256,
    }
    if selection is not None:
        source["selection"] = selection
    slim = {
        "_source": source,
        "algorithm": algorithm,
        "revision": revision,
        "testGroups": groups,
    }
    (d / "kat-slice.json").write_text(json.dumps(slim, indent=2) + "\n")


def pick_aes_xts_groups(doc: dict) -> tuple[list[dict], str]:
    """Every case the module answers, in its own group, and the sentence
    that says which they are: whole bytes, and one data unit that is the
    payload. Groups left empty are dropped."""
    groups = []
    for g in doc["testGroups"]:
        tests = [
            t
            for t in g["tests"]
            if t["payloadLen"] % 8 == 0 and t["dataUnitLen"] == t["payloadLen"]
        ]
        if tests:
            groups.append({**g, "tests": tests})
    kept = sum(len(g["tests"]) for g in groups)
    total = sum(len(g["tests"]) for g in doc["testGroups"])
    return groups, (
        f"the {kept} of {total} cases whose payloadLen is a whole number of "
        "bytes and whose dataUnitLen equals it; the capability registers only "
        "those"
    )


def write_kda_hkdf_slice(
    out_dir: Path,
    algo_dir: str,
    picks: list[dict],
    src_sha256: str,
) -> None:
    d = out_dir / "acvp-server" / "gen-val" / "json-files" / algo_dir
    d.mkdir(parents=True, exist_ok=True)
    slim = {
        "_source": {
            "repo": "usnistgov/ACVP-Server",
            "commit": ACVP_COMMIT,
            "path": f"gen-val/json-files/{algo_dir}/internalProjection.json",
            "internalProjection_sha256": src_sha256,
        },
        "algorithm": "KDA",
        "mode": "HKDF",
        "revision": "Sp800-56Cr2",
        "testGroups": [
            {
                "tgId": p["tgId"],
                "testType": "AFT",
                "usesHybridSharedSecret": True,
                "multiExpansion": False,
                "kdfConfiguration": {
                    "kdfType": "hkdf",
                    "l": p["l_bits"],
                    "fixedInfoPattern": p["fixedInfoPattern"],
                    "fixedInfoEncoding": "concatenation",
                    "hmacAlg": p["hmacAlg"],
                },
                "tests": [
                    {
                        "tcId": p["tcId"],
                        "kdfParameter": {
                            "salt": p["salt_bytes"].hex().upper(),
                            "z": p["z_bytes"].hex().upper(),
                            "t": p["t_bytes"].hex().upper(),
                            "l": p["l_bits"],
                            "fixedInfoPattern": p["fixedInfoPattern"],
                            "fixedInputEncoding": "concatenation",
                            "hmacAlg": p["hmacAlg"],
                        },
                        "fixedInfoPartyU": p["party_u"],
                        "fixedInfoPartyV": p["party_v"],
                        "dkm": p["dkm_bytes"].hex().upper(),
                    }
                ],
            }
            for p in picks
        ],
    }
    (d / "kat-slice.json").write_text(json.dumps(slim, indent=2) + "\n")


SHA_CAVP_FILES = [
    # (stem, long-message file, display, block length in bytes)
    ("SHA_1", "SHA1LongMsg.rsp", "SHA-1", 64),
    ("SHA_224", "SHA224LongMsg.rsp", "SHA-224", 64),
    ("SHA_256", "SHA256LongMsg.rsp", "SHA-256", 64),
    ("SHA_384", "SHA384LongMsg.rsp", "SHA-384", 128),
    ("SHA_512", "SHA512LongMsg.rsp", "SHA-512", 128),
    ("SHA_512_224", "SHA512_224LongMsg.rsp", "SHA-512/224", 128),
    ("SHA_512_256", "SHA512_256LongMsg.rsp", "SHA-512/256", 128),
]

SHA3_ACVP_DIRS = [
    # (stem, acvp_dir, rate in bytes)
    ("SHA3_224", "SHA3-224-2.0", 144),
    ("SHA3_256", "SHA3-256-2.0", 136),
    ("SHA3_384", "SHA3-384-2.0", 104),
    ("SHA3_512", "SHA3-512-2.0", 72),
]

SHAKE_ACVP_DIRS = [
    ("SHAKE128", "SHAKE-128-FIPS202"),
    ("SHAKE256", "SHAKE-256-FIPS202"),
]

HMAC_ACVP_DIRS = [
    # (stem, acvp_dir, block length in bytes)
    ("HMAC_SHA_1", "HMAC-SHA-1-1.0", 64),
    ("HMAC_SHA2_224", "HMAC-SHA2-224-1.0", 64),
    ("HMAC_SHA2_256", "HMAC-SHA2-256-1.0", 64),
    ("HMAC_SHA2_384", "HMAC-SHA2-384-1.0", 128),
    ("HMAC_SHA2_512", "HMAC-SHA2-512-1.0", 128),
    ("HMAC_SHA2_512_224", "HMAC-SHA2-512-224-1.0", 128),
    ("HMAC_SHA2_512_256", "HMAC-SHA2-512-256-1.0", 128),
    ("HMAC_SHA3_224", "HMAC-SHA3-224-1.0", 144),
    ("HMAC_SHA3_256", "HMAC-SHA3-256-1.0", 136),
    ("HMAC_SHA3_384", "HMAC-SHA3-384-1.0", 104),
    ("HMAC_SHA3_512", "HMAC-SHA3-512-1.0", 72),
]

AES_ACVP_AFT_MODES = [
    # (algorithm, acvp_dir, require_byte_aligned)
    ("ACVP-AES-ECB", "ACVP-AES-ECB-1.0", False),
    ("ACVP-AES-CBC", "ACVP-AES-CBC-1.0", False),
    ("ACVP-AES-CTR", "ACVP-AES-CTR-1.0", True),
]

AES_ACVP_AEAD_MODES = [
    # (algorithm, acvp_dir, key in AES_AEAD_PICKERS)
    ("ACVP-AES-GCM", "ACVP-AES-GCM-1.0", "gcm"),
    ("ACVP-AES-CCM", "ACVP-AES-CCM-1.0", "ccm"),
    ("ACVP-AES-KW", "ACVP-AES-KW-1.0", "kw"),
    ("ACVP-AES-KWP", "ACVP-AES-KWP-1.0", "kw"),
]


def pick_aes_gcm_groups(
    doc: dict,
    *,
    tests_per_group: int = 3,
) -> list[dict]:
    """Pick GCM AFT groups with ivLen = 96, tagLen = 128 and
    ivGen = external, one per (direction, keyLen).

    The module generates every encryption IV itself (SP 800-38D §8.2.2)
    and registers ivGen = internal, so a fixed ciphertext is a known
    answer only where the vector supplies the IV. Decrypt groups are
    checked as known answers. Encrypt groups are kept for their key,
    AAD and plaintext: `acvp-harness/tests/round_trip.rs` rewrites them
    to ivGen = internal, drops each IV, and checks that every response's
    IV, ciphertext and tag decrypt to the vector's plaintext and that no
    IV repeats."""
    picked: dict[tuple[str, int], dict] = {}
    for g in doc["testGroups"]:
        if g.get("testType") != "AFT":
            continue
        if g.get("ivLen") != 96:
            continue
        if g.get("tagLen") != 128:
            continue
        if g.get("ivGen") != "external":
            continue
        key = (g["direction"], g["keyLen"])
        if key in picked:
            continue
        tests = g["tests"][:tests_per_group]
        if not tests:
            continue
        trimmed = {k: v for k, v in g.items() if k != "tests"}
        trimmed["tests"] = tests
        picked[key] = trimmed
    order = [
        ("encrypt", 128), ("encrypt", 192), ("encrypt", 256),
        ("decrypt", 128), ("decrypt", 192), ("decrypt", 256),
    ]
    return [picked[k] for k in order if k in picked]


def pick_aes_ccm_groups(
    doc: dict,
    *,
    tests_per_group: int = 3,
) -> list[dict]:
    """Pick CCM AFT groups with byte-aligned ivLen, payloadLen, aadLen,
    tagLen, and a tagLen of at least 64 bits, the floor the module's
    `CcmKey` accepts (SP 800-38C Appendix B). ivLen, payloadLen and
    aadLen are kept within the bounds `aes_ccm_capability` registers.
    One group per (direction, keyLen)."""
    picked: dict[tuple[str, int], dict] = {}
    for g in doc["testGroups"]:
        if g.get("testType") != "AFT":
            continue
        if g.get("payloadLen", 0) % 8 != 0:
            continue
        if g.get("aadLen", 0) % 8 != 0:
            continue
        if g.get("ivLen", 0) % 8 != 0:
            continue
        if g.get("tagLen", 0) % 8 != 0 or g.get("tagLen", 0) < 64:
            continue
        if not 56 <= g.get("ivLen", 0) <= 104:
            continue
        if g.get("payloadLen", 0) > 256:
            continue
        if g.get("aadLen", 0) > 524288:
            continue
        key = (g["direction"], g["keyLen"])
        if key in picked:
            continue
        tests = g["tests"][:tests_per_group]
        if not tests:
            continue
        trimmed = {k: v for k, v in g.items() if k != "tests"}
        trimmed["tests"] = tests
        picked[key] = trimmed
    order = [
        ("encrypt", 128), ("encrypt", 192), ("encrypt", 256),
        ("decrypt", 128), ("decrypt", 192), ("decrypt", 256),
    ]
    return [picked[k] for k in order if k in picked]


def pick_aes_kw_groups(
    doc: dict,
    *,
    tests_per_group: int = 3,
) -> list[dict]:
    """Pick KW/KWP AFT groups: one per (direction, keyLen)."""
    picked: dict[tuple[str, int], dict] = {}
    for g in doc["testGroups"]:
        if g.get("testType") != "AFT":
            continue
        key = (g["direction"], g["keyLen"])
        if key in picked:
            continue
        tests = g["tests"][:tests_per_group]
        if not tests:
            continue
        trimmed = {k: v for k, v in g.items() if k != "tests"}
        trimmed["tests"] = tests
        picked[key] = trimmed
    order = [
        ("encrypt", 128), ("encrypt", 192), ("encrypt", 256),
        ("decrypt", 128), ("decrypt", 192), ("decrypt", 256),
    ]
    return [picked[k] for k in order if k in picked]


KDA_HKDF_MAC_MODES = [
    # The ten HKDF hashes the module offers; it offers no HKDF over SHA-1.
    ("HKDF_SHA2_224", "SHA2-224", "SHA-224"),
    ("HKDF_SHA2_256", "SHA2-256", "SHA-256"),
    ("HKDF_SHA2_384", "SHA2-384", "SHA-384"),
    ("HKDF_SHA2_512", "SHA2-512", "SHA-512"),
    ("HKDF_SHA2_512_224", "SHA2-512/224", "SHA-512/224"),
    ("HKDF_SHA2_512_256", "SHA2-512/256", "SHA-512/256"),
    ("HKDF_SHA3_224", "SHA3-224", "SHA3-224"),
    ("HKDF_SHA3_256", "SHA3-256", "SHA3-256"),
    ("HKDF_SHA3_384", "SHA3-384", "SHA3-384"),
    ("HKDF_SHA3_512", "SHA3-512", "SHA3-512"),
]


KBKDF_MAC_MODES = [
    ("HMAC_SHA_1", "HMAC-SHA-1"),
    ("HMAC_SHA2_224", "HMAC-SHA2-224"),
    ("HMAC_SHA2_256", "HMAC-SHA2-256"),
    ("HMAC_SHA2_384", "HMAC-SHA2-384"),
    ("HMAC_SHA2_512", "HMAC-SHA2-512"),
    ("HMAC_SHA2_512_224", "HMAC-SHA2-512/224"),
    ("HMAC_SHA2_512_256", "HMAC-SHA2-512/256"),
    ("HMAC_SHA3_224", "HMAC-SHA3-224"),
    ("HMAC_SHA3_256", "HMAC-SHA3-256"),
    ("HMAC_SHA3_384", "HMAC-SHA3-384"),
    ("HMAC_SHA3_512", "HMAC-SHA3-512"),
]


GENERATED_HEADER = """\
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// @generated by tools/acvp-gen/generate.py — DO NOT EDIT MANUALLY.
//
// This file is generated from NIST-supplied test vectors and committed
// to the repository. Regenerate with:
//
//     python3 tools/acvp-gen/generate.py --acvp-cache DIR --cavp-shs DIR \\
//         --fips202-examples DIR
//
// Source manifests and selected tcId values are recorded in
// vendor/nist/MANIFEST.toml and vendor/nist/acvp-server/gen-val/
// json-files/<algo>/kat-slice.json.
//
// Sources:
//   * NIST CAVP Secure Hash Standard byte test vectors for SHA-1
//     and the SHA-2 family (SHS LongMsg).
//   * NIST example values for FIPS 202, for SHAKE.
//   * NIST ACVP-Server gen-val/json-files for SHA-3,
//     SP 800-108 Rev. 1 KBKDF (Counter, Feedback, Double-Pipeline
//     Iteration modes), SP 800-56C Rev 2 Two-Step KDA-HKDF, and
//     (slim kat-slice only, not compiled into generated.rs)
//     SHAKE-{128,256}-FIPS202, HMAC-*-1.0,
//     ACVP-AES-{ECB,CBC,CTR,GCM,CCM,KW,KWP}-1.0 and ACVP-AES-XTS-2.0
//     AFT groups for the acvp-harness round-trip dispatcher, pinned to
//     commit """ + ACVP_COMMIT + """.
"""


MANIFEST_HEADER = (
    "# Rows generated by tools/acvp-gen/generate.py are rewritten on each run; "
    "every other row is kept as found."
)

_ROW = re.compile(r"^([A-Za-z0-9_]+)\s*=")


def _manifest_sections(lines: list[str]) -> list[tuple[str | None, list[str], list[str]]]:
    """Split manifest lines into (section header, comment lines directly
    above the header, lines) in order; the lines before the first header are
    the `None` section."""
    sections: list[tuple[str | None, list[str], list[str]]] = [(None, [], [])]
    for line in lines:
        body = sections[-1][2]
        if line.startswith("["):
            start = len(body)
            while start and body[start - 1].startswith("#"):
                start -= 1
            above = body[start:]
            del body[start:]
            sections.append((line.strip(), above, []))
        else:
            body.append(line)
    return sections


def _entries(body: list[str]) -> list[tuple[str | None, list[str]]]:
    """Group a section's lines into (row key, lines) entries.

    An entry is the comment lines before a row, the `KEY = value` line, and
    the continuation lines of a value written over several lines. Blank lines
    belong to no entry. Comment lines after the last row form a final entry
    with key `None`."""
    entries: list[tuple[str | None, list[str]]] = []
    pending: list[str] = []
    current: list[str] | None = None
    for line in body:
        stripped = line.strip()
        if not stripped:
            current = None
        elif stripped.startswith("#"):
            current = None
            pending.append(line)
        elif (m := _ROW.match(line)) is not None:
            current = pending + [line]
            pending = []
            entries.append((m.group(1), current))
        elif current is not None:
            current.append(line)
        else:
            pending.append(line)
    if pending:
        entries.append((None, pending))
    return entries


def merge_manifest(generated: list[str], existing: str) -> list[str]:
    """Return the generated manifest with the sections, rows and comments of
    `existing` that it does not produce kept. The lines of `existing` before
    its first section are not kept, except the comment lines directly above
    that section's header.

    A row is a `KEY = value` entry under a `[section]` header, with the
    comment lines before it and, for a value written over several lines, its
    continuation lines. A section this generator does not write is kept
    whole, as found, after the generated sections. The comment lines directly
    above a section's header stay above it. In a section it does write, a row
    under a key it does not write is kept at the end of the section, comments
    after the last row are kept after it, and the comments before a row it
    does write are kept before the regenerated row, unless the generated text
    already carries them there. Rows the generator writes replace the
    existing ones, so a regeneration still updates every pin it owns.
    """
    gen = _manifest_sections(generated)
    gen_names = {name for name, _, _ in gen}
    kept = _manifest_sections(existing.splitlines())
    old = {name: (above, body) for name, above, body in kept}
    out: list[str] = []
    for name, above, body in gen:
        old_above, old_body = old.get(name, ([], []))
        out.extend(old_above)
        out.extend(c for c in above if c not in old_above)
        if name is not None:
            out.append(name)
        if name is None or name not in old:
            out.extend(body)
            continue
        old_entries = _entries(old_body)
        gen_keys = {key for key, _ in _entries(body) if key is not None}
        comments = {
            key: [l for l in lines if l.strip().startswith("#")]
            for key, lines in old_entries
            if key in gen_keys
        }
        section: list[str] = []
        # The comment lines the generated text itself places right before
        # the current row; a kept comment it already carries is not added a
        # second time.
        preceding: list[str] = []
        for line in body:
            m = _ROW.match(line)
            if m is not None:
                carried = set(preceding)
                section.extend(c for c in comments.get(m.group(1), []) if c not in carried)
                preceding = []
            elif line.strip().startswith("#"):
                preceding.append(line)
            else:
                preceding = []
            section.append(line)
        while section and not section[-1].strip():
            section.pop()
        for key, lines in old_entries:
            if key not in gen_keys:
                section.extend(lines)
        out.extend(section + [""])
    for name, above, body in kept:
        if name is not None and name not in gen_names:
            out.extend(above)
            out.append(name)
            out.extend(body)
    while out and not out[-1].strip():
        out.pop()
    return out

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--acvp-cache", required=True, type=Path)
    ap.add_argument("--cavp-shs", required=True, type=Path)
    ap.add_argument("--fips202-examples", required=True, type=Path)
    ap.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
    )
    args = ap.parse_args()

    repo = args.repo_root
    vendor = repo / "vendor" / "nist"
    vendor.mkdir(parents=True, exist_ok=True)

    rust_parts: list[str] = [GENERATED_HEADER, ""]
    manifest: list[str] = [
        MANIFEST_HEADER,
        "# Source pins for the vendored vectors. THIRD-PARTY-NOTICES.md beside this file covers their terms.",
        "",
        '[acvp_server]',
        f'commit = "{ACVP_COMMIT}"',
        'url = "https://github.com/usnistgov/ACVP-Server"',
        "",
        "[cavp_shs]",
        'zip_url = "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip"',
        "",
    ]

    rust_parts.append("// ===== SHA-1 / SHA-2 family (NIST CAVP SHS) =====\n")
    manifest.append("[cavp_shs.vectors]")
    # The short-message files are vendored for the harness and hold no
    # self-test vector.
    short_rows: list[str] = []
    for stem, filename, display, block_bytes in SHA_CAVP_FILES:
        short = filename.replace("LongMsg", "ShortMsg")
        for name in (filename, short):
            src = args.cavp_shs / name
            if not src.exists():
                print(f"missing CAVP file: {src}", file=sys.stderr)
                return 1
            dst = vendor / "cavp-shs" / "shabytetestvectors" / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(src.read_bytes())
        short_rows.append(
            f'{stem}_ShortMsg = {{ file = "cavp-shs/shabytetestvectors/{short}", '
            f'sha256 = "{sha256_file(args.cavp_shs / short)}" }}'
        )
        src = args.cavp_shs / filename
        sha = sha256_file(src)
        tc = pick_shs_vector(src, block_bytes)
        rust_parts.append(
            f"// {display} — CAVP {filename} Len={tc['Len']}\n"
            f"// Source: vendor/nist/cavp-shs/shabytetestvectors/{filename}\n"
            f"// Source-SHA256: {sha}"
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_MSG",
                tc["msg_bytes"],
                f"{display} message for the power-up KAT.",
            )
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_MD",
                tc["md_bytes"],
                f"{display} expected digest.",
            )
        )
        rust_parts.append("")
        manifest.append(
            f'{stem} = {{ file = "cavp-shs/shabytetestvectors/{filename}", '
            f'len_bits = {tc["Len"]}, sha256 = "{sha}" }}'
        )
    manifest.extend(short_rows)
    manifest.append("")

    rust_parts.append("// ===== SHA-3 family (NIST ACVP-Server) =====\n")
    manifest.append("[acvp_server.sha3]")
    for stem, algo_dir, rate_bytes in SHA3_ACVP_DIRS:
        src = args.acvp_cache / f"{algo_dir}.json"
        if not src.exists():
            print(f"missing ACVP file: {src}", file=sys.stderr)
            return 1
        sha = sha256_file(src)
        tc = pick_sha3_vector(src, rate_bytes)
        write_sha3_slice(vendor, algo_dir, tc, sha)
        display = tc["algorithm"]
        rust_parts.append(
            f"// {display} — ACVP-Server {algo_dir} tgId={tc['tgId']} tcId={tc['tcId']}\n"
            f"// Source: vendor/nist/acvp-server/gen-val/json-files/{algo_dir}/kat-slice.json\n"
            f"// internalProjection-SHA256: {sha}"
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_MSG",
                tc["msg_bytes"],
                f"{display} message for the power-up KAT.",
            )
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_MD",
                tc["md_bytes"],
                f"{display} expected digest.",
            )
        )
        rust_parts.append("")
        manifest.append(
            f'{stem} = {{ dir = "{algo_dir}", tgId = {tc["tgId"]}, '
            f'tcId = {tc["tcId"]}, sha256 = "{sha}" }}'
        )
    manifest.append("")

    manifest.append("[acvp_server.shake]")
    for stem, algo_dir in SHAKE_ACVP_DIRS:
        src = args.acvp_cache / f"{algo_dir}.json"
        if not src.exists():
            print(f"missing ACVP file: {src}", file=sys.stderr)
            return 1
        sha = sha256_file(src)
        tc = pick_shake_vector(src)
        write_shake_slice(vendor, algo_dir, tc, sha)
        manifest.append(
            f'{stem} = {{ dir = "{algo_dir}", tgId = {tc["tgId"]}, '
            f'tcId = {tc["tcId"]}, out_bytes = {len(tc["md_bytes"])}, '
            f'sha256 = "{sha}" }}'
        )
    manifest.append("")

    rust_parts.append("// ===== SHAKE XOF (NIST example values for FIPS 202) =====\n")
    manifest.append("[fips202_examples]")
    manifest.append(f'url = "{FIPS202_EXAMPLES_URL}"')
    for stem, _ in SHAKE_ACVP_DIRS:
        case = f"{stem}_Msg1600"
        src = args.fips202_examples / f"{case}.pdf"
        if not src.exists():
            print(f"missing FIPS 202 example: {src}", file=sys.stderr)
            return 1
        sha = sha256_file(src)
        msg, out = read_fips202_example(src)
        example = vendor / "fips202-examples" / f"{case}.json"
        example.parent.mkdir(parents=True, exist_ok=True)
        slim = {
            "_source": {"url": FIPS202_EXAMPLES_URL + src.name, "pdf_sha256": sha},
            "function": stem,
            "msg": msg.hex().upper(),
            "out": out.hex().upper(),
        }
        example.write_text(json.dumps(slim, indent=2) + "\n")
        rust_parts.append(
            f"// {stem} — NIST example {case}\n"
            f"// Source: vendor/nist/fips202-examples/{case}.json\n"
            f"// PDF-SHA256: {sha}"
        )
        rust_parts.append(
            rust_byte_array(f"{stem}_MSG", msg, f"{stem} message for the power-up KAT.")
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_OUT", out, f"{stem} expected XOF output ({len(out)} bytes)."
            )
        )
        rust_parts.append("")
        manifest.append(
            f'{case} = {{ file = "fips202-examples/{case}.json", msg_bytes = {len(msg)}, '
            f'out_bytes = {len(out)}, pdf_sha256 = "{sha}", sha256 = "{sha256_file(example)}" }}'
        )
    manifest.append("")

    manifest.append("[acvp_server.hmac]")
    key_length_cases: list[dict] = []
    for stem, algo_dir, block_bytes in HMAC_ACVP_DIRS:
        src = args.acvp_cache / f"{algo_dir}.json"
        if not src.exists():
            print(f"missing ACVP file: {src}", file=sys.stderr)
            return 1
        sha = sha256_file(src)
        tc = pick_hmac_vector(src)
        slice_sha = write_hmac_slice(vendor, algo_dir, tc, sha)
        key_length_cases.extend(pick_hmac_key_length_cases(src, block_bytes))
        manifest.append(
            f'{stem} = {{ dir = "{algo_dir}", tgId = {tc["tgId"]}, '
            f'tcId = {tc["tcId"]}, key_bits = {tc["key_len_bits"]}, '
            f'msg_bits = {tc["msg_len_bits"]}, mac_bits = {tc["mac_len_bits"]}, '
            f'sha256 = "{sha}", slice_sha256 = "{slice_sha}" }}'
        )
    key_lengths = (
        vendor / "acvp-server" / "gen-val" / "json-files" / "HMAC-key-lengths" / "kat-slice.json"
    )
    key_lengths.parent.mkdir(parents=True, exist_ok=True)
    slim = {
        "_source": {
            "repo": "usnistgov/ACVP-Server",
            "commit": ACVP_COMMIT,
            "path": "gen-val/json-files/<algorithm>-1.0/internalProjection.json",
        },
        "tests": key_length_cases,
    }
    key_lengths.write_text(json.dumps(slim, indent=2) + "\n")
    manifest.append(
        f'HMAC_key_lengths = {{ dir = "HMAC-key-lengths", file = "kat-slice.json", '
        f'tests = {len(key_length_cases)}, sha256 = "{sha256_file(key_lengths)}" }}'
    )
    manifest.append("")

    rust_parts.append(
        "// ===== SP 800-108 Counter Mode (NIST ACVP-Server KDF-1.0) =====\n"
    )
    rust_parts.append(
        "// Each entry is a counter-mode, before-fixed-data, counterLength=32\n"
        "// ACVP test case. `fixedData` is the opaque fixed input string the ACVP\n"
        "// test supplies, passed to the derivation as it is. The power-up\n"
        "// KAT feeds this fixedData directly into `derive_with_fixed_data_internal`\n"
        "// for `*_KEY_OUT.len()` bytes and compares them with `*_KEY_OUT`.\n"
    )
    kdf_src = args.acvp_cache / "KDF-1.0.json"
    if not kdf_src.exists():
        print(f"missing ACVP file: {kdf_src}", file=sys.stderr)
        return 1
    kdf_sha = sha256_file(kdf_src)
    kdf_doc = json.loads(kdf_src.read_text())
    manifest.append("[acvp_server.kbkdf_counter]")
    manifest.append(f'dir = "KDF-1.0"')
    manifest.append(f'sha256 = "{kdf_sha}"')
    counter_picks: list[dict] = []
    for stem, mac_mode in KBKDF_MAC_MODES:
        p = pick_kbkdf_counter_vector(kdf_doc, mac_mode)
        counter_picks.append(p)
        rust_parts.append(
            f"// SP 800-108 Counter {mac_mode} — ACVP-Server KDF-1.0 "
            f"tgId={p['tgId']} tcId={p['tcId']}\n"
            f"// keyOutLength = {p['key_out_len_bits']} bits "
            f"({p['key_out_len_bits'] // 8} bytes)"
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_KBKDF_KEY_IN",
                p["key_in_bytes"],
                f"SP 800-108 Counter {mac_mode} keyIn for the power-up KAT.",
            )
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_KBKDF_FIXED_DATA",
                p["fixed_data_bytes"],
                f"SP 800-108 Counter {mac_mode} fixedData.",
            )
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_KBKDF_KEY_OUT",
                p["key_out_bytes"],
                f"SP 800-108 Counter {mac_mode} expected keyOut "
                f"({p['key_out_len_bits']} bits).",
            )
        )
        rust_parts.append("")
        manifest.append(
            f'{stem} = {{ tgId = {p["tgId"]}, tcId = {p["tcId"]}, '
            f'key_out_bits = {p["key_out_len_bits"]} }}'
        )
    manifest.append("")

    rust_parts.append(
        "// ===== SP 800-108 Feedback Mode (NIST ACVP-Server KDF-1.0) =====\n"
    )
    rust_parts.append(
        "// Each entry is a feedback-mode, counterLocation=\"none\",\n"
        "// zeroLengthIv=false ACVP test case exercising the pure\n"
        "// SP 800-108 §4.2 recurrence\n"
        "//     K(0) = IV\n"
        "//     K(i) = PRF(K_IN, K(i-1) || FixedData)\n"
        "// with the output stream equal to K(1) || K(2) || ... truncated\n"
        "// to keyOutLength bits. The power-up KAT derives from KeyIn, IV\n"
        "// and FixedData and compares the output with KeyOut.\n"
    )
    manifest.append("[acvp_server.kbkdf_feedback]")
    manifest.append(f'dir = "KDF-1.0"')
    manifest.append(f'sha256 = "{kdf_sha}"')
    feedback_picks: list[dict] = []
    for stem, mac_mode in KBKDF_MAC_MODES:
        p = pick_kbkdf_feedback_vector(kdf_doc, mac_mode)
        feedback_picks.append(p)
        rust_parts.append(
            f"// SP 800-108 Feedback {mac_mode} — ACVP-Server KDF-1.0 "
            f"tgId={p['tgId']} tcId={p['tcId']}\n"
            f"// keyOutLength = {p['key_out_len_bits']} bits "
            f"({p['key_out_len_bits'] // 8} bytes)"
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_KBKDF_FB_KEY_IN",
                p["key_in_bytes"],
                f"SP 800-108 Feedback {mac_mode} keyIn for the power-up KAT.",
            )
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_KBKDF_FB_IV",
                p["iv_bytes"],
                f"SP 800-108 Feedback {mac_mode} IV (K(0)).",
            )
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_KBKDF_FB_FIXED_DATA",
                p["fixed_data_bytes"],
                f"SP 800-108 Feedback {mac_mode} fixedData.",
            )
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_KBKDF_FB_KEY_OUT",
                p["key_out_bytes"],
                f"SP 800-108 Feedback {mac_mode} expected keyOut "
                f"({p['key_out_len_bits']} bits).",
            )
        )
        rust_parts.append("")
        manifest.append(
            f'{stem} = {{ tgId = {p["tgId"]}, tcId = {p["tcId"]}, '
            f'key_out_bits = {p["key_out_len_bits"]} }}'
        )
    manifest.append("")

    rust_parts.append(
        "// ===== SP 800-108 Double-Pipeline Iteration Mode "
        "(NIST ACVP-Server KDF-1.0) =====\n"
    )
    rust_parts.append(
        "// Each entry is a double-pipeline-iteration, counterLocation=\n"
        "// \"none\" ACVP test case exercising the pure SP 800-108 §4.3\n"
        "// recurrence\n"
        "//     A(0) = FixedData\n"
        "//     A(i) = PRF(K_IN, A(i-1))\n"
        "//     K(i) = PRF(K_IN, A(i) || FixedData)\n"
        "// The IV field is present in the ACVP test but unused in this\n"
        "// mode (SP 800-108 §4.3 seeds the inner pipeline from FixedData).\n"
        "// The power-up KAT derives from KeyIn and FixedData and compares\n"
        "// the output with KeyOut.\n"
    )
    manifest.append("[acvp_server.kbkdf_double_pipeline]")
    manifest.append(f'dir = "KDF-1.0"')
    manifest.append(f'sha256 = "{kdf_sha}"')
    double_pipeline_picks: list[dict] = []
    for stem, mac_mode in KBKDF_MAC_MODES:
        p = pick_kbkdf_double_pipeline_vector(kdf_doc, mac_mode)
        double_pipeline_picks.append(p)
        rust_parts.append(
            f"// SP 800-108 Double-Pipeline {mac_mode} — ACVP-Server KDF-1.0 "
            f"tgId={p['tgId']} tcId={p['tcId']}\n"
            f"// keyOutLength = {p['key_out_len_bits']} bits "
            f"({p['key_out_len_bits'] // 8} bytes)"
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_KBKDF_DP_KEY_IN",
                p["key_in_bytes"],
                f"SP 800-108 Double-Pipeline {mac_mode} keyIn for the power-up KAT.",
            )
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_KBKDF_DP_FIXED_DATA",
                p["fixed_data_bytes"],
                f"SP 800-108 Double-Pipeline {mac_mode} fixedData.",
            )
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_KBKDF_DP_KEY_OUT",
                p["key_out_bytes"],
                f"SP 800-108 Double-Pipeline {mac_mode} expected keyOut "
                f"({p['key_out_len_bits']} bits).",
            )
        )
        rust_parts.append("")
        manifest.append(
            f'{stem} = {{ tgId = {p["tgId"]}, tcId = {p["tcId"]}, '
            f'key_out_bits = {p["key_out_len_bits"]} }}'
        )
    manifest.append("")

    write_kdf_slice(
        vendor,
        "KDF-1.0",
        counter_picks,
        feedback_picks,
        double_pipeline_picks,
        kdf_sha,
    )

    rust_parts.append(
        "// ===== SP 800-56C Rev 2 Two-Step KDA-HKDF "
        "(NIST ACVP-Server KDA-HKDF-Sp800-56Cr2) =====\n"
    )
    rust_parts.append(
        "// Each entry is a hybrid (SP 800-56Cr2 §2) test case where the\n"
        "// HKDF-Extract input is `Z || T` (primary shared secret concatenated\n"
        "// with auxiliary shared secret). The power-up KAT calls the one-call\n"
        "// `Hkdf*::derive_internal(Some(&SALT), &IKM, &FIXED_INFO, out)`\n"
        "// for `KEY_OUT.len()` bytes and compares them with `*_KEY_OUT`.\n"
        "// FixedInfo (SP 800-56Cr2 §5.1) is pre-encoded by\n"
        "// tools/acvp-gen/generate.py, so the Rust KAT needs no FixedInfo encoder.\n"
        "// SHA-1 is absent: the module offers no HKDF over SHA-1.\n"
    )
    kda_src = args.acvp_cache / "KDA-HKDF-Sp800-56Cr2.json"
    if not kda_src.exists():
        print(f"missing ACVP file: {kda_src}", file=sys.stderr)
        return 1
    kda_sha = sha256_file(kda_src)
    kda_doc = json.loads(kda_src.read_text())
    manifest.append("[acvp_server.kda_hkdf]")
    manifest.append('dir = "KDA-HKDF-Sp800-56Cr2"')
    manifest.append(f'sha256 = "{kda_sha}"')
    kda_picks: list[dict] = []
    for stem, hmac_alg, display in KDA_HKDF_MAC_MODES:
        p = pick_kda_hkdf_vector(kda_doc, hmac_alg)
        kda_picks.append(p)
        rust_parts.append(
            f"// SP 800-56Cr2 Two-Step HKDF-{display} (hybrid) — "
            f"ACVP-Server KDA-HKDF-Sp800-56Cr2 "
            f"tgId={p['tgId']} tcId={p['tcId']}\n"
            f"// hmacAlg={p['hmacAlg']}, fixedInfoPattern={p['fixedInfoPattern']}, "
            f"L={p['l_bits']} bits ({p['l_bits'] // 8} bytes)\n"
            f"// IKM = Z || T (SP 800-56Cr2 §2 hybrid)"
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_SALT",
                p["salt_bytes"],
                f"SP 800-56Cr2 Two-Step HKDF-{display} salt.",
            )
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_IKM",
                p["ikm_bytes"],
                f"SP 800-56Cr2 Two-Step HKDF-{display} IKM "
                f"(Z || T; |Z|={len(p['z_bytes'])} bytes, "
                f"|T|={len(p['t_bytes'])} bytes).",
            )
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_FIXED_INFO",
                p["fixed_info_bytes"],
                f"SP 800-56Cr2 Two-Step HKDF-{display} FixedInfo "
                f"(pre-encoded per §5.1, pattern {p['fixedInfoPattern']}).",
            )
        )
        rust_parts.append(
            rust_byte_array(
                f"{stem}_KEY_OUT",
                p["dkm_bytes"],
                f"SP 800-56Cr2 Two-Step HKDF-{display} expected DKM "
                f"({p['l_bits']} bits).",
            )
        )
        rust_parts.append("")
        manifest.append(
            f'{stem} = {{ tgId = {p["tgId"]}, tcId = {p["tcId"]}, '
            f'l_bits = {p["l_bits"]}, hmacAlg = "{p["hmacAlg"]}" }}'
        )
    write_kda_hkdf_slice(vendor, "KDA-HKDF-Sp800-56Cr2", kda_picks, kda_sha)
    manifest.append("")

    # Vendor slim AFT slices for AES block-cipher modes handled
    # by the acvp-harness dispatcher. No `generated.rs` entries are
    # emitted here: the AES power-up KATs and their vectors are in
    # `oxicrypt-aes`. These slices feed only the ACVP dispatcher's
    # round-trip tests.
    manifest.append("[acvp_server.aes_aft]")
    for algorithm, algo_dir, require_byte_aligned in AES_ACVP_AFT_MODES:
        src = args.acvp_cache / f"{algo_dir}.json"
        if not src.exists():
            print(f"missing ACVP file: {src}", file=sys.stderr)
            return 1
        sha = sha256_file(src)
        doc = json.loads(src.read_text())
        groups = pick_aes_aft_groups(
            doc,
            tests_per_group=3,
            require_byte_aligned=require_byte_aligned,
        )
        write_aes_slice(vendor, algo_dir, algorithm, groups, sha)
        total_tests = sum(len(g["tests"]) for g in groups)
        key = algo_dir.replace("-", "_").replace(".", "_")
        manifest.append(
            f'{key} = {{ dir = "{algo_dir}", groups = {len(groups)}, '
            f'tests = {total_tests}, sha256 = "{sha}" }}'
        )
    manifest.append("")

    # GCM, CCM, KW, KWP — vendored slim slices with testPassed fields
    # preserved for AEAD decrypt / unwrap verification.
    AES_AEAD_PICKERS = {
        "gcm": pick_aes_gcm_groups,
        "ccm": pick_aes_ccm_groups,
        "kw": pick_aes_kw_groups,
    }
    for algorithm, algo_dir, picker_name in AES_ACVP_AEAD_MODES:
        src = args.acvp_cache / f"{algo_dir}.json"
        if not src.exists():
            print(f"missing ACVP file: {src}", file=sys.stderr)
            return 1
        sha = sha256_file(src)
        raw = json.loads(src.read_text())
        doc = raw[1] if isinstance(raw, list) else raw
        picker = AES_AEAD_PICKERS[picker_name]
        groups = picker(doc, tests_per_group=3)
        write_aes_slice(vendor, algo_dir, algorithm, groups, sha)
        total_tests = sum(len(g["tests"]) for g in groups)
        key = algo_dir.replace("-", "_").replace(".", "_")
        manifest.append(
            f'{key} = {{ dir = "{algo_dir}", groups = {len(groups)}, '
            f'tests = {total_tests}, sha256 = "{sha}" }}'
        )

    src = args.acvp_cache / "ACVP-AES-XTS-2.0.json"
    if not src.exists():
        print(f"missing ACVP file: {src}", file=sys.stderr)
        return 1
    sha = sha256_file(src)
    groups, selection = pick_aes_xts_groups(json.loads(src.read_text()))
    write_aes_slice(
        vendor,
        "ACVP-AES-XTS-2.0",
        "ACVP-AES-XTS",
        groups,
        sha,
        revision="2.0",
        selection=selection,
    )
    total_tests = sum(len(g["tests"]) for g in groups)
    manifest.append(
        f'ACVP_AES_XTS_2_0 = {{ dir = "ACVP-AES-XTS-2.0", groups = {len(groups)}, '
        f'tests = {total_tests}, sha256 = "{sha}" }}'
    )
    manifest.append("")

    manifest_path = vendor / "MANIFEST.toml"
    existing = manifest_path.read_text() if manifest_path.exists() else ""
    manifest_path.write_text("\n".join(merge_manifest(manifest, existing)) + "\n")
    out_rs = repo / "crates" / "oxicrypt-test-vectors" / "src" / "generated.rs"
    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_text("\n".join(rust_parts) + "\n")
    print(f"wrote {out_rs}")
    print(f"wrote {vendor / 'MANIFEST.toml'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
