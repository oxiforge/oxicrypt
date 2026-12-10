#!/usr/bin/env bash
# Checks that the pairwise consistency test of SLH-DSA key generation is in a
# built C library, for each of the twelve parameter sets:
#
#   check-slh-dsa-pct-call.sh <liboxicrypt_ffi.so>
#
# The library to check is the release build with neither `testing-interfaces`
# nor `fault-injection`:
#
#   cargo build --release -p oxicrypt-ffi
#
# Build `oxicrypt-ffi` alone. A workspace build unifies features across its
# members, and another member enables `testing-interfaces`.
#
# For each set the check starts at the exported `oxi_slh_dsa_<set>_keygen_rbg`
# and walks the static call graph of the disassembly. An edge is a direct
# `call` or `jmp` to the start of a function, a `call` or `jmp` through a GOT
# slot whose dynamic relocation names the start of a function, or a
# RIP-relative `lea` of the start of a function (a function pointer passed
# on). From the exported function the walk enters only functions whose
# demangled name lies in that set's module, `oxicrypt_slh_dsa::slh_dsa_<set>::`.
# A set counts when a function reached this way calls
# `oxicrypt_slh_dsa::slh_dsa_impl::pairwise_bytes_equal` and the next two
# instructions are `test %al,%al` and a conditional jump, that is the result
# of the comparison decides a branch. The script prints, for each set, the
# function holding that call and the call's address, then the count, and exits
# 0 only when the count is 12.
#
# What it proves: in this binary, the code reachable by static edges from each
# exported key generation function, within that set's module, contains a call
# to the comparison whose result is tested by a conditional branch.
#
# What it does not prove:
# - That the edges are taken at run time. The exported function passes the
#   set's `keygen` to the shared `oxicrypt_ffi::pq::keygen_pair_rbg` as a
#   function pointer, which that function calls through a register; the
#   check sees the pointer being taken, not the indirect call. Calls through
#   a register are not followed at all.
# - Which way the branch goes, or that its target is the error path. One set's
#   branch is read by hand for that.
# - Anything about the comparison's own body.
#
# Fails, with a message on stderr, when a tool is missing, the library is
# missing or is not an x86-64 ELF file (the instruction patterns above are
# x86-64), the comparison's symbol is absent or not unique, or a set's
# exported function is absent. $OBJDUMP and $READELF name the tools (defaults
# objdump and readelf); the objdump must demangle Rust symbols.
set -euo pipefail

me="check-slh-dsa-pct-call.sh"
lib="${1:?usage: check-slh-dsa-pct-call.sh <liboxicrypt_ffi.so>}"
objdump="${OBJDUMP:-objdump}"
readelf="${READELF:-readelf}"

for tool in "$objdump" "$readelf"; do
    command -v "$tool" >/dev/null || { echo "$me: $tool not found" >&2; exit 2; }
done
[[ -f "$lib" ]] || { echo "$me: no such library: $lib" >&2; exit 2; }
format="$("$objdump" -f "$lib")" || { echo "$me: $objdump cannot read $lib" >&2; exit 2; }
grep -q 'file format elf64-x86-64' <<<"$format" \
    || { echo "$me: not an x86-64 ELF file: $lib" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
"$readelf" -rW "$lib" >"$work/relocs" \
    || { echo "$me: $readelf cannot read the relocations of $lib" >&2; exit 2; }
"$objdump" -d -C --no-show-raw-insn "$lib" >"$work/disasm" \
    || { echo "$me: $objdump cannot disassemble $lib" >&2; exit 2; }

sets="sha2_128s sha2_128f sha2_192s sha2_192f sha2_256s sha2_256f"
sets+=" shake_128s shake_128f shake_192s shake_192f shake_256s shake_256f"

awk -v sets="$sets" -v me="$me" '
function norm(h) { h = tolower(h); sub(/^0x/, "", h); sub(/^0+/, "", h); return h == "" ? "0" : h }
FNR == NR {
    # .rela.dyn: offset, info, type, then the addend (RELATIVE) or the
    # symbol value (GLOB_DAT, JUMP_SLOT).
    if ($3 ~ /_RELATIVE$/) got[norm($1)] = norm($4)
    else if ($3 ~ /_(GLOB_DAT|JUMP_SLOT)$/ && norm($4) != "0") got[norm($1)] = norm($4)
    next
}
/^[0-9a-f]+ <.*>:$/ {
    addr = norm($1)
    name = $0; sub(/^[0-9a-f]+ </, "", name); sub(/>:$/, "", name)
    cur = name; start[addr] = name; at[name] = addr; n[name] = 0
    next
}
/^ *[0-9a-f]+:\t/ && cur != "" {
    line = $0; sub(/^ */, "", line)
    n[cur]++; ins[cur, n[cur]] = line
}
# The function a line transfers to or takes the address of, or "".
function target(line,    t) {
    if (match(line, /\t(call|jmp) +[0-9a-f]+ </)) {
        t = substr(line, RSTART, RLENGTH); sub(/^\t(call|jmp) +/, "", t); sub(/ <$/, "", t)
        t = norm(t); return (t in start) ? t : ""
    }
    if (match(line, /\t(call|jmp) +\*.*\(%rip\) +# [0-9a-f]+/)) {
        t = substr(line, RSTART, RLENGTH); sub(/.*# /, "", t); t = norm(t)
        return (t in got && got[t] in start) ? got[t] : ""
    }
    if (match(line, /\tlea +.*\(%rip\),.* +# [0-9a-f]+ </)) {
        t = substr(line, RSTART, RLENGTH); sub(/.*# /, "", t); sub(/ <$/, "", t)
        t = norm(t); return (t in start) ? t : ""
    }
    return ""
}
function insn(line) { sub(/^[0-9a-f]+:\t/, "", line); return line }
END {
    cmp = "oxicrypt_slh_dsa::slh_dsa_impl::pairwise_bytes_equal"
    found = 0
    for (name in at) if (name == cmp) { found++; cmp_addr = at[name] }
    if (found != 1) {
        printf "%s: %d functions named %s in the library, expected 1\n", me, found, cmp > "/dev/stderr"
        exit 2
    }
    total = split(sets, set, " ")
    count = 0
    for (s = 1; s <= total; s++) {
        export = "oxi_slh_dsa_" set[s] "_keygen_rbg"
        module = "oxicrypt_slh_dsa::slh_dsa_" set[s] "::"
        if (!(export in at)) {
            printf "%s: exported function %s not found\n", me, export > "/dev/stderr"
            exit 2
        }
        split("", seen); head = 1; tail = 1; queue[1] = export; seen[export] = 1
        hit = ""
        while (head <= tail && hit == "") {
            f = queue[head++]
            for (i = 1; i <= n[f]; i++) {
                t = target(ins[f, i])
                if (t == "") continue
                if (t == cmp_addr) {
                    if (insn(ins[f, i]) ~ /^call/ && insn(ins[f, i + 1]) ~ /^test +%al,%al$/ \
                        && insn(ins[f, i + 2]) ~ /^j[a-z]+ / && insn(ins[f, i + 2]) !~ /^jmp /) {
                        hit = f " at 0x" ins[f, i]; sub(/:\t.*/, "", hit)
                        break
                    }
                    continue
                }
                g = start[t]
                if (!(g in seen) && index(g, module) == 1) { seen[g] = 1; queue[++tail] = g }
            }
        }
        u = index(set[s], "_")
        label = "SLH-DSA-" toupper(substr(set[s], 1, u - 1)) "-" substr(set[s], u + 1)
        if (hit != "") {
            count++
            printf "%s: tested call to %s in %s\n", label, cmp, hit
        } else {
            printf "%s: no tested call to %s reached from %s (%d functions walked)\n", \
                label, cmp, export, tail
        }
    }
    printf "%d of %d key generation paths call the pairwise consistency comparison\n", count, total
    exit (count == total) ? 0 : 1
}
' "$work/relocs" "$work/disasm"
