#!/usr/bin/env bash
# Checks that the compiled `oxicrypt_module::ct_eq` of a release target has no
# conditional branch but those of its loop and of the test of the two lengths:
#
#   check-ct-eq-codegen.sh <target>
#   check-ct-eq-codegen.sh --leaky <target>
#
# It reads the static library of a release build for the target, which Cargo
# makes from the same compiled crates as the shared one:
#
#   cargo build --release --target <target> -p oxicrypt-ffi
#
# in $CARGO_TARGET_DIR, or `target` in the repository. The shared library is
# not read: the delivered one is stripped of the symbol.
#
# `--leaky` reads the control instead, a comparison that stops at the first
# difference. The check must refuse it, with exit code 1:
#
#   cargo build --release --target <target> -p ct-validation --lib --features fixture
#
# It prints the disassembly, then the verdict. The conditional branches it
# accepts, each at most once and in this order:
#   1. the test of the two length arguments against each other, before the
#      loop;
#   2. the test of one length argument against zero, before the loop;
#   3. the branch that closes the one loop, on values computed from the
#      arguments and constants alone, with nothing read from memory.
# A conditional select or a set-on-condition instruction is not a branch.
#
# Exit codes:
#   0  only those branches
#   1  another conditional branch, in a function of one loop. It is not
#      thereby a leak: a later compiler may emit a harmless form that is not
#      among the three. Read the listing before calling it one.
#   2  anything else: an unknown target, a missing tool, library or symbol, a
#      library older than its source, a disassembly it cannot read, an
#      instruction or a register it does not know, a listing whose last
#      instruction but padding is no return and no jump, no loop or more than
#      one, a call, a jump out of the function, a return to an address the
#      function wrote, or a `secret_eq` that does not call this `ct_eq`. The
#      likeliest harmless forms are a loop unrolled with a remainder, which is
#      two loops, and a call to `oxicrypt_zeroize::zeroize`, whose code is not
#      read. Vector instructions are not known.
#
# What it does not show:
#   - an address that depends on the compared bytes, in a load, a store or a
#     conditional move. It looks at branches alone;
#   - that the time of any instruction, or of a memory access, is independent
#     of its operands. `tools/ct-validation` measures time;
#   - that `secret_eq` holds no comparison of its own. It shows only that
#     `secret_eq` calls the function read;
#   - that the return address is intact. On x86_64 it sees one written by
#     `push` or at a constant offset from the stack pointer, and on aarch64 one
#     written in the link register. It does not see one written through another
#     register, nor on aarch64 one written in the stack slot it was saved to.
#     On aarch64 a load of the link register from any stack slot passes, not
#     only from the one it was saved to.
#
# $OBJDUMP and $NM name the tools. The defaults are `llvm-objdump` and
# `llvm-nm` of the `llvm-tools` component of the Rust toolchain in use, which
# read every release format: `rustup component add llvm-tools`.
set -euo pipefail

me="check-ct-eq-codegen.sh"
die() { echo "$me: $*" >&2; exit 2; }

leaky=false
if [ "${1:-}" = --leaky ]; then leaky=true; shift; fi
[ $# -eq 1 ] || die "usage: $me [--leaky] <target>"
target="$1"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# The registers that hold the two lengths on entry: the second and the fourth
# integer argument of the target's calling convention.
lib=liboxicrypt_ffi.a
case "$target" in
    x86_64-unknown-linux-gnu | x86_64-apple-darwin | x86_64-linux-android)
        arch=x86_64 len_a=rsi len_b=rcx ;;
    x86_64-pc-windows-msvc)
        arch=x86_64 len_a=rdx len_b=r9 lib=oxicrypt_ffi.lib ;;
    aarch64-unknown-linux-gnu | aarch64-apple-darwin | aarch64-linux-android)
        arch=aarch64 len_a=x1 len_b=x3 ;;
    *) die "unknown target: $target" ;;
esac

# The end of the mangled name, after the crate's own prefix.
if $leaky; then
    lib=libct_validation.rlib
    path='13ct_validation7targets15secret_eq_leaky11ct_eq_leaky'
    sources="tools/ct-validation/src/targets/secret_eq_leaky.rs"
else
    path='15oxicrypt_module5ct_eq'
    sources="crates/oxicrypt-module/src/lib.rs crates/oxicrypt-zeroize/src/lib.rs"
fi
lib="${CARGO_TARGET_DIR:-target}/$target/release/$lib"
[ -f "$lib" ] || die "no such library: $lib"
for source in $sources; do
    [ -f "$source" ] || die "no such source: $source"
    if [ "$source" -nt "$lib" ]; then die "$lib is older than $source: build it again"; fi
done

if [ -z "${OBJDUMP:-}" ] || [ -z "${NM:-}" ]; then
    host="$(rustc -vV | sed -n 's/^host: //p' | tr -d '\r')"
    tools="$(rustc --print sysroot | tr -d '\r')/lib/rustlib/$host/bin"
fi
objdump="${OBJDUMP:-$tools/llvm-objdump}"
nm="${NM:-$tools/llvm-nm}"
for tool in "$objdump" "$nm"; do
    command -v "$tool" >/dev/null || die "$tool not found: rustup component add llvm-tools"
done

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

"$nm" --defined-only --format=just-symbols "$lib" >"$work/nm" 2>"$work/err" \
    || { cat "$work/err" >&2; die "$nm cannot read $lib"; }
tr -d '\r' <"$work/nm" >"$work/symbols"

# symbols <path>: the symbols of the function, in the v0 or the legacy
# mangling, with any suffix the compiler gives a copy.
symbols() {
    grep -E "^_?_(R[A-Za-z]+Cs[0-9A-Za-z]+_|ZN)$1(17h[0-9a-f]+E)?([.\$].*)?\$" "$work/symbols" || true
}
symbol="$(symbols "$path")"
count="$(printf '%s' "$symbol" | grep -c '' || true)"
[ "$count" -eq 1 ] || die "$count symbols for the comparison in $lib, not one: $symbol"

# disassemble <symbol> <file>
disassemble() {
    "$objdump" -d -r --no-show-raw-insn --disassemble-symbols="$1" "$lib" >"$work/raw" 2>"$work/err" \
        || { cat "$work/err" >&2; die "$objdump cannot disassemble $lib"; }
    tr -d '\r' <"$work/raw" | grep -vE '^$|file format ' >"$2" || die "no disassembly of $1"
}
disassemble "$symbol" "$work/ct_eq"

# `secret_eq` calls the function read. Whether it compares anything besides is
# not looked at.
if ! $leaky; then
    caller="$(symbols 15oxicrypt_module9secret_eq)"
    [ -n "$caller" ] || die "no symbol for secret_eq in $lib"
    for one in $caller; do
        disassemble "$one" "$work/caller"
        # A relocation, on a line of its own, names the function called.
        awk -v name="$symbol" '/^\t\t/ && index($0, name) { found = 1 } END { exit !found }' \
            "$work/caller" || die "$one does not call $symbol"
    done
fi

cat "$work/ct_eq"
rc=0
awk -v me="$me" -v arch="$arch" -v A="$len_a" -v B="$len_b" '
# A hexadecimal number, with a sign or without.
function hex(s,    i, v, minus) {
    s = tolower(s); minus = sub(/^-/, "", s); sub(/^0x/, "", s); v = 0
    for (i = 1; i <= length(s); i++) v = 16 * v + index("0123456789abcdef", substr(s, i, 1)) - 1
    return minus ? -v : v
}
function where(i) { return "`" mn[i] " " ops[i] "` at 0x" at[i] }
function branch_fault(i, why) {
    printf "%s: conditional branch %s: %s\n", me, where(i), why > "/dev/stderr"; branches++
}
function fault(why) { printf "%s: %s\n", me, why > "/dev/stderr"; faults++ }
function unreadable(why) { printf "%s: cannot read the disassembly: %s\n", me, why > "/dev/stderr"; bad = 1 }

# What the instruction m does, or "" for one not known here, by its effect on
# flags and registers. "cmp" sets the flags alone. "arith" sets the flags and
# its destination. "move", "load" and "pop" write a destination and leave the
# flags alone. "store", "push" and "pad" write neither.
function kind_of(m) {
    if (arch == "x86_64") {
        if (m ~ /^(nop[wlq]?|endbr64|data16)$/) return "pad"
        if (m ~ /^(ud2|int3)$/) return "trap"
        if (m ~ /^j(n?[abglosp]|n?e|[abgl]e|[er]cxz|cxz)$/ || m ~ /^loop(n?e)?$/) return "cond"
        if (m ~ /^jmpq?$/) return "jump"
        if (m ~ /^callq?$/) return "call"
        if (m ~ /^retq?$/) return "ret"
        if (m ~ /^(cmp|test)[bwlq]$/) return "cmp"
        if (m == "pushq") return "push"
        if (m == "popq") return "pop"
        if (m ~ /^(mov[bwlq]|movabsq|mov[sz]b[wlq]|mov[sz]w[lq]|movslq|lea[lq]|not[bwlq])$/) return "move"
        if (m ~ /^(set(n?[abglosp]|n?e|[abgl]e)|cmov(n?[abglosp]|n?e|[abgl]e)[wlq])$/) return "move"
        if (m ~ /^(add|sub|xor|or|and|inc|dec|neg|adc|sbb|shl|shr|sar|imul)[bwlq]$/) return "arith"
        return ""
    }
    if (m ~ /^(nop|bti)$/) return "pad"
    if (m ~ /^(brk|udf)$/) return "trap"
    if (m ~ /^(b\.(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)|cbn?z|tbn?z)$/) return "cond"
    if (m ~ /^br?$/) return "jump"
    if (m ~ /^blr?$/) return "call"
    if (m == "ret") return "ret"
    if (m ~ /^(cmp|cmn|tst|ccmp|ccmn)$/) return "cmp"
    if (m ~ /^(adds|subs|ands|bics)$/) return "arith"
    if (m ~ /^(ldu?r(b|h|sb|sh|sw)?|ldp)$/) return "load"
    if (m ~ /^(stu?r[bh]?|stp)$/) return "store"
    if (m ~ /^(mov[zkn]?|add|sub|neg|mvn|and|orr|orn|eor|eon|bic|lsl|lsr|asr|ror|extr|mul|madd|msub|adrp?)$/) return "move"
    if (m ~ /^([us]bfi?[xz]|bfi|bfxil|[us]xt[bhw]|csel|csin[cv]|csneg|csetm?|cin[cv]|cneg)$/) return "move"
    return ""
}
# Whether every register the instruction i names is a general one. No other
# kind is followed.
function general(i,    s, t) {
    s = ops[i]
    if (arch == "x86_64") {
        if (s ~ /[{}*]/ || n[i] > 2 && mn[i] !~ /^imul/) return 0
        if (mn[i] ~ /^imul/ && n[i] < 2) return 0
        gsub(/%[c-gs]s:/, "", s)
        while (match(s, /%[a-z0-9]+/)) {
            t = substr(s, RSTART + 1, RLENGTH - 1)
            if (t !~ /^(r[abcd]x|r(si|di|bp|sp|ip)|e([abcd]x|si|di|bp|sp)|[abcd][xhl]|(si|di|bp|sp)l?|r([89]|1[0-5])[bwd]?)$/) return 0
            s = substr(s, RSTART + RLENGTH)
        }
        return 1
    }
    gsub(/<[^>]*>|#-?[0-9a-fx]+/, "", s)
    while (match(s, /[A-Za-z0-9_.]+/)) {
        t = substr(s, RSTART, RLENGTH)
        if (t !~ /^([wx][0-9]+|[wx]zr|w?sp|0x[0-9a-f]+|lsl|lsr|asr|ror|[us]xt[bhwx]|eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)$/) return 0
        s = substr(s, RSTART + RLENGTH)
    }
    return 1
}

# The 64-bit register that holds the register r.
function whole(r) {
    sub(/^%/, "", r)
    if (arch == "aarch64") { if (r ~ /^w[0-9s]/) sub(/^w/, r ~ /^ws/ ? "" : "x", r); return r }
    if (r ~ /^r[0-9]+[bwd]$/) return substr(r, 1, length(r) - 1)
    if (r ~ /^[abcd][hl]$/) return "r" substr(r, 1, 1) "x"
    if (r ~ /^[abcd]x$/ || r ~ /^(si|di|bp|sp)$/) return "r" r
    if (r ~ /^(si|di|bp|sp)l$/) return "r" substr(r, 1, 2)
    if (r ~ /^e/) return "r" substr(r, 2)
    return r
}
function is_reg(o) {
    if (arch == "x86_64") return o ~ /^%[a-z0-9]+$/
    return o ~ /^([wx][0-9]+|w?sp)$/
}
function is_const(o) { return o ~ /^[$#]/ || o == "xzr" || o == "wzr" }
# On x86_64 an absolute address has no brackets, and neither has one in the
# segment of %fs or %gs.
function memory(o) { return arch == "x86_64" ? !is_const(o) && !is_reg(o) : o ~ /\[/ }

# Splits the operands of instruction i into op[i, 1..n[i]], at the commas
# outside brackets.
function split_operands(i,    s, j, c, depth, word) {
    s = ops[i]; n[i] = 0; depth = 0; word = ""
    for (j = 1; j <= length(s) + 1; j++) {
        c = substr(s, j, 1)
        if (c == "(" || c == "[" || c == "{") depth++
        if (c == ")" || c == "]" || c == "}") depth--
        if ((c == "," && depth == 0) || j > length(s)) {
            gsub(/^ +| +$/, "", word)
            if (word != "") op[i, ++n[i]] = word
            word = ""
        } else word = word c
    }
}
# Whether every register named in o, inside brackets or not, is clean.
function clean(o,    r) {
    if (is_const(o)) return 1
    # A number such as 0x8 holds what reads as the register x8.
    gsub(/0x[0-9a-f]+/, "", o)
    while (match(o, /%[a-z0-9]+|[wx][0-9]+|sp/)) {
        r = whole(substr(o, RSTART, RLENGTH))
        if (r in dirty) return 0
        o = substr(o, RSTART + RLENGTH)
    }
    return 1
}
# Notes that instruction i writes r, and whether the value is computed from
# clean ones.
function put(i, r, ok) {
    r = whole(r)
    written[i, r] = 1
    if (!ok && !(r in dirty)) { dirty[r] = 1; changed = 1 }
}
# Notes what instruction i writes. Only the copies and sums named here keep a
# value clean.
function writes(i,    m, k, d, j, ok) {
    m = mn[i]; k = kind[i]
    if (k !~ /^(move|arith|load|store|pop)$/) return
    if (arch == "x86_64") {
        d = op[i, n[i]]
        if (memory(d)) return
        ok = 0
        if (m ~ /^xor[lq]$/ && op[i, 1] == d) ok = 1
        else if (m ~ /^(mov[lq]|movabsq)$/) ok = !memory(op[i, 1]) && clean(op[i, 1])
        else if (m ~ /^lea[lq]$/) ok = clean(op[i, 1])
        else if (m ~ /^(inc|dec|neg|add|sub)[lq]$/) ok = !memory(op[i, 1]) && clean(op[i, 1]) && clean(d)
        put(i, d, ok)
        return
    }
    # A write back moves the base register by a constant.
    for (j = 1; j <= n[i]; j++) if (memory(op[i, j]) && (op[i, j] ~ /!$/ || j < n[i]) \
        && match(op[i, j], /x[0-9]+|sp/)) put(i, substr(op[i, j], RSTART, RLENGTH), clean(op[i, n[i]]))
    if (k == "store") return
    ok = m ~ /^(mov|movz|movk|add|sub|adds|subs|neg)$/
    for (j = 2; j <= n[i]; j++) if (memory(op[i, j]) || !clean(op[i, j])) ok = 0
    put(i, op[i, 1], ok)
    if (m == "ldp") put(i, op[i, 2], 0)
}
# Whether r holds its value of the entry at instruction i, which nothing
# branches back over.
function untouched(r, i,    j) {
    for (j = 1; j < i; j++) if ((j, r) in written) return 0
    return 1
}
# The instruction whose flags the branch i reads, or 0. No branch may land
# between the two.
function setter(i,    j, k) {
    for (j = i - 1; j >= 1; j--) {
        if (kind[j] ~ /^(pad|move|load|store|push|pop)$/) continue
        for (k = 1; k <= total; k++) if (kind[k] ~ /^(cond|jump)$/ && goes[k] > addr[j] && goes[k] <= addr[i]) return 0
        return j
    }
    return 0
}
function equality(i) { return mn[i] ~ /^(je|jne|b\.eq|b\.ne)$/ }
function is_length(o) { return o == (arch == "x86_64" ? "%" A : A) || o == (arch == "x86_64" ? "%" B : B) }
function length_test(i,    s) {
    s = setter(i)
    return equality(i) && s && mn[s] == (arch == "x86_64" ? "cmpq" : "cmp") && n[s] == 2 \
        && is_length(op[s, 1]) && is_length(op[s, 2]) && op[s, 1] != op[s, 2] \
        && untouched(A, s) && untouched(B, s)
}
function zero_test(i,    s, r) {
    if (mn[i] ~ /^cbn?z$/) { r = op[i, 1]; s = i }
    else {
        s = setter(i)
        if (!equality(i) || !s || n[s] != 2) return 0
        if (mn[s] == "testq" && op[s, 1] == op[s, 2]) r = op[s, 1]
        else if (mn[s] == "cmpq" && op[s, 1] == "$0x0") r = op[s, 2]
        else if (mn[s] == "cmp" && op[s, 2] == "#0x0") r = op[s, 1]
        else return 0
    }
    return is_length(r) && untouched(whole(r), s)
}
# Whether the branch i reads only values that hold nothing read from memory.
function counter_test(i,    s, j, o) {
    if (mn[i] ~ /^(tb|loop|j[re]?cxz)/) return 0
    if (mn[i] ~ /^cbn?z$/) return op[i, 1] ~ /^x/ && clean(op[i, 1])
    s = setter(i)
    if (!s || mn[s] !~ (arch == "x86_64" ? "^(cmpq|testq|incq|decq|addq|subq)$" : "^(cmp|subs|adds)$")) return 0
    # `inc` and `dec` leave the carry flag as an older instruction set it.
    if (mn[s] ~ /^(inc|dec)/ && mn[i] ~ /^jn?[ab]e?$/) return 0
    for (j = 1; j <= n[s]; j++) {
        o = op[s, j]
        if (is_const(o)) continue
        if (memory(o) || !is_reg(o) || o ~ /^w/ || !clean(o)) return 0
    }
    return 1
}
# Notes that instruction i is reached with d bytes on the stack above the
# return address, and tells whether every path so far agrees.
function reach(i, d) {
    if (i > total) return 1
    if (!(i in pushed)) { pushed[i] = d; again = 1 }
    return pushed[i] == d
}
# Faults a return to an address the function wrote, as far as the header says.
function returns_intact(    i, d, v, to, width) {
    if (arch == "aarch64") {
        for (i = 1; i <= total; i++) {
            if (kind[i] == "ret" && n[i]) fault(where(i) " does not return through the link register")
            if (ops[i] ~ /\[x30.*(\]!|\], )/ || kind[i] ~ /^(move|arith)$/ && whole(op[i, 1]) == "x30" \
                || kind[i] == "load" && (whole(op[i, 1]) == "x30" || mn[i] == "ldp" && whole(op[i, 2]) == "x30") && ops[i] !~ /\[sp/)
                fault(where(i) " writes the link register")
        }
        return
    }
    pushed[1] = 0
    do {
        again = 0
        for (i = 1; i <= total; i++) if (i in pushed) {
            d = pushed[i]; to = op[i, n[i]]
            if (kind[i] == "push") d += 8
            else if (kind[i] ~ /^(move|arith|pop)$/) {
                if (is_reg(to) && whole(to) == "rsp") {
                    if (mn[i] !~ /^(add|sub)q$/ || op[i, 1] !~ /^[$]/) { fault(where(i) " writes the stack pointer"); return }
                    v = hex(substr(op[i, 1], 2)); d += mn[i] == "subq" ? v : -v
                } else if (kind[i] == "pop") d -= 8
                else if (to ~ /^[-0-9a-fx]*\(%rsp\)$/) {
                    v = hex(substr(to, 1, index(to, "(") - 1))
                    width = mn[i] ~ /^set|b$/ ? 1 : mn[i] ~ /w$/ ? 2 : mn[i] ~ /l$/ ? 4 : 8
                    if (v + width > d && v < d + 8) { fault(where(i) " writes the return address"); return }
                }
            }
            if (d < 0 || kind[i] == "ret" && (d || n[i])) { fault(where(i) " does not match the stack on entry"); return }
            if (kind[i] !~ /^(jump|ret|trap)$/ && !reach(i + 1, d) \
                || kind[i] ~ /^(cond|jump)$/ && goes[i] >= 0 && !reach(place[goes[i]], d)) {
                fault("two paths after " where(i) " differ in the stack"); return
            }
        }
    } while (again)
}

/^Disassembly of section / { next }
/^[0-9a-f]+ <.*>:$/ { heads++; next }
/^\t\t[0-9a-f]+: / {
    if (!total) unreadable($0)
    else { sub(/^\t\t[0-9a-f]+: +/, ""); reloc[total] = reloc[total] $0 }
    next
}
/^ *[0-9a-f]+: *\t/ {
    if (split($0, part, "\t") > 3) unreadable($0)
    total++
    at[total] = part[1]; gsub(/[ :]/, "", at[total]); addr[total] = hex(at[total]); place[addr[total]] = total
    mn[total] = part[2]; ops[total] = part[3]
    if (arch == "x86_64") sub(/ +#.*$/, "", ops[total])
    else sub(/[ \t]+(\/\/|;).*$/, "", ops[total])
    next
}
{ unreadable($0) }

END {
    if (heads != 1) unreadable(heads + 0 " functions, not one")
    if (!total) unreadable("no instructions")
    if (bad) exit 2
    for (i = 1; i <= total; i++) {
        kind[i] = kind_of(mn[i])
        split_operands(i)
        # `data16` pads alone or before a `nop`, and is a prefix elsewhere.
        if (kind[i] == "" || mn[i] == "data16" && ops[i] !~ /^(nop|$)/ \
            || kind[i] ~ /^(cmp|arith|move|load|store|push|pop|ret)$/ && !general(i)) unreadable(where(i) " is not known")
        if (kind[i] == "trap") fault(where(i) " is not expected")
        if (kind[i] == "ret") returns++
        if (kind[i] == "call") fault("a call out of the function: " where(i) " " reloc[i])
        if (kind[i] ~ /^(cond|jump)$/) {
            goes[i] = -1
            if (match(ops[i], /0x[0-9a-f]+ </)) goes[i] = hex(substr(ops[i], RSTART, RLENGTH - 2))
            if (reloc[i] != "" || !(goes[i] in place)) {
                goes[i] = -1
                if (kind[i] == "cond") branch_fault(i, "it leaves the function")
                else fault("a jump out of the function: " where(i) " " reloc[i])
            } else if (goes[i] <= addr[i]) { loops++; back = i }
        }
    }
    if (bad) exit 2
    if (!returns) fault("no return")
    # Code that a symbol inside the function starts is not in the listing.
    for (i = total; i > 1 && kind[i] == "pad"; i--) ;
    if (kind[i] !~ /^(ret|jump)$/) fault("the listing stops before the function ends, after " where(i))
    returns_intact()
    # The branch that closes the loop is known only where there is one loop.
    if (loops != 1) { fault(loops + 0 " loops, not one"); exit 2 }
    if (kind[back] != "cond") fault("the loop is closed by " where(back) ", which tests nothing")

    # The registers that may hold something read from memory by the end of the
    # loop, whatever the order of the writes.
    do { changed = 0; for (i = 1; i <= back; i++) writes(i) } while (changed)

    for (i = 1; i <= total; i++) {
        if (kind[i] != "cond" || goes[i] < 0) continue
        if (addr[i] < goes[back]) {
            if (!lengths && !zeros && length_test(i)) { lengths = i; continue }
            if (lengths && !zeros && zero_test(i)) { zeros = i; continue }
        }
        if (i == back && counter_test(i)) { closed = i; continue }
        branch_fault(i, "not the test of the two lengths or of a length against zero before the loop, or of the loop on its counter" \
            (addr[i] >= goes[back] && i < back ? "; it stands inside the loop" : ""))
    }
    if (branches) exit 3
    if (!lengths) fault("no test of the two lengths")
    if (faults) exit 2
    printf "%s: one loop; the conditional branches are the test of the two lengths (0x%s), %sthe test of the loop (0x%s)\n", \
        me, at[lengths], zeros ? "the test of a length against zero (0x" at[zeros] ") and " : "and ", at[closed]
}
' "$work/ct_eq" || rc=$?
# An awk that fails by itself may exit with 1, so a branch is told by 3.
case "$rc" in
    0) echo "$me: $target: ok, in $lib" ;;
    3) rc=1; echo "$me: $target: a conditional branch that is not accepted, in $lib; read the listing before calling it a leak" >&2 ;;
    *) rc=2; echo "$me: $target: check failed, in $lib" >&2 ;;
esac
exit "$rc"
