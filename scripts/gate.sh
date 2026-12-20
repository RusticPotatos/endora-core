#!/bin/sh
# The full handoff gate (AGENTS.md "Before handoff") on a tree: $1, else this checkout. Logs go
# under .local/gate of that tree; it prints one line a check, the unit/scenario/step totals and
# the code size. Run it on a detached copy so a gate never races the working tree:
#   git -C ../endora-core-gate fetch "$PWD" <branch> && git -C ../endora-core-gate checkout --detach FETCH_HEAD
#   CARGO_TARGET_DIR=../endora-core-gate/target sh scripts/gate.sh ../endora-core-gate
cd "${1:-$(dirname "$0")/..}" || exit 1
L=.local/gate; mkdir -p $L
# A log or list left by an earlier run must never be read as this run's: remove them first.
rm -f $L/test.log $L/failed-tests.txt $L/failset.awk $L/failset.raw
[ -f scripts/prune-builds.sh ] && PRUNE_BUILDS_KEEP="endora-core-gate" sh scripts/prune-builds.sh 15 "$HOME/repos" | tail -1
cargo fmt --all -- --check >$L/fmt.log 2>&1 && echo fmt-ok || { echo fmt-FAIL; exit 1; }
cargo clippy --workspace --all-targets --all-features -- -D warnings >$L/clippy.log 2>&1 && echo clippy-ok || { echo clippy-FAIL; tail -30 $L/clippy.log; exit 1; }
# On macOS a SKIP in the sandbox tests fails the gate (see agent_attacks.rs, macos_profile_hardening.rs).
[ "$(uname -s)" = Darwin ] && export ENDORA_STRICT_TESTS=1
# --no-fail-fast: cargo stops at the first failing test binary otherwise, and every binary after it would
# never run on either side of a comparison (a failure there stays invisible).
cargo test --workspace --all-features --no-fail-fast -- --test-threads=4 >$L/test.log 2>&1; r=$?; tst=$r  # $r is reused by the required-checks step below; $tst keeps the cargo status
p=$(grep -o 'test result: [a-zA-Z]*\. [0-9]* passed' $L/test.log | awk '{s+=$4}END{print s}'); f=$(grep -o '[0-9]* failed' $L/test.log | awk '{s+=$1}END{print s}')
sc=$(grep -E '^[0-9]+ scenarios' $L/test.log | awk '{s+=$1}END{print s}'); st=$(grep -E '^[0-9]+ steps' $L/test.log | awk '{s+=$1}END{print s}')
echo "unit tests passed $p; scenarios $sc ($st steps); failed $f"
# The full failing set, never a sample (work #303): every failing test, panic, failed cucumber step, failed
# or crashed test binary and compile error, scoped by the binary it came from, sorted and unique, in
# $L/failed-tests.txt (kind, scope, name; tab separated) and in the failset-v1 block below, which
# scripts/core_ship.py in agent-config reads; "unaccounted" counts failures libtest reported but did not name.
cat >$L/failset.awk <<'AWK'
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
function scope_of(s,   p, path) {
  p = index(s, " (")
  if (p == 0) return trim(s)
  path = substr(s, p + 2); sub(/\)[ \t\r]*$/, "", path); sub(/^.*\//, "", path); sub(/-[0-9a-f]+$/, "", path)
  return trim(substr(s, 1, p - 1)) " (" path ")"
}
# Test binaries of different crates can print the same label and binary name (three crates own tests/scenarios.rs):
# the Nth binary of a scope is "scope #N", in run order, so every binary keeps its own records, counts and result.
function open_scope(base) { occ[base]++; return (occ[base] > 1) ? base " #" occ[base] : base }
function enter(scp) { scope = scp; ran[scp] = 1; st = 0; infl = 0; nc = 0 }
function add(kind, scp, name,   k) {
  gsub(/\t/, " ", name)
  k = kind "\t" scp "\t" name
  if (!(k in rec)) { rec[k] = 1; if (kind == "test") named[scp]++ }
}
function tidy(t) {
  sub(/^error: /, "", t); sub(/ due to .*$/, "", t); sub(/: exit status.*$/, "", t); sub(/ \([^)]*\)`/, "`", t)
  return trim(t)
}
BEGIN { scope = "-"; un = 0; st = 0; infl = 0; intg = 0; nc = 0 }
{ sub(/\r$/, "") }
# st is nonzero inside the captured output of a failing test ("---- NAME stdout ----"): everything there is the
# test's own text, never a report, whatever it looks like. st 0 normal, 1 inside the output, 2 reading a failures
# list found there, 3 that list ended. Only a list that is followed by the test result line is the real one.
st == 2 {
  if ($0 ~ /^    [^ \t]/) { cl[++nc] = trim($0); next }
  if ($0 ~ /^[ \t]*$/ && nc > 0) { st = 3; next }
  st = 1; nc = 0
}
st == 3 {
  if ($0 ~ /^test result: /) { for (i = 1; i <= nc; i++) add("test", scope, cl[i]); nc = 0; st = 0 }
  else { st = 1; nc = 0 }
}
st == 1 {
  if ($0 ~ /^failures:[ \t]*$/) { st = 2; nc = 0 }
  next
}
intg && !/^    `/ { intg = 0 }
/^ +Running .* \(.*\/.*\)[ \t]*$/ { l = $0; sub(/^ +Running /, "", l); enter(open_scope(scope_of(l))); next }
/^ +Doc-tests / { l = $0; sub(/^ +Doc-tests /, "", l); enter(open_scope("Doc-tests " trim(l))); next }
/^running [0-9][0-9]* tests?[ \t]*$/ { lt[scope] = 1; next }
/^test .* \.\.\. FAILED/ { n = $0; sub(/^test /, "", n); sub(/ \.\.\. FAILED.*$/, "", n); sub(/ - should panic$/, "", n); add("test", scope, trim(n)); next }
/^---- .* stdout ----$/ { st = 1; infl = 0; nc = 0; next }
/^failures:[ \t]*$/ { infl = 1; next }
infl && /^[ \t]*$/ { infl = 0; next }
infl && /^    [^ \t]/ { add("test", scope, trim($0)); next }
/^test result: / {
  nres[scope]++
  if ($0 ~ /^test result: FAILED\./) { f = 0; if (match($0, /[0-9][0-9]* failed/)) f = substr($0, RSTART, RLENGTH) + 0; want[scope] += f; bad[scope] = 1 }
  infl = 0; next
}
/^\[Summary\]/ { cuke[scope] = 1; next }
/^[0-9][0-9]* scenarios? \(/ { cuke[scope] = 1; if (match($0, /[0-9][0-9]* failed/)) cnt[scope "\tscenarios_failed"] += substr($0, RSTART, RLENGTH) + 0; next }
/^[0-9][0-9]* steps? \(/ { cuke[scope] = 1; if (match($0, /[0-9][0-9]* failed/)) cnt[scope "\tsteps_failed"] += substr($0, RSTART, RLENGTH) + 0; next }
/^[0-9][0-9]* (parsing|hook) errors?/ {
  if (match($0, /[0-9][0-9]* parsing errors?/)) cnt[scope "\tparsing_errors"] += substr($0, RSTART, RLENGTH) + 0
  if (match($0, /[0-9][0-9]* hook errors?/)) cnt[scope "\thook_errors"] += substr($0, RSTART, RLENGTH) + 0
  next
}
/^[ \t]*\342\234\230/ { n = $0; sub(/^[ \t]*\342\234\230>?[ \t]*/, "", n); add("step", scope, trim(n)); next }
/thread '[^']*' panicked at/ {
  if (match($0, /thread '[^']*' panicked at/)) { m = substr($0, RSTART, RLENGTH); sub(/^thread '/, "", m); sub(/' panicked at$/, "", m); pan[scope "\t" m] = 1 }
  next
}
/^error: (test|doctest) failed, to rerun pass / { t = $0; if (match(t, /`[^`]*`/)) add("target", "-", substr(t, RSTART + 1, RLENGTH - 2)); next }
/^error: [0-9][0-9]* targets? failed:/ { intg = 1; next }
intg && /^    `[^`]*`[ \t]*$/ { t = trim($0); gsub(/`/, "", t); add("target", "-", t); next }
/^error: (could not compile|linking with|failed to) / { add("compile", "-", tidy($0)); next }
/process didn.t exit successfully/ {
  if (match($0, /\([^()]*\)[ \t]*$/)) {
    status = substr($0, RSTART + 1, RLENGTH - 1); sub(/\)[ \t]*$/, "", status)
    if (status != "exit status: 101" && match($0, /`[^`]*`/)) { b = substr($0, RSTART + 1, RLENGTH - 2); sub(/ -.*$/, "", b); sub(/^.*\//, "", b); sub(/-[0-9a-f]+$/, "", b); add("abort", b, status) }
  }
  next
}
END {
  if (st != 0) add("abort", scope, "unterminated failure output")
  for (k in pan) { split(k, a, "\t"); if (!(("test\t" a[1] "\t" a[2]) in rec)) add("panic", a[1], a[2]) }
  for (k in cnt) if (cnt[k] > 0) { split(k, a, "\t"); add("count", a[1], a[2] "=" cnt[k]) }
  # a libtest binary ("running N tests") is complete at its test result line; a cucumber binary (harness = false) at its summary
  for (s in ran) {
    if (nres[s] > 1) add("abort", s, "more than one test result line")
    if (!(nres[s] > 0 || (!(s in lt) && (s in cuke)))) add("abort", s, "no test result line")
  }
  for (s in bad) { nm = named[s] + 0; if (nm < want[s]) un += want[s] - nm; else if (want[s] == 0 && nm == 0) un++ }
  if (un > 0) add("unaccounted", "-", un)
  for (k in rec) print "F|" k
  for (s in ran) print "R|" s
  print "U|" (un + 0)
}
AWK
LC_ALL=C awk -f $L/failset.awk $L/test.log >$L/failset.raw
LC_ALL=C sed -n 's/^F|//p' $L/failset.raw | LC_ALL=C sort -u >$L/failed-tests.txt
echo "failset-v1: begin"; echo "failset-v1: exit $tst"
while IFS= read -r line; do printf 'failset-v1: fail\t%s\n' "$line"; done <$L/failed-tests.txt
LC_ALL=C sed -n 's/^R|//p' $L/failset.raw | LC_ALL=C sort -u | while IFS= read -r line; do printf 'failset-v1: ran\t%s\n' "$line"; done
echo "failset-v1: unaccounted $(LC_ALL=C sed -n 's/^U|//p' $L/failset.raw)"; echo "failset-v1: end $(wc -l <$L/failed-tests.txt | tr -d ' \t')"
# The same failures in the older one-line form, in full and sorted, so a core_ship that predates failset-v1 reads a complete list too.
LC_ALL=C awk -F'\t' '$1 == "test" { print "test " $3 " ... FAILED" } $1 == "panic" { print "thread \047" $3 "\047 panicked at (failed-tests.txt)" }' $L/failed-tests.txt | LC_ALL=C sort -u
# A failing test run no longer stops the gate: the checks after it still run, so a later check that fails
# on a branch is seen even when main's baseline already fails tests. The gate still exits 1 at the end.
if [ $tst = 0 ]; then echo test-ok; else echo test-FAIL; fi
timeout 300 node scripts/check-console.mjs >$L/console.log 2>&1 && echo console-ok || { echo console-FAIL; tail $L/console.log; exit 1; }
node scripts/check-nothing-personal.mjs >$L/personal.log 2>&1 && echo personal-ok || { echo personal-FAIL; exit 1; }
sh scripts/check-collection-parity.sh >$L/parity.log 2>&1 && echo parity-ok || { echo parity-FAIL; exit 1; }
# The bundle's isolation check and its pins, run by name: a check missing from the manifest, a
# script that is not there, or a stub that prints nothing fails here, never shrinks the gate.
sh scripts/check-required.sh --require isolation --require isolation-self-test --require sources --require sources-self-test --require required-self-test --require core-origin --require core-origin-self-test --require image-workflow --require image-privacy --require gen-third-party-notices --require personal-values-guard --require owner-values-checker --require values-compat --require owner-value-exceptions --require gate-failset --require check-docs --require drift-check --require drift-check-self-test scripts/required-checks.txt >$L/required.log 2>&1; r=$?
sed 's/^/required: /' $L/required.log; [ $r = 0 ] && echo required-ok || { echo required-FAIL; exit 1; }
git diff --check && echo diff-ok
[ $tst = 0 ] || exit 1
[ -f scripts/code-size.sh ] && sh scripts/code-size.sh | sed 's/^/size: /'
