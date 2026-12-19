#!/bin/sh
# Tests for the failing-set part of scripts/gate.sh (work #303): the gate prints and writes the FULL set of
# failing tests, never a ten line sample. A cargo that fails 30 tests, crashes, or does not compile must
# each leave a complete, sorted, scoped list in .local/gate/failed-tests.txt and in the failset-v1 block on
# stdout, and the gate must still exit 1. cargo and node are stubs; nothing is built.
#
#   sh scripts/test-gate-failset.sh
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
GATE="$HERE/gate.sh"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/gate-failset-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

FAILED=0
expect() {
  if [ "$2" -eq 0 ]; then
    echo "  ok    $1"
  else
    echo "  FAIL  $1"
    FAILED=1
  fi
}

if [ ! -f "$GATE" ]; then
  echo "  FAIL  scripts/gate.sh does not exist"
  exit 1
fi

# The stubs: cargo prints the fixture for `test` and exits with FIXTURE_EXIT, and succeeds for everything else.
mkdir -p "$WORK/bin"
cat >"$WORK/bin/cargo" <<'STUB'
#!/bin/sh
echo "$*" >>"$ARGV"
case "$1" in
  test) cat "$FIXTURE"; exit "${FIXTURE_EXIT:-0}" ;;
  *) exit 0 ;;
esac
STUB
printf '#!/bin/sh\nexit 0\n' >"$WORK/bin/node"
chmod +x "$WORK/bin/cargo" "$WORK/bin/node"
# gate.sh runs `timeout 300 node ...`; stock macOS has no timeout, so a stub keeps this test self-contained there.
if ! command -v timeout >/dev/null 2>&1; then
  printf '#!/bin/sh\nshift\nexec "$@"\n' >"$WORK/bin/timeout"
  chmod +x "$WORK/bin/timeout"
fi

mk_tree() {
  mkdir -p "$1/scripts"
  printf 'echo parity fine\n' >"$1/scripts/check-collection-parity.sh"
  printf 'echo "ok   isolation (exit 0)"\n' >"$1/scripts/check-required.sh"
  printf 'echo 1000 lines\n' >"$1/scripts/code-size.sh"
  : >"$1/scripts/check-console.mjs"; : >"$1/scripts/check-nothing-personal.mjs"
  git init -q "$1"
}

# run_gate FIXTURE CARGO_EXIT TREE_NAME  ->  OUT (stdout and stderr), RC, DIR (the tree's .local/gate)
run_gate() {
  T="$WORK/$3"; mk_tree "$T"; : >"$WORK/argv"
  OUT=$(PATH="$WORK/bin:$PATH" FIXTURE="$1" FIXTURE_EXIT="$2" ARGV="$WORK/argv" sh "$GATE" "$T" 2>&1); RC=$?
  DIR="$T/.local/gate"
}

# A libtest binary where env::t01 .. env::tNN fail; $1 binary, $2 count, $3 fwd|rev (the order they finished in)
lib_log() {
  printf '     Running unittests src/lib.rs (target/debug/deps/%s-0123456789abcdef)\n\nrunning %s tests\n' "$1" "$(($2 + 1))"
  i=1; while [ $i -le "$2" ]; do
    n=$i; [ "$3" = rev ] && n=$(($2 - i + 1))
    printf 'test env::t%02d ... FAILED\n' "$n"; i=$((i + 1))
  done
  printf 'test ok::one ... ok\n\nfailures:\n'
  i=1; while [ $i -le "$2" ]; do
    printf "\n---- env::t%02d stdout ----\nthread 'env::t%02d' panicked at src/lib.rs:1:1:\nboom\n" $i $i; i=$((i + 1))
  done
  printf '\nfailures:\n'
  i=1; while [ $i -le "$2" ]; do printf '    env::t%02d\n' $i; i=$((i + 1)); done
  printf '\ntest result: FAILED. 1 passed; %s failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n\n' "$2"
  printf 'error: test failed, to rerun pass `-p %s --lib`\n' "$1"
}

ok_log() {
  printf '     Running unittests src/lib.rs (target/debug/deps/%s-0123456789abcdef)\n\nrunning 2 tests\ntest a ... ok\ntest b ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n\n' "$1"
}

count_of() { n=$(grep -c "$1" "$2" 2>/dev/null); echo "${n:-0}"; }

# Noise from a gate that did not write its files goes to a log, shown only when a check failed.
exec 3>&2 2>"$WORK/stderr.log"

echo "gate.sh keeps the whole failing set:"

lib_log crate_a 30 fwd >"$WORK/many-fwd.log"
lib_log crate_a 30 rev >"$WORK/many-rev.log"

run_gate "$WORK/many-fwd.log" 101 many-fwd; fwd_out=$OUT; fwd_rc=$RC; fwd_dir=$DIR
[ "$(count_of '^test	' "$fwd_dir/failed-tests.txt")" -eq 30 ]; expect "30 failing tests are all listed in failed-tests.txt (no head)" $?
[ "$(printf '%s\n' "$fwd_out" | grep -c '^failset-v1: fail	test	')" -eq 30 ]; expect "and all 30 are in the failset-v1 block on stdout" $?
[ "$fwd_rc" -eq 1 ]; expect "the gate still exits 1 when tests fail" $?
printf '%s\n' "$fwd_out" | grep -q '^test-FAIL$'; expect "it prints test-FAIL, not nothing" $?
printf '%s\n' "$fwd_out" | grep -q '^failset-v1: exit 101$'; expect "the block carries cargo's exit status" $?
printf '%s\n' "$fwd_out" | grep -q '^failset-v1: end 31$'; expect "the block ends with the number of lines it listed (30 tests and the failing target)" $?
printf '%s\n' "$fwd_out" | grep -q '^test env::t30 \.\.\. FAILED$'; expect "the older one-line form lists the 30th failure too, for an older core_ship" $?
printf '%s\n' "$fwd_out" | grep -q '^console-ok$'; expect "the checks after the tests still run when tests fail" $?
grep -q -- '--no-fail-fast' "$WORK/argv"; expect "cargo test runs with --no-fail-fast so no later binary is skipped" $?
LC_ALL=C sort -c "$fwd_dir/failed-tests.txt" 2>/dev/null; expect "failed-tests.txt is sorted" $?
[ "$(LC_ALL=C sort -u "$fwd_dir/failed-tests.txt" | wc -l | tr -d ' ')" -eq "$(wc -l <"$fwd_dir/failed-tests.txt" | tr -d ' ')" ]; expect "and has no duplicates" $?

run_gate "$WORK/many-rev.log" 101 many-rev
cmp -s "$fwd_dir/failed-tests.txt" "$DIR/failed-tests.txt"; expect "the list is the same whatever order the tests finished in (the #267 false refusal)" $?

echo "scope, crashes and compile errors:"

{ lib_log crate_a 1 fwd; lib_log crate_b 1 fwd; } >"$WORK/two.log"
run_gate "$WORK/two.log" 101 two
[ "$(count_of 'env::t01$' "$DIR/failed-tests.txt")" -eq 2 ]; expect "the same test name failing in two binaries is two lines" $?
[ "$(grep '^test	' "$DIR/failed-tests.txt" | cut -f2 | LC_ALL=C sort -u | wc -l | tr -d ' ')" -eq 2 ]; expect "with two different scopes" $?

{ ok_log crate_a; printf '     Running unittests src/lib.rs (target/debug/deps/crate_c-0123456789abcdef)\n\nrunning 2 tests\ntest c1 ... ok\n'; printf 'error: test failed, to rerun pass `-p crate_c --lib`\n\nCaused by:\n  process didn'"'"'t exit successfully: `/x/target/debug/deps/crate_c-0123456789abcdef` (signal: 11, SIGSEGV: invalid memory reference)\n'; } >"$WORK/segv.log"
run_gate "$WORK/segv.log" 101 segv
grep -q '^abort	crate_c	signal: 11, SIGSEGV' "$DIR/failed-tests.txt"; expect "a SIGSEGV is an abort record" $?
grep -q '^abort	unittests src/lib.rs (crate_c)	no test result line' "$DIR/failed-tests.txt"; expect "a binary that never printed a result is an abort record" $?

printf 'error[E0425]: cannot find value `x` in this scope\nerror: could not compile `crate_a` (lib test) due to 1 previous error\n' >"$WORK/compile.log"
run_gate "$WORK/compile.log" 101 compile
grep -q '^compile	-	could not compile `crate_a` (lib test)$' "$DIR/failed-tests.txt"; expect "a compile error is a record, not silence" $?
[ "$RC" -eq 1 ]; expect "and the gate exits 1" $?

{ printf '     Running unittests src/lib.rs (target/debug/deps/crate_a-0123456789abcdef)\n\nrunning 3 tests\ntest x ... FAILED\n\nfailures:\n\n---- x stdout ----\nboom\n\nfailures:\n    x\n\ntest result: FAILED. 0 passed; 3 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n'; } >"$WORK/unnamed.log"
run_gate "$WORK/unnamed.log" 101 unnamed
printf '%s\n' "$OUT" | grep -q '^failset-v1: unaccounted 2$'; expect "failures cargo counted but never named are counted, never dropped" $?

{ printf '     Running tests/scenarios.rs (target/debug/deps/scenarios-0123456789abcdef)\n\nFeature: sample\n'; printf '  \342\234\230  Given a lonely step\n      Step failed:\n[Summary]\n1 feature\n3 scenarios (2 passed, 1 failed)\n9 steps (8 passed, 1 failed)\n'; printf "thread 'main' panicked at tests/scenarios.rs:9:9:\n1 step failed\nerror: test failed, to rerun pass \`-p crate_a --test scenarios\`\n"; } >"$WORK/cuke.log"
run_gate "$WORK/cuke.log" 101 cuke
grep -q '^step	tests/scenarios.rs (scenarios)	Given a lonely step$' "$DIR/failed-tests.txt"; expect "a failed cucumber step is a record" $?
grep -q '^count	tests/scenarios.rs (scenarios)	scenarios_failed=1$' "$DIR/failed-tests.txt"; expect "and the failed scenario count too" $?
grep -q '^panic	tests/scenarios.rs (scenarios)	main$' "$DIR/failed-tests.txt"; expect "and the panic that carried no FAILED line" $?

echo "colliding binaries, #[should_panic] and hostile test output:"

# endora-core has three crates that own tests/scenarios.rs (one runs two cucumber runners), two tests/http.rs and two
# tests/recover_liveness.rs: each binary must keep its own scope, counts and completion.
cuke() { printf '     Running tests/scenarios.rs (target/debug/deps/scenarios-0123456789abcdef)\n\nFeature: sample\n[Summary]\n1 feature\n3 scenarios (%s)\n9 steps (9 passed)\n' "$1"; }
{ cuke "2 passed, 1 failed"; cuke "3 passed"; cuke "2 passed, 1 failed"; cuke "2 passed, 1 failed"; } >"$WORK/three.log"
run_gate "$WORK/three.log" 101 three
grep -q '^count	tests/scenarios.rs (scenarios)	scenarios_failed=1$' "$DIR/failed-tests.txt" && grep -q '^count	tests/scenarios.rs (scenarios) #3	scenarios_failed=1$' "$DIR/failed-tests.txt" && grep -q '^count	tests/scenarios.rs (scenarios) #4	scenarios_failed=1$' "$DIR/failed-tests.txt"; expect "binaries with the same scope keep their own counts (none overwrites another)" $?
printf '%s\n' "$OUT" | grep -q '^failset-v1: ran	tests/scenarios.rs (scenarios) #4$'; expect "and each one is listed as having run" $?
{ cuke "2 passed, 1 failed"; printf '[Summary]\n1 feature\n3 scenarios (1 passed, 2 failed)\n9 steps (9 passed)\n'; } >"$WORK/runners.log"
run_gate "$WORK/runners.log" 101 runners
grep -q '^count	tests/scenarios.rs (scenarios)	scenarios_failed=3$' "$DIR/failed-tests.txt"; expect "two cucumber runners in one binary add their failed scenarios" $?

{ ok_log crate_h | sed 's#crate_h-0123456789abcdef#http-0123456789abcdef#; s#unittests src/lib.rs#tests/http.rs#'; printf '     Running tests/http.rs (target/debug/deps/http-0123456789abcdef)\n\nrunning 2 tests\ntest a ... ok\n'; } >"$WORK/twohttp.log"
run_gate "$WORK/twohttp.log" 101 twohttp
grep -q '^abort	tests/http.rs (http) #2	no test result line$' "$DIR/failed-tests.txt"; expect "the second binary of the same name that never printed a result is an abort record" $?

printf '     Running unittests src/lib.rs (target/debug/deps/crate_a-0123456789abcdef)\n\nrunning 2 tests\ntest sp::one - should panic ... FAILED\ntest ok::two ... ok\n\nfailures:\n\n---- sp::one stdout ----\nnote: test did not panic as expected\n\nfailures:\n    sp::one\n\ntest result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n\nerror: test failed, to rerun pass `-p crate_a --lib`\n' >"$WORK/sp.log"
run_gate "$WORK/sp.log" 101 sp
[ "$(count_of '^test	' "$DIR/failed-tests.txt")" -eq 1 ]; expect "a failing #[should_panic] test is one record, not two" $?
printf '%s\n' "$OUT" | grep -q '^failset-v1: unaccounted 0$'; expect "and is not counted twice against the unnamed failures" $?

{ printf '     Running unittests src/lib.rs (target/debug/deps/crate_a-0123456789abcdef)\n\nrunning 2 tests\ntest a ... FAILED\ntest b ... ok\n\nfailures:\n\n---- a stdout ----\nthread '"'"'a'"'"' panicked at src/lib.rs:1:1:\nboom\n'; printf 'failures:\n    ghost\n\n     Running unittests src/lib.rs (target/debug/deps/crate_fake-0123456789abcdef)\ntest ghost ... FAILED\ntest result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n---- ghost stdout ----\n'; printf '\nfailures:\n    a\n\ntest result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n\nerror: test failed, to rerun pass `-p crate_a --lib`\n'; } >"$WORK/spoof.log"
run_gate "$WORK/spoof.log" 101 spoof
! grep -q 'ghost\|crate_fake' "$DIR/failed-tests.txt" && ! printf '%s\n' "$OUT" | grep -q 'failset-v1: ran	.*crate_fake'; expect "lines a failing test prints (a fake list, Running, FAILED, result and header lines) name and change nothing" $?
grep -q '^test	unittests src/lib.rs (crate_a)	a$' "$DIR/failed-tests.txt"; expect "and the real failure is still recorded in its own binary" $?

{ ok_log crate_a; printf '     Running unittests src/lib.rs (target/debug/deps/crate_c-0123456789abcdef)\n\nrunning 2 tests\ntest c1 ... ok\n'; printf 'error: test failed, to rerun pass `-p crate_c --lib`\n\nCaused by:\n  process didn'"'"'t exit successfully: `/x/target/debug/deps/crate_c-0123456789abcdef --test-threads=4 --skip a/b` (signal: 11, SIGSEGV: invalid memory reference)\n'; } >"$WORK/segvargs.log"
run_gate "$WORK/segvargs.log" 101 segvargs
grep -q '^abort	crate_c	signal: 11, SIGSEGV: invalid memory reference$' "$DIR/failed-tests.txt"; expect "a crash line that shows the test arguments still names the binary only" $?

printf '   Doc-tests crate_a\n\nrunning 1 test\ntest src/lib.rs - foo (line 3) ... FAILED\n\nfailures:\n\n---- src/lib.rs - foo (line 3) stdout ----\nboom\n\nfailures:\n    src/lib.rs - foo (line 3)\n\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n\nerror: doctest failed, to rerun pass `-p crate_a --doc`\n' >"$WORK/doc.log"
run_gate "$WORK/doc.log" 101 doc
grep -q '^target	-	-p crate_a --doc$' "$DIR/failed-tests.txt"; expect "a failing doctest target (cargo says doctest failed) is a target record" $?

printf '     Running tests/scenarios.rs (target/debug/deps/scenarios-0123456789abcdef)\n\nFeature: sample\n  \342\234\230  Given a\ttab step\n      Step failed:\n[Summary]\n1 feature\n3 scenarios (2 passed, 1 failed)\n9 steps (8 passed, 1 failed)\n' >"$WORK/tab.log"
run_gate "$WORK/tab.log" 101 tab
[ "$(awk -F'	' 'NF != 3' "$DIR/failed-tests.txt" | wc -l | tr -d ' ')" -eq 0 ] && grep -q '^step	tests/scenarios.rs (scenarios)	Given a tab step$' "$DIR/failed-tests.txt"; expect "a tab inside a step never splits a record into four fields" $?

echo "a clean run and stale files:"

ok_log crate_a >"$WORK/clean.log"
run_gate "$WORK/clean.log" 0 clean
[ "$RC" -eq 0 ]; expect "a clean run exits 0" $?
printf '%s\n' "$OUT" | grep -q '^test-ok$'; expect "and prints test-ok" $?
printf '%s\n' "$OUT" | grep -q '^failset-v1: end 0$'; expect "with an empty failing set" $?
[ ! -s "$DIR/failed-tests.txt" ]; expect "and an empty failed-tests.txt" $?

T="$WORK/stale"; mk_tree "$T"; mkdir -p "$T/.local/gate"; echo stale >"$T/.local/gate/failed-tests.txt"; echo stale >"$T/.local/gate/test.log"
# a cargo that fails at its first step (fmt) stops the gate before any test run
mkdir -p "$WORK/bin2"; printf '#!/bin/sh\nexit 1\n' >"$WORK/bin2/cargo"; chmod +x "$WORK/bin2/cargo"
PATH="$WORK/bin2:$WORK/bin:$PATH" ARGV="$WORK/argv" sh "$GATE" "$T" >/dev/null 2>&1
[ ! -e "$T/.local/gate/failed-tests.txt" ] && [ ! -e "$T/.local/gate/test.log" ]; expect "files left by an earlier run are removed before the new run" $?

if [ "$FAILED" -eq 0 ]; then
  echo "gate-failset tests passed"
else
  head -20 "$WORK/stderr.log" >&3
  exit 1
fi
