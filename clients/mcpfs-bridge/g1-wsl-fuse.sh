#!/bin/bash
# G1: WSL FUSE compatibility. Unmodified mcpfs, its bundled server, no credentials, no root.
#
#   g1-wsl-fuse.sh              the gate: exits 0 only if every check ran and passed
#   g1-wsl-fuse.sh --self-test  breaks the gate in seven ways; each must exit nonzero
#
# Needs ~/mcpfs-g1: src (mcpfs at the pin), cargo, rustup, and ssl (libssl-dev, unpacked).
VERSION=2 PIN=48b359f59fb58b7d679594d42dadaa205fd2e62c EXPECT=26
G=$HOME/mcpfs-g1

if [[ $1 == --self-test ]]; then
    bad=0
    while read -r fault message; do
        out=$(G1_FAULT=$fault timeout 60 "$0" 2>&1); rc=$?
        if [[ $rc == 1 && $out == *"FAIL $message"* && $out == *"G1 FAIL"* ]]; then
            echo "PASS $fault: exit $rc, $(grep -m1 "FAIL $message" <<<"$out")"
        else echo "FAIL $fault: exit $rc"; tail -5 <<<"$out"; bad=1; fi
    done <<'F'
check   c: demo run 2
abort   ended early
process z: no process left
mount   z: no mount left
detach  z: no FUSE connection left
file    z: no file left
skip    z: every check ran
F
    [[ $bad == 0 ]] && echo "SELF-TEST PASS" || echo "SELF-TEST FAIL"
    exit $bad
fi

FAULT=${G1_FAULT:-} passed=0 failed=0 finished=
unset G1_FAULT
export PYTHONDONTWRITEBYTECODE=1
W=$(mktemp -d /tmp/mcpfs-g1.XXXXXX) || exit 1
# Everything started below inherits these, so nothing of this run can hide.
export G1_RUN=$W TMPDIR=$W/tmp
D=$G/src/target/release/mcpfs-fusefs SERVER=$G/src/tests/mcp_server.py LOG=$W.log

ok() { echo "PASS $1"; passed=$((passed + 1)); }
no() { echo "FAIL $1"; failed=$((failed + 1)); }
t() {
    local name=$1; shift
    if "$@" >"$LOG" 2>&1; then ok "$name"; else no "$name (exit $?)"; tail -15 "$LOG"; fi
}
# Processes of this run, by inherited environment or by command line, reparented or not.
processes() {
    local p; LEFT=()
    for p in /proc/[0-9]*; do
        p=${p#/proc/}
        [[ $p == "$$" ]] && continue
        if grep -qzxF "G1_RUN=$W" "/proc/$p/environ" 2>/dev/null ||
           grep -qF -e "$W/" -e "$SERVER" "/proc/$p/cmdline" 2>/dev/null; then LEFT+=("$p"); fi
    done
}
no_process() {
    local i
    for i in {1..50}; do processes; [[ ${#LEFT[@]} == 0 ]] && return 0; sleep .1; done
    ps -o pid,ppid,args -p "$(IFS=,; echo "${LEFT[*]}")"; return 1
}
mounts() { grep -F -e " $W/" -e ' mcpfs ' /proc/self/mountinfo; }
no_mount() { ! mounts; }
# A lazily unmounted file system leaves the mount table while its connection lives on.
connections() { ls /sys/fs/fuse/connections; }
no_connection() {
    local c new=0
    for c in $(connections); do
        [[ " $BEFORE " == *" $c "* ]] && continue
        grep -E "^[0-9]+ [0-9]+ 0:$c " /proc/self/mountinfo | grep -qvF -e " $W/" -e ' mcpfs ' && continue
        echo "FUSE connection $c is new"; new=1
    done
    return $new
}
# Reports first, cleans second: the cleaning must not hide a leak.
finish() {
    [[ -n $finished ]] || no "ended early"
    mounts | cut -d' ' -f5 | while read -r m; do [[ $m == "$W"/* ]] && fusermount3 -uz "$m"; done
    processes; [[ ${#LEFT[@]} == 0 ]] || kill -9 "${LEFT[@]}" 2>/dev/null
    rm -rf --one-file-system "$W" "$LOG"
    echo "$passed passed, $failed failed"
    [[ $failed == 0 ]] && { echo "G1 PASS"; exit 0; }
    echo "G1 FAIL"; exit 1
}
trap finish EXIT
trap 'exit 1' INT TERM HUP

start() {
    "$D" mount stdio:// "$W/m" -- python3 "$SERVER" >"$W/mount.log" 2>&1 & P=$!
    local i
    for i in {1..100}; do mountpoint -q "$W/m" && return 0; sleep .1; done
    cat "$W/mount.log"; return 1
}
demo() {
    local m=$W/m want=${1:-7}
    [[ -n $(ls "$m/tools") ]] &&
        [[ $("$m/search" --tools 'return the arguments') == *do_stuff* ]] &&
        [[ -n $(dd if="$m/resources/foo/a/b/c" status=none) ]] &&
        grep -q -- '---' "$m/skills/org/demo/SKILL.md" &&
        [[ $("$m/tools/do_stuff" --foo 7) == "{\"foo\":$want}" ]]
}
build() {
    export CARGO_HOME=$G/cargo RUSTUP_HOME=$G/rustup OPENSSL_INCLUDE_DIR=$G/ssl/usr/include
    export OPENSSL_LIB_DIR=$G/ssl/usr/lib/x86_64-linux-gnu
    local cargo="nice -n 19 $G/cargo/bin/cargo"
    $cargo clean && $cargo build --workspace --locked --release -j 4 &&
        $cargo test --locked -p mcpfs-fusefs --test linux_mount --no-run -j 4
}
live_test() {
    local bin
    bin=$(find target/debug/deps -name 'linux_mount-*' -executable -type f) && [[ -x $bin ]] || return 1
    timeout 100 "$bin" --ignored | tee "$W/live.log" && grep -q '1 passed; 0 failed' "$W/live.log"
}
inside() { unshare --user --map-auto --map-root-user "$@"; }
other() { inside setpriv --reuid 1000 --regid 1000 --clear-groups "$@"; }
refused() {
    local out
    out=$(LC_ALL=C other ls "$W/m" 2>&1) && return 1
    echo "$out"; [[ $out == *"Permission denied"* ]]
}
dead() {
    local out
    out=$(LC_ALL=C ls "$W/m" 2>&1) && return 1
    echo "$out"; [[ $out == *"Transport endpoint is not connected"* ]]
}
pristine() { [[ $(git rev-parse HEAD) == "$PIN" && -z $(git status --porcelain) ]]; }

echo "G1 harness version $VERSION, sha256 $(sha256sum "$0" | cut -c1-64)"
echo "$(date -u +%FT%TZ), uid $(id -u), $(uname -r)"
cd "$G/src" || exit 1
mkdir "$W/m" "$W/control" "$TMPDIR" && chmod 755 "$W" && echo open >"$W/control/f" || exit 1
t "0: no earlier mcpfs mount" no_mount
t "0: FUSE connections can be listed" connections
BEFORE=$(connections | tr '\n' ' ')
t "a: source is the unmodified pin" pristine
[[ -n $FAULT ]] || t "a: builds from clean" build     # A fault run fails anyway: skip the slow two.
echo "     mcpfs-fusefs sha256 $(sha256sum "$D" | cut -c1-64)"
t "b: mounts without root" start
[[ -n $FAULT ]] || t "b: mcpfs's own live FUSE test" live_test
t "c: demo run 1" demo
if [[ $FAULT == check ]]; then t "c: demo run 2" demo 8; else t "c: demo run 2" demo; fi
[[ $FAULT == abort ]] && exit 0
t "c: demo run 3" demo
t "d: control, another uid reads beside the mount" other cat "$W/control/f"
t "d: control, the same uid enters from a namespace" inside ls "$W/m/tools"
t "d: another uid is refused" refused
processes; if [[ ${#LEFT[@]} -ge 2 ]]; then ok "e: control, the check sees mcpfs and its server"; else no "e: control"; fi
if no_connection >"$LOG"; then no "e: control, the check sees the FUSE connection"
else ok "e: control, the check sees the FUSE connection"; fi
t "e: unmount" fusermount3 -u "$W/m"
wait "$P"; rc=$?; if [[ $rc == 0 ]]; then ok "e: mcpfs exits 0"; else no "e: mcpfs exits $rc"; fi
t "e: no process left" no_process
t "f: mounts again" start
kill -9 "$P"; wait "$P" 2>/dev/null
t "f: a killed mcpfs leaves a dead mount" dead
t "f: dead mount removed" fusermount3 -u "$W/m"
t "f: same place mounts again" start
t "f: demo after recovery" demo
case $FAULT in
    mount) ;;
    detach) exec 9<"$W/m/tools"; fusermount3 -uz "$W/m" ;;
    *) fusermount3 -u "$W/m"; wait "$P" ;;
esac
[[ $FAULT == process ]] && { (setsid sleep 60 &) ; }
[[ $FAULT == file ]] && touch "$TMPDIR/stray"
t "z: no process left" no_process
t "z: no mount left" no_mount
t "z: no FUSE connection left" no_connection
rm -f "$W/mount.log" "$W/live.log" "$W/control/f"
t "z: no file left" rmdir "$TMPDIR" "$W/control" "$W/m" "$W"
if [[ $passed -eq $EXPECT || $failed -gt 0 && -z $FAULT ]]; then ok "z: every check ran"
else no "z: every check ran ($passed of $EXPECT)"; fi
finished=1
