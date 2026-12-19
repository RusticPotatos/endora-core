#!/bin/sh
# watch-host.yml, the watch-only playbook, against scratch localhost inventories (nothing is
# changed: --check only, and no privilege is asked for):
#   syntax; the flag omitted (fails safe, no undefined-variable error, no change); the flag
#   false (no change); the flag true (the watch's own tasks, and nothing of a Pi's).
# Run from deploy/ansible/collection, with the collection visible (check.sh does that).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
playbook="$here/../../../../watch-host.yml"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT HUP INT TERM
fail=0
check() { if [ "$1" = ok ]; then echo "  ok    $2"; else echo "FAIL  $2"; fail=1; fi; }

# inventory NAME FLAG-LINE: a group of one local host that needs no privilege and no key.
inventory() {
  {
    echo "endora_watch:"
    echo "  hosts:"
    echo "    scratch: {ansible_connection: local, ansible_become: false}"
    echo "  vars:"
    echo "    endora_watch_alert_url: https://ntfy.example.com/a-long-random-topic"
    echo "    endora_watch_checks: [{name: NAS, tcp: \"192.0.2.10:22\"}]"
    echo "    endora_watch_pihole: false"
    [ -z "$2" ] || echo "    $2"
  } >"$tmp/$1.yml"
}
play() { # play NAME: sets $code and $log
  log="$tmp/$1.log"
  set +e
  ansible-playbook -i "$tmp/$1.yml" "$playbook" --check --diff >"$log" 2>&1; code=$?
  set -e
}

inventory omitted ""
inventory off "endora_watch_enabled: false"
inventory on "endora_watch_enabled: true"

for name in omitted off on; do
  ansible-playbook -i "$tmp/$name.yml" "$playbook" --syntax-check >"$tmp/syntax-$name.log" 2>&1 \
    && check ok "syntax ($name)" || check bad "syntax ($name)"
done

play omitted
[ "$code" = 0 ] && ! grep -qi "undefined" "$log" && grep -q "changed=0 *unreachable=0 *failed=0" "$log" \
  && grep -q "skipped=2" "$log" \
  && check ok "the flag omitted: no error, both tasks skipped, no change" \
  || check bad "the flag omitted"
play off
[ "$code" = 0 ] && grep -q "changed=0" "$log" && grep -q "skipped=2" "$log" && ! grep -q "/etc/endora" "$log" \
  && check ok "the flag false: both tasks skipped, no change" \
  || check bad "the flag false"
play on
[ "$code" = 0 ] && grep -q "/etc/endora" "$log" && grep -q "core-watch.service" "$log" \
  && grep -q "core-watch.timer" "$log" && grep -q "failed=0" "$log" \
  && ! grep -Eqi "ufw|unattended|fstab|journald|pihole|nmcli|sdcard" "$log" \
  && check ok "the flag true: the watch's folder, script, settings, service and timer; nothing of a Pi's" \
  || check bad "the flag true"

[ "$fail" = 0 ] || { echo "watch_host.sh: FAILED"; exit 1; }
echo "watch_host.sh: every check passed"
