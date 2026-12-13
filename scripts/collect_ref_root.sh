#!/usr/bin/env bash
# Root-only reference outputs (docs/SPEC.md §2.2): what root sees that the normal
# collection (scripts/collect_ref.sh, run as the unprivileged user) cannot, e.g. the
# Process column of ss -p and the kernel ring buffer. Read-only.
#
#   scp scripts/collect_ref_root.sh ubuntu@10.40.40.10:/tmp/collect_ref_root.sh
#   ssh -t ubuntu@10.40.40.10 'sudo bash /tmp/collect_ref_root.sh'   # asks for the password
#   scp ubuntu@10.40.40.10:/tmp/ref-root.tar.gz data/raw/
#
# The archive holds unmasked data of the reference VM: it stays in data/raw/ (gitignored).
set -u
if [ "$(id -u)" -ne 0 ]; then
  echo "run with sudo" >&2
  exit 1
fi
export LC_ALL=en_US.UTF-8
unset COLUMNS  # ss: no terminal and no COLUMNS -> compact columns (an exec channel)
ARCHIVE=/tmp/ref-root.tar.gz
# An older archive may belong to the normal user: with fs.protected_regular even root
# cannot open it for writing in the sticky /tmp, but it may remove it.
rm -f "$ARCHIVE" || { echo "cannot remove the old $ARCHIVE" >&2; exit 1; }
WORK=$(mktemp -d) || exit 1
trap 'rm -rf "$WORK"' EXIT
OUT=$WORK/ref-root
mkdir "$OUT" || exit 1

run() {
  local name=$1
  shift
  timeout 10 bash -c "$*" > "$OUT/$name.out" 2> "$OUT/$name.err" < /dev/null
  echo "$name $?" >> "$OUT/status.txt"
}

run ps_map 'ps -eo pid,ppid,user,comm,args'
run ss_forms 'for f in -tlnp -tulpn -lntp -antp -tunap -ulnp -xlp -s; do echo "### ss $f"; ss $f 2>&1 | head -n 80; done'
run ss_80 'for f in -tlnp -tulpn -antp; do echo "### ss $f"; COLUMNS=80 ss $f 2>&1; done'
run ss_an 'ss -an 2>&1; echo "### ss -anp"; ss -anp 2>&1'
run ss_a 'ss -a 2>&1 | head -n 80'
run sockstat 'cat /proc/net/sockstat /proc/net/sockstat6'
run dmesg 'dmesg | head -n 40; echo ...; dmesg | tail -n 20'
run journal_ssh 'journalctl -u ssh -n 15 --no-pager'
run status_ssh 'systemctl status ssh --no-pager -n 10'
run status_cron 'systemctl status cron --no-pager -n 10'
run lsof_i 'command -v lsof && lsof -i -n -P'
if ! tar -czf "$ARCHIVE" -C "$WORK" ref-root; then
  echo "tar failed: $ARCHIVE not written" >&2
  rm -f "$ARCHIVE"
  exit 1
fi
chown "${SUDO_USER:-root}" "$ARCHIVE" || exit 1
echo "wrote $ARCHIVE"
