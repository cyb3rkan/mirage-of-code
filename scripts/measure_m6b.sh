#!/usr/bin/env bash
# Measure on ref-ubuntu what M6b wrote from knowledge (docs/SPEC.md §11 M6b, STATUS.md M6b
# "Varsayımlar"): sudo-rs's environment, `sudo -l`, the refusal for a user outside the
# sudo group, /etc/sudoers, and the mysql> monitor's texts (banner, Query OK, N rows in
# set, Empty set, errors and the bell, continuation prompts, Ctrl+C, Bye).
#
# Read-only: it runs inspection commands and read-only SQL (SELECT, SHOW, USE, DO, SET @x);
# nothing on ref is changed except ~/m6b-measure and its archive. No password is in
# this script: `sudo -v` asks for yours once, at the start, and the later sudo calls use
# sudo's cached authentication.
#
#   scp scripts/measure_m6b.sh ubuntu@10.40.40.10:measure_m6b.sh
#   ssh -t ubuntu@10.40.40.10 'bash ~/measure_m6b.sh'        # -> ~/m6b-measure-2.tar.gz
#   scp ubuntu@10.40.40.10:m6b-measure-2.tar.gz data/raw/
#   ssh ubuntu@10.40.40.10 'rm -rf ~/m6b-measure ~/m6b-measure*.tar.gz ~/measure_m6b.sh'
#
# An archive that is already there is never overwritten: the script stops instead.
#
# The archive holds unmasked data of the reference VM (IPv4 addresses in env outputs are
# replaced by <ip>): it stays in data/raw/ (gitignored).
#
# The work directory is in $HOME, 0700 (umask 077), not in /tmp: the PTY driver written
# there runs as root, so no other local user may create or replace it.
set -u
umask 077
export LC_ALL=C.UTF-8 COLUMNS=80
OUT="$HOME/m6b-measure"
ARCHIVE="$HOME/m6b-measure-2.tar.gz"
if [ -e "$ARCHIVE" ]; then
  echo "$ARCHIVE is already there: copy it away and remove it first" >&2
  exit 1
fi
rm -rf "$OUT" || exit 1
mkdir -m 700 "$OUT" && mkdir "$OUT/cmd" "$OUT/pty" || exit 1
MANIFEST="$OUT/manifest.tsv"
printf 'name\tstatus\tcommand\n' > "$MANIFEST"

mask() { sed -E 's/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g'; }

# run NAME COMMAND...: stdout -> cmd/NAME.out, stderr -> cmd/NAME.err, status in the manifest
run() {
  local name=$1
  shift
  timeout 20 bash -c "$*" > "$OUT/cmd/$name.out" 2> "$OUT/cmd/$name.err" < /dev/null
  printf '%s\t%s\t%s\n' "$name" "$?" "$*" >> "$MANIFEST"
}

echo "sudo asks for your password once (sudo-rs caches it for the next steps):"
sudo -k
if ! sudo -v; then
  echo "sudo -v failed: nothing measured" >&2
  exit 1
fi

# --- versions and documented defaults -----------------------------------------------------
run sudo_version 'sudo -V'
run dpkg_sudo "dpkg-query -W -f='\${Package} \${Version}\n' sudo sudo-rs mysql-client-8.4 mysql-server-8.4 2>/dev/null"
run man_defaults "zcat /usr/share/man/man5/sudoers-rs.5.gz 2>/dev/null | grep -n -A4 -E 'timestamp_timeout|passwd_timeout|passwd_tries|env_keep|secure_path|pwfeedback'"

# --- environment (env_reset) ---------------------------------------------------------------
run env_user 'env | sort | sed -E "s/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g"'
run env_sudo 'sudo env | sort | sed -E "s/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g"'
run env_sudo_i 'sudo -i env | sort | sed -E "s/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g"'
run env_sudo_s 'sudo -s env | sort | sed -E "s/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g"'
run env_sudo_u_nobody 'sudo -u nobody env | sort | sed -E "s/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g"'
run env_sudo_su 'sudo su -c env | sort | sed -E "s/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g"'
run env_sudo_su_login 'sudo su - -c env | sort | sed -E "s/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g"'
run pwd_sudo_i 'cd /tmp && sudo -i pwd; cd /tmp && sudo -s pwd'

# --- sudo -l and sudoers -------------------------------------------------------------------
run sudo_l 'sudo -l'
run sudo_ll 'sudo -ll'
run sudo_l_nobody 'sudo -l -U nobody'
run sudo_l_cmd 'sudo -l id'
run sudoers 'sudo cat /etc/sudoers'
run sudoers_d 'sudo ls -la /etc/sudoers.d'
run sudoers_d_files 'for f in /etc/sudoers.d/*; do echo "== $f"; sudo cat "$f"; done'
run sudoers_stat "sudo stat -c '%a %U %G %s %y %n' /etc/sudoers /etc/sudoers.d /etc/sudoers.d/*"
run ls_sudoers_as_user 'ls -l /etc/sudoers; cat /etc/sudoers; ls /etc/sudoers.d'

# --- a user outside the sudo group (nobody): refused before or after a password? ----------
run nobody_sudo_n 'sudo -u nobody sudo -n true'
run nobody_sudo_id 'sudo -u nobody sudo id'

# --- terminal recordings (a PTY driver; every byte with its time) --------------------------
cat > "$OUT/ptydrive.py" <<'PY' || exit 1
"""Run argv in a PTY, send the steps, record every byte read with its time (JSON lines)."""
import json, os, pty, select, sys, time

spec = json.load(open(sys.argv[1], encoding="utf-8"))
log = open(sys.argv[2], "w", encoding="utf-8")
pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm"
    os.execvp(spec["argv"][0], spec["argv"])
start = time.monotonic()


def note(**kw):
    log.write(json.dumps({"t": round(time.monotonic() - start, 3), **kw}) + "\n")


def drain(seconds):
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        ready, _, _ = select.select([fd], [], [], left)
        if not ready:
            return True
        try:
            data = os.read(fd, 65536)
        except OSError:
            return False
        if not data:
            return False
        note(out=data.decode("utf-8", "replace"))
    return True


for step in spec["steps"]:
    if not drain(step.get("wait", 0.6)):
        break
    if "send" in step:
        note(sent=step["send"])
        os.write(fd, step["send"].encode("utf-8"))
drain(2.0)
done, status = os.waitpid(pid, os.WNOHANG)
note(status="running" if done == 0 else f"exit {os.waitstatus_to_exitcode(status)}")
if done == 0:
    os.kill(pid, 9)
PY

# spec NAME JSON: the driver runs as root (mysql's root logs in by auth_socket, as with
# `sudo mysql`); the recording goes to pty/NAME.jsonl
spec() {
  printf '%s' "$2" > "$OUT/pty/$1.json"
  sudo timeout 120 python3 -I "$OUT/ptydrive.py" "$OUT/pty/$1.json" "$OUT/pty/$1.jsonl"
  local status=$?
  # root wrote the recording (0600 under umask 077): give it back for tar
  sudo chown "$(id -u):$(id -g)" "$OUT/pty/$1.jsonl"
  printf '%s\t%s\t%s\n' "pty_$1" "$status" "$2" >> "$MANIFEST"
}

# the monitor: banner, results, Query OK, Empty set, an error (bell), continuation prompts,
# \c, Ctrl+C, USE (rehash message), information_schema, help, status; then exit
spec mysql_monitor '{"argv": ["mysql"], "steps": [
  {"wait": 1.5},
  {"send": "show databases;\r"},
  {"send": "select 1;\r"},
  {"send": "select 1 as a, 2 as b\\G\r"},
  {"send": "do 1;\r"},
  {"send": "set @x = 1;\r"},
  {"send": "show tables from mysql like \"zzz%\";\r"},
  {"send": "select * from nosuchdb.t;\r"},
  {"send": "select * from mysql.nosuch;\r"},
  {"send": "select\r"}, {"send": "1;\r"},
  {"send": "select \"a\r"}, {"send": "\";\r"},
  {"send": "select 2 \\c\r"},
  {"send": "sel"}, {"send": "\u0003"},
  {"send": "select 3\r"}, {"send": "\u0003"},
  {"send": "use mysql\r", "wait": 0.6},
  {"send": "use information_schema\r", "wait": 1.5},
  {"send": "select table_name from information_schema.tables where table_schema = \"mysql\" order by table_name limit 3;\r"},
  {"send": "select schema_name, default_character_set_name from information_schema.schemata;\r"},
  {"send": "select count(*) from information_schema.tables where table_schema = \"sys\";\r"},
  {"send": "help\r"},
  {"send": "status\r"},
  {"send": "exit\r", "wait": 1.0}
]}'
# the other ways out: Ctrl+D, quit, \q; a database on the command line (rehash before the banner)
spec mysql_ctrl_d '{"argv": ["mysql"], "steps": [{"wait": 1.5}, {"send": "\u0004", "wait": 1.0}]}'
spec mysql_ctrl_d_line '{"argv": ["mysql"], "steps": [{"wait": 1.5}, {"send": "sel"}, {"send": "\u0004"}, {"send": "\u0004", "wait": 1.0}]}'
spec mysql_quit_db '{"argv": ["mysql", "mysql"], "steps": [{"wait": 2.0}, {"send": "quit\r", "wait": 1.0}]}'
spec mysql_q_noauto '{"argv": ["mysql", "-A", "mysql"], "steps": [{"wait": 1.5}, {"send": "\\q\r", "wait": 1.0}]}'
# a user outside the sudo group: does sudo-rs ask for a password first?
spec nobody_sudo '{"argv": ["runuser", "-u", "nobody", "--", "sudo", "id"], "steps": [{"wait": 3.0}, {"send": "\u0003", "wait": 1.0}]}'

sudo -k
if ! tar -C "$HOME" -czf "$ARCHIVE" m6b-measure; then
  rm -f "$ARCHIVE"  # incomplete: a rerun may write it again
  echo "tar failed: no archive written" >&2
  exit 1
fi
echo "done: $ARCHIVE ($(wc -l < "$MANIFEST") lines in the manifest)"
