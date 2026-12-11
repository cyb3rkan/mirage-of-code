#!/usr/bin/env bash
# Collect reference outputs from ref-ubuntu (docs/SPEC.md §2.2, §5.2). Read-only:
# it runs inspection commands and copies text files, nothing on ref is changed
# (except the scratch directory and the archive in /tmp).
#
#   scp scripts/collect_ref.sh ref-ubuntu:/tmp/collect_ref.sh
#   ssh ref-ubuntu 'bash /tmp/collect_ref.sh'            # -> /tmp/ref-collect.tar.gz
#   scp ref-ubuntu:/tmp/ref-collect.tar.gz data/raw/
#   uv run python scripts/sanitize_ref.py data/raw/ref-collect.tar.gz data/personas/web-prod-02
#
# The archive holds unmasked data of the reference VM: it stays in data/raw/ (gitignored).
set -u
export LC_ALL=en_US.UTF-8 COLUMNS=80
OUT=/tmp/ref-collect
rm -rf "$OUT" && mkdir -p "$OUT/cmd" "$OUT/files" "$OUT/err"
MANIFEST="$OUT/manifest.tsv"
printf 'name\tstatus\tcommand\n' > "$MANIFEST"

# run NAME COMMAND...: stdout -> cmd/NAME.out, stderr -> cmd/NAME.err, status in the manifest
run() {
  local name=$1
  shift
  timeout 10 bash -c "$*" > "$OUT/cmd/$name.out" 2> "$OUT/cmd/$name.err" < /dev/null
  printf '%s\t%s\t%s\n' "$name" "$?" "$*" >> "$MANIFEST"
}

# --- identity, system, hardware ------------------------------------------------------
run whoami whoami
run id id
run id_root 'id root'
run hostname hostname
run uname_a 'uname -a'
run uname_r 'uname -r'
run uname_m 'uname -m'
run uname_s 'uname -s'
run uname_v 'uname -v'
run uname_o 'uname -o'
run uname_p 'uname -p'
run uname_i 'uname -i'
run uptime uptime
run uptime_p 'uptime -p'
run uptime_s 'uptime -s'
run w w
run who who
run last 'last -n 5'
run free 'free'
run free_m 'free -m'
run free_h 'free -h'
run df 'df'
run df_h 'df -h'
run nproc nproc
run lscpu lscpu
run ps_aux 'ps aux'
run ps_ef 'ps -ef'
run ps 'ps'
run date date
run date_R 'date -R'
run ip_a 'ip a'
run ip_r 'ip r'
run ip_link 'ip link'
run ifconfig ifconfig
run ss 'ss -tulpn'
run netstat 'netstat -tulpn'
run crontab 'crontab -l'
run services 'systemctl list-units --type=service --no-pager'
run env env
run lsb_release 'lsb_release -a'
run detect_virt systemd-detect-virt
run lsmod lsmod
run lsblk lsblk
run hostnamectl hostnamectl
run sudo_l 'sudo -n -l'
run ssh_V 'ssh -V'
run busybox busybox
run busybox_help 'busybox --help'
run top 'top -bn1 | head -n 5'
run mount mount
run history 'HISTFILE=/dev/null; history'
for dir in / /root /home /tmp /etc /var /var/www /usr/bin; do
  run "ls_la_$(echo "$dir" | tr '/' '_')" "ls -la $dir"
done
run which 'which wget curl python3 perl gcc make nc sudo apt'

# --- error texts (docs/SPEC.md §5.2 "Hata mesajı şablonları") ------------------------------
run err_ls_missing 'ls /nope'
run err_cat_missing 'cat /nope'
run err_cd_missing 'cd /nope'
run err_cat_shadow 'cat /etc/shadow'
run err_mkdir_exists 'mkdir /tmp'
run err_rm_missing 'rm /nope'
run err_not_found 'nope'
run ls_version 'ls --version'
run sudo_version 'sudo --version'

# --- files ------------------------------------------------------------------------------
for f in /etc/passwd /etc/group /etc/os-release /etc/hosts /etc/hostname /etc/crontab \
         /etc/issue /etc/issue.net /etc/lsb-release /etc/motd /etc/timezone /etc/resolv.conf \
         /etc/fstab /etc/shells /etc/debian_version /etc/legal \
         /proc/cpuinfo /proc/meminfo /proc/version /proc/uptime /proc/loadavg /proc/mounts \
         /proc/partitions /proc/modules /etc/ssh/sshd_config /etc/nginx/nginx.conf \
         /etc/skel/.bashrc /etc/skel/.profile /etc/bash.bashrc /etc/profile \
         /etc/machine-id /proc/sys/kernel/random/boot_id; do
  [ -r "$f" ] || continue
  mkdir -p "$OUT/files$(dirname "$f")"
  head -c 262144 "$f" > "$OUT/files$f" 2>/dev/null
done
for d in /etc/update-motd.d; do
  [ -d "$d" ] && ls -la "$d" > "$OUT/cmd/ls_update_motd.out"
done
run-parts --lsbsysinit /etc/update-motd.d > "$OUT/cmd/motd_dynamic.out" 2>/dev/null

tar -czf /tmp/ref-collect.tar.gz -C /tmp ref-collect
echo "wrote /tmp/ref-collect.tar.gz ($(wc -l < "$MANIFEST") commands)"
