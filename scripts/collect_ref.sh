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

# Error texts of the programs mirage implements. Everything runs on a scratch file
# in the scratch directory; kill/pkill/killall use signal 0 (no signal is sent, only
# the permission check runs), so no process on ref is touched.
SCRATCH="$OUT/scratch"
mkdir -p "$SCRATCH" && : > "$SCRATCH/f"
run err_b64_garbage "printf '!!!' | base64 -d"
run err_b64_nopad "printf 'aGVsbG8' | base64 -d"
run err_b64_partial "printf 'aGVsbG8=\n!!\n' | base64 -d"
run err_b64_ignore "printf 'aGk=!' | base64 -d -i"
run err_b64_missing 'base64 /nope'
run err_b64_wrap 'base64 -w x /etc/hostname'
run err_b64_option 'base64 --nope'
run err_b64_extra 'base64 /etc/hostname /etc/hostname'
run err_chmod_none 'chmod'
run err_chmod_mode_only 'chmod 755'
run err_chmod_bad_octal "chmod 999 $SCRATCH/f"
run err_chmod_bad_symbolic "chmod u+q $SCRATCH/f"
run err_chmod_missing 'chmod 755 /nope'
run err_chmod_eperm 'chmod 644 /etc/passwd'
run err_chmod_enotdir 'chmod 755 /etc/passwd/x'
run err_chmod_option "chmod --nope 755 $SCRATCH/f"
run err_chmod_mixed "chmod 600 $SCRATCH/f /nope"
run err_chmod_verbose "chmod -v 640 $SCRATCH/f"
run err_chmod_changes "chmod -c 640 $SCRATCH/f; chmod -c 600 $SCRATCH/f"
run err_chmod_recursive_missing 'chmod -R 755 /nope'
run err_sleep_none 'sleep'
run err_sleep_word 'sleep x'
run err_sleep_suffix 'sleep 1x'
run err_sleep_negative 'sleep -1'
run sleep_fraction 'sleep 0.2 0.1s; echo $?'
run sleep_inf 'timeout 1 sleep inf; echo $?'
run err_kill_eperm 'kill -0 1'
run err_kill_none 'kill -0 999999'
run err_kill_word 'kill -0 abc'
run err_pkill_eperm 'pkill -0 cron'
run err_pkill_exact 'pkill -0 -x cron'
run err_pkill_nomatch 'pkill -0 nope'
run err_pkill_usage 'pkill'
run err_killall_eperm 'killall -0 cron'
run err_killall_quiet 'killall -0 -q cron'
run err_killall_nomatch 'killall -0 nope'
run err_killall_usage 'killall'
run err_kill_cmd_eperm '/usr/bin/kill -0 1'
i=0
for mode in 8 77777 z+x u+ + a 'u=rwx,g+q' 0 = 'u=r,' ug '' -x 1x 'u+x,' ',u+x' 'o-w' '+t' 'g+s' 'u=g' '0755' '=r' 'a-rwx'; do
  i=$((i + 1))
  run "err_chmod_mode_$i" "chmod -- '$mode' $SCRATCH/f; echo \$?; stat -c %a $SCRATCH/f; chmod 600 $SCRATCH/f"
done
run err_b64_short 'base64 -z'
run err_b64_wrap_negative 'base64 -w -1 /etc/hostname'
run b64_wrap_zero 'base64 -w 0 /etc/hostname; echo; base64 -w 4 /etc/hostname'
run err_b64_decode_trailing "printf 'aGk=\n\n' | base64 -d; echo \$?"
run err_sleep_two 'sleep x y'
run err_sleep_option 'sleep --nope'
run err_sleep_mixed 'sleep 0 x'
run err_sleep_empty "sleep ''"
run sleep_exp 'timeout 1 sleep 1e1; echo $?; sleep 0x1; echo $?'
run err_kill_badsig 'kill -SIGFOO 1'
run err_kill_badnum 'kill -99 1'
run err_kill_s 'kill -s 0 1; kill -s KILL 999999; kill -n 0 999999'
run err_kill_nopid 'kill -9'
run kill_l 'kill -l 9; kill -l KILL; kill -l'
run kill_self 'kill -0 $$; echo $?'
run err_pkill_badsig 'pkill -FOO cron'
run err_pkill_signal 'pkill --signal 0 cron; pkill -SIGTERM -x nope; echo $?'
run err_killall_badsig 'killall -FOO cron'
run err_killall_s 'killall -s 0 cron; killall -0 cron nope'

# Login files of a new user (/etc/skel) and of root (Ubuntu's base-files copies).
run ls_la_skel 'ls -la /etc/skel'
run ls_la_home 'ls -la ~'
run stat_dotfiles 'stat -c "%n|%s|%a|%U|%G|%y" /etc/skel/.bashrc /etc/skel/.profile /etc/skel/.bash_logout /usr/share/base-files/dot.bashrc /usr/share/base-files/dot.profile ~/.bashrc ~/.profile ~/.bash_logout'

# Web stack (nginx, MySQL, PHP-FPM), if installed: versions, configs, layout.
if command -v nginx > /dev/null || [ -x /usr/sbin/nginx ]; then
  run nginx_v '/usr/sbin/nginx -v'
  run nginx_V '/usr/sbin/nginx -V'
  run ls_la_nginx 'ls -la /etc/nginx /etc/nginx/sites-available /etc/nginx/sites-enabled /etc/nginx/conf.d /etc/nginx/snippets'
  run ls_la_www 'ls -la /var/www /var/www/html'
  run nginx_status 'systemctl status nginx --no-pager'
fi
if [ -x /usr/sbin/mysqld ]; then
  run mysqld_version '/usr/sbin/mysqld --version'
  run mysql_version 'mysql --version'
  run ls_la_mysql 'ls -la /etc/mysql /etc/mysql/conf.d /etc/mysql/mysql.conf.d /var/lib/mysql'
  run mysql_status 'systemctl status mysql --no-pager'
  run mysql_client_noauth 'mysql -u root -e "select 1"'
fi
for php_fpm in /usr/sbin/php-fpm*; do
  [ -x "$php_fpm" ] || continue
  run php_v 'php -v'
  run php_fpm_v "$php_fpm -v"
  run php_m 'php -m'
  run ls_la_php 'ls -la /etc/php /etc/php/*/fpm /etc/php/*/fpm/pool.d /etc/php/*/cli /run/php'
  run php_fpm_status 'systemctl status "php*-fpm" --no-pager'
  break
done
run stat_web_bins 'stat -c "%n|%s|%a|%U|%G|%y" /usr/sbin/nginx /usr/sbin/mysqld /usr/bin/mysql /usr/sbin/php-fpm* /usr/bin/php* /etc/alternatives/php 2>/dev/null; readlink -f /usr/bin/php'
run dpkg_web "dpkg-query -W -f='\${Package} \${Version}\n' 'nginx*' 'mysql-*' 'php*' 'libapache2*' 2>/dev/null"
run getent_web 'getent passwd www-data mysql; getent group www-data mysql'
run systemctl_running 'systemctl list-units --type=service --state=running --no-pager'

# Shell builtins (test, [, umask) and util-linux kill: texts of bash -c and of the shell.
# bash -c CASE: stdout+stderr and $? of each case, one block per case.
probe() {
  local name=$1 case
  shift
  for case in "$@"; do
    printf '$ %s\n' "$case"
    bash -c "$case" 2>&1 < /dev/null
    printf 'st=%s\n' "$?"
  done > "$OUT/cmd/$name.out"
  printf '%s\t%s\t%s\n' "$name" 0 "probe ($#)" >> "$MANIFEST"
}
probe test_errors '[ 1' '[ -f' '[ 1 -eq a ]' '[ a = ]' '[ a b c ]' '[ -q a ]' '[ ( ]' \
  'test 1 -lt' 'test a -nt' '[ 1 2 ]' '[ ! ]' '[ -n ]' 'test' '[ ]' '[ a -a ]' \
  '[ 99999999999999999999 -gt 1 ]' '[ 1 -eq 1' 'test 1 ]' '[ a -o ]' '[ ! -f ]' '[[ 1' \
  '[ "" ]' '[ a ]' '[ -1 -lt 2 ]' '[ " 3 " -eq 3 ]' '[ 3x -eq 3 ]' '[ 0x10 -eq 16 ]' 'test --help' '[ --help ]' '[ --version ]'
probe test_files '[ -e /etc ]' '[ -d /etc/passwd ]' '[ -f /etc/passwd ]' '[ -r /etc/shadow ]' \
  '[ -w /etc/passwd ]' '[ -x /usr/bin/ls ]' '[ -s /etc/hostname ]' '[ -L /bin ]' '[ -h /bin ]' \
  '[ -u /usr/bin/sudo ]' '[ -k /tmp ]' '[ -O /tmp ]' '[ -G ~ ]' '[ -O ~ ]' '[ /etc -ef /etc/ ]' \
  '[ /etc/passwd -nt /etc/hostname ]' '[ abc \< abd ]' '[ 1 -eq 01 ]' '[ -z "" ]' '[ a == a ]' \
  '[ -v PATH ]' '[ -o emacs ]' '[ -t 0 ]' '[ -p /nope ]' '[ -S /run/systemd/notify ]' '[ -c /dev/null ]' \
  '[ -b /dev/sda ]' '[ -x /root ]' '[ -r /root/.bashrc ]' '[ ! -e /nope ] && echo ok' \
  '[ a = a -a b = c ]' '[ \( a = a \) -o b = c ]' 'test -d /tmp && echo dir'
run umask_probe 'umask; umask -S; umask -p; (umask 077; umask; umask -S); (umask u=rwx,g=rx,o=; umask); umask 999; echo $?; umask -x; echo $?; umask a+q; echo $?; umask 1 2; echo $?; touch '"$SCRATCH"'/u; mkdir '"$SCRATCH"'/ud; stat -c "%a %n" '"$SCRATCH"'/u '"$SCRATCH"'/ud'
run umask_login 'grep -n "umask\|USERGROUPS_ENAB\|UMASK" /etc/login.defs /etc/pam.d/common-session /etc/profile 2>/dev/null'
run kill_bin 'stat -c "%n|%s|%a|%U|%G|%y" /usr/bin/kill; ls -l /usr/bin/kill; readlink -f /usr/bin/kill; /usr/bin/kill -V; /usr/bin/kill; echo "st=$?"; /usr/bin/kill -l | head -3; /usr/bin/kill -L | head -3; /usr/bin/kill -0 999999; echo "st=$?"; /usr/bin/kill -0 abc; echo "st=$?"; /usr/bin/kill -FOO 1; echo "st=$?"; /usr/bin/kill --nope; echo "st=$?"'
run kill_help '/usr/bin/kill --help'
run type_builtins 'type test [ umask kill; type -a kill test'

# systemd states for derived systemctl/ss output (read-only: inactive/failed units of ref).
run systemctl_states 'systemctl status apt-daily.service --no-pager; echo "st=$?"; systemctl status nope.service --no-pager; echo "st=$?"; systemctl is-active nginx mysql php8.5-fpm nope; echo "st=$?"; systemctl is-enabled nginx; systemctl is-failed nginx; echo "st=$?"; systemctl --failed --no-pager; systemctl list-units --type=service --all --no-pager | head -5'
run systemctl_status_all 'for u in nginx mysql php8.5-fpm ssh cron; do systemctl status $u --no-pager -n 0; echo "st=$?"; done'
run systemctl_show_web 'systemctl show nginx mysql php8.5-fpm -p Id,Restart,KillMode,KillSignal,SuccessExitStatus,Type,MainPID,ExecMainStartTimestamp,FragmentPath,UnitFileState,UnitFilePreset,Description'
run ss_variants 'ss -tulpn; ss -tlnp; ss -lnt; ss -ltn4; ss -s; ss -antp | head; netstat -tlnp; netstat -antp | head'
run ls_la_www 'ls -la /var/www/html /run/php /run/mysqld /var/log/nginx /var/log/mysql 2>&1'

# --- M3a: installed programs, state-derived command forms, LLM few-shot candidates ------
# every program in /usr/bin and /usr/sbin: name|size|mode|owner|group|mtime(epoch)|type|link
run programs_stat 'cd /usr/bin && stat -c "/usr/bin/%n|%s|%a|%U|%G|%Y|%F|%N" * ; cd /usr/sbin && stat -c "/usr/sbin/%n|%s|%a|%U|%G|%Y|%F|%N" *'
run alternatives_stat 'cd /etc/alternatives && stat -c "/etc/alternatives/%n|%s|%a|%U|%G|%Y|%F|%N" *'
run coreutils_stat 'cd /usr/lib/cargo/bin/coreutils && stat -c "%n|%s|%a|%h|%Y" *'
# which package owns each program (merged /usr: dpkg may list /bin/x or /usr/bin/x)
run programs_dpkg "grep -H -E '^/(usr/)?s?bin/[^/]+\$' /var/lib/dpkg/info/*.list | sed -e 's|^/var/lib/dpkg/info/||' -e 's|\\.list:| |'"
run ss_forms 'for f in -tln -tlnp -lntp -ltn -lnt -tl -t -ta -tan -ant -antp -an -a -ln -l -uln -ulnp -un -tunl -tunlp -tulpn -s -tln4 -tln6 -tlnH -x -xl "" -e -tlne; do echo "### ss $f"; ss $f 2>&1 | head -n 60; echo "st=$?"; done'
run ps_forms 'for f in "auxf" "axjf" "-ef --forest" "-eo pid,user,comm" "-eo pid,ppid,cmd,%mem,%cpu --sort=-%mem" "aux --sort=-%mem" "aux --sort=-%cpu" "-o pid,comm" "-p 1" "-u root" "-C nginx" "-fp 1"; do echo "### ps $f"; ps $f 2>&1 | head -n 40; echo "st=$?"; done'
# Read-only: no state-changing forms (stop/restart), even though they would fail unprivileged.
run systemctl_forms 'for f in "" "status" "list-units" "list-units --all" "list-unit-files --type=service" "list-timers" "is-enabled nginx ssh cron mysql" "is-active ssh" "status ssh" "status cron" "status ssh -n 5" "status systemd-journald" "status chrony" "cat nginx" "show nginx -p ActiveState" "--version" "list-sockets" "--type=service --state=failed"; do echo "### systemctl $f"; systemctl $f --no-pager 2>&1 | head -n 40; echo "st=$?"; done'
run service_forms 'service --status-all 2>&1; echo "st=$?"; service nginx status --no-pager 2>&1 | head -n 20; echo "st=$?"'
run top_forms 'top -bn1 | head -n 30; echo "st=$?"; top -bn1 -o %MEM | head -n 12'
run fewshot 'for c in "journalctl -n 10 --no-pager" "journalctl -u ssh -n 5 --no-pager" "apt list --installed 2>/dev/null | head -n 15" "dpkg -l | head -n 12" "ls -la /var/backups" "ls -la /var/log" "tail -n 5 /var/log/syslog" "dmesg | head -n 5" "last -n 5" "uptime" "lsof -i" "lspci" "mount | head -n 5" "dpkg -l nginx" "apt-cache policy nginx" "openssl version" "git --version" "crontab -l -u root"; do echo "### $c"; bash -c "$c" 2>&1 | head -n 30; echo "st=$?"; done'

# --- files ------------------------------------------------------------------------------
for f in /etc/passwd /etc/group /etc/os-release /etc/hosts /etc/hostname /etc/crontab \
         /etc/issue /etc/issue.net /etc/lsb-release /etc/motd /etc/timezone /etc/resolv.conf \
         /etc/fstab /etc/shells /etc/debian_version /etc/legal \
         /proc/cpuinfo /proc/meminfo /proc/version /proc/uptime /proc/loadavg /proc/mounts \
         /proc/partitions /proc/modules /etc/ssh/sshd_config /etc/nginx/nginx.conf \
         /etc/skel/.bashrc /etc/skel/.profile /etc/skel/.bash_logout /etc/bash.bashrc /etc/profile \
         /usr/share/base-files/dot.bashrc /usr/share/base-files/dot.profile \
         "$HOME/.bashrc" "$HOME/.profile" "$HOME/.bash_logout" \
         /etc/nginx/sites-available/default /etc/nginx/snippets/fastcgi-php.conf \
         /etc/nginx/fastcgi_params /etc/nginx/mime.types \
         /etc/mysql/my.cnf /etc/mysql/mysql.cnf /etc/mysql/conf.d/mysql.cnf \
         /etc/mysql/conf.d/mysqldump.cnf /etc/mysql/mysql.conf.d/mysqld.cnf \
         /etc/php/*/fpm/php-fpm.conf /etc/php/*/fpm/pool.d/www.conf \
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
