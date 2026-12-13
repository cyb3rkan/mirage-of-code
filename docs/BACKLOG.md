# Bekleyen işler (backlog)

Faz 1 dikey dilimi önce biter: **M3b** (LLM istemcisi, prompt, guardrail'ler) → **M4** (sınıflandırıcı +
`mirage report`). Buradaki gerçekçilik işleri ondan sonra, `pending` / `unmodelled` log'larının gösterdiği
**gerçek saldırgan verisine** göre önceliklendirilir (Erkan'ın kararı, 2026-12-13).

**Kural:** M4'e kadar her milestone'un kapsamı dar tutulur. Kapsam dışına taşan bir fikir uygulanmadan önce
buraya yazılır. Ölçülen farkların ayrıntısı: `docs/fingerprint.md`.

## Durumdan türetilen programlar (handler)
Bugün `pending`; M3b'de SPEC 5.3.4'e göre durum anlık görüntüsü + çelişki filtresiyle LLM'e, yapılamıyorsa
`unmodelled`. Ref çıktıları hazır: `data/raw/ref4/ref-collect/cmd/*_forms.out`, `data/raw/ref4root/ref-root/`.
- `systemctl`: argümansız, `status` (genel), `status cron`/`ssh` günlük satırları, `list-units --all`,
  `list-unit-files`, `is-enabled`, `list-timers`, `list-sockets`, `--state=failed`, `start`/`stop`/`restart`.
- `service`: `--status-all`, `service X status`.
- `ps`: `auxf`, `axjf`, `-ef --forest`, `-eo …`, `--sort`.
- `top -bn1` (ve `-o %MEM`).

## Soket modeli (`ss`)
- Oturum açan kullanıcının `systemd --user` soketleri (`/run/user/<uid>/…`) `ss -x`'te yok; gerçek bir root
  girişi `/run/user/0/…` açar.
- `ss -s` `Total`: `ss -an` satır sayısı − 26 (ref'te bir kez ölçülen fark; ref'te an'a göre değişir).
- Saf IPv6 istemci: persona'nın IPv6 adresi yok, ESTAB satırının yerel adresi kurgusal.
- nl soket sırası ref'te hash'e göre değişir; mirage'da sabit.
- Filtre ifadeleri (`state established`, `dst …`, `sport = :22`), `-e -o -i -m -K -A -f`.
- `sockets.tsv`'deki `:22` ile `persona.system.ssh_port` arasında yükleyici çapraz kontrolü yok.

## Sanal dosya sistemi
- `/proc` ve `/sys` ince: `find /proc -maxdepth 1` PID göstermez, `/sys` boş.
- `/var/cache`, `/var/backups`, `/var/lib/mysql` boş; `/root`'ta `.ssh`, `.cache` yok.
- `/usr/lib/modules/<sürüm>/` ve `/boot/grub/` içleri boş (yalnızca dizinler ref'ten).
- `find`: dizin sırası VFS'in sıralı düzeni (gerçek ext4 hash sırası); `-ls` inode'u sabit sahte.

## VFS programları
- `cp`, `mv` (GNU ikizleri `gnucp`/`gnumv`) handler'sız → `unmodelled`.
- `chmod -R`, `--reference` → `unmodelled`.
- `sort -o` yazma hatası, `cut -f1 /dev/stdin`, `sort /dev/urandom` gerçek davranışı vermez.
- `tr '[c*08]'` geçersiz tekrar sayısının uutils metni ölçülmedi (`unmodelled`).

## Süreçler ve servisler
- Ölen nginx worker'ı yeniden doğmaz; systemd `Restart=` modellenmiyor.
- Arka plan işi `cmd &`: `[1]+  Done …` satırı yok.

## Diğer `pending` biçimler
- Normal kullanıcıyla PTY'de `sudo` şifre istemi.
- `hostname YENI` (root).
