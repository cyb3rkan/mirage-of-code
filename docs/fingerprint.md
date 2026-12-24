# SSH parmak izi: ref-ubuntu ↔ mirage

> M1 kabul kriteri (SPEC §5.1, §9): honeypot'un SSH parmak izi ref-ubuntu ile **neredeyse aynı**,
> farklar burada belgelenmiş olmalı. Ölçüm tarihi: 2026-12-10.

## Nasıl ölçüldü

| Ölçüm | Yöntem | Ham veri |
|---|---|---|
| Banner + KEXINIT | Tek TCP bağlantısı; banner okunur, istemci banner'ı gönderilir, sunucunun şifresiz KEXINIT paketi ayrıştırılır (anahtar değişimi yapılmaz) | `data/raw/ref-ssh-kexinit.json` (git dışı) |
| Auth yöntemleri, başarısız şifre gecikmesi, MaxAuthTries | paramiko, tek bağlantı, var olmayan kullanıcı + bilerek yanlış şifreler | `data/raw/ref-ssh-auth-probe.json` (git dışı) |
| RSA host key boyutu | `asyncssh.get_server_host_key` | — |

ref-ubuntu kısa sürede çok bağlantıya kesintili yanıt veriyor (OpenSSH `MaxStartups`/`PerSourcePenalties`, bkz.
fark 3); ölçümler bu yüzden tek bağlantıyla yapıldı.

Otomatik karşılaştırma: `tests/test_ssh_server.py::test_banner_and_kexinit_match_persona`.
Elle karşılaştırma (Kali, `ssh-audit` kurulu olmalı):

```bash
ssh-audit 10.40.40.10          > ref.txt
ssh-audit -p 2222 127.0.0.1    > mirage.txt
diff ref.txt mirage.txt
nmap -p 2222 --script ssh2-enum-algos,ssh-hostkey,ssh-auth-methods 127.0.0.1
```

## K1 sonucu (ssh-audit 3.3.0 + nmap, Kali, 2026-12-10)

Ham çıktılar: `data/raw/ssh-audit-ref.txt`, `data/raw/ssh-audit-mirage.txt` (git dışı).
`ssh-audit -n 10.40.40.10` ile `ssh-audit -n -p 2222 127.0.0.1` çıktılarının `diff`'i:

| Bölüm | Sonuç |
|---|---|
| `# general` (banner, software `OpenSSH 10.2p1`, compatibility `OpenSSH 9.9+, Dropbear SSH 2020.79+`, compression) | **birebir aynı** |
| `# key exchange algorithms` | sntrup761 (2 satır) eksik — fark 1, yalnızca Windows; geri kalanı aynı sırada, aynı uyarılarla |
| `# host-key algorithms` | aynı (RSA `3072-bit` dahil) |
| `# encryption algorithms` | aynı |
| `# message authentication code algorithms` | umac (4 satır) eksik — fark 2, yalnızca Windows |
| `# fingerprints` | farklı — beklenen: host key'ler kurulum başına üretilir (ref'in anahtarları asla kopyalanmaz) |
| `# additional info` | **fark 3:** mirage için ssh-audit "Potentially insufficient connection throttling detected (DHEat, CVE-2002-20001): 38 connections in 0.053 s" der; ref için demez |
| Sütun genişliği | yalnızca en uzun algoritma adı (sntrup761@openssh.com) eksik olduğu için; içerik farkı değil |

nmap `ssh2-enum-algos`, `ssh-auth-methods`: aşağıdaki tabloyla aynı.
**Linux'ta (liboqs + libnettle ile) fark 1 ve 2 kapanır** (CI testi). Fark 3 `MaxStartups` ile kapandı (aşağıda).

### Fark 3 — bağlantı hızı sınırı yok
ref'te OpenSSH 10.2'nin varsayılan `PerSourcePenalties` (`noauth`, `authfail` cezaları) ve `MaxStartups 10:30:100`
çalışır: kimlik doğrulamadan kapanan çok sayıda bağlantı açan kaynak bir süre bağlantı alamaz. Önceki ölçümlerde
ref'in "kesintili filtrelenmesi" de bu. mirage'da yalnızca global `max_connections` var. ssh-audit bu farkı tek
satırla gösteriyor. Taklit etmek kolay ama bedeli var: aynı ceza tarama/brute-force yapan botları da birkaç
denemeden sonra keser → toplanan veri azalır. **Karar Erkan'da** (seçenekler: yalnızca `MaxStartups` benzeri
eşzamanlı-doğrulanmamış sınır; tam `PerSourcePenalties` taklidi; olduğu gibi bırakmak).

**Karar (2026-12-11):** cezasız `MaxStartups 10:30:100` (persona `sshd_config`); `PerSourcePenalties` Faz 2'de
varsayılanı kapalı config seçeneği.

**Ölçüm (2026-12-11, Kali → ref, 130 ardışık bağlantı, doğrulananlar açık tutuldu):** ilk 14 bağlantı banner aldı
(10'dan sonraki kabuller olasılıksal), sonra kabul oranı düştü; 130 denemede 66 banner / 64 düşürme. Düşürülen
bağlantı banner yerine tam olarak `Not allowed at this time\r\n` alıp **FIN** ile kapanıyor (OpenSSH ≥ 8.5
`drop_connection()`; eski `Exceeded MaxStartups` metni değil), yanıt < 1 ms. Ceza izine (tüm bağlantıların
reddi) rastlanmadı. mirage aynı formülü (`p = (100-rate)·(s-start)/(full-start) + rate`) ve aynı baytları uygular;
düşürme kararı banner'dan önce verilir (test: `test_max_startups_drops_like_openssh`).

## Etkileşimli PTY oturumu (ref-ubuntu bash 5.3.9 ↔ mirage)

Aynı tuş dizisi (`echo hi`, iki satırlık bracketed paste, `ec` + 2×Tab, ^U, `sleep 5`+^C, backspace, `exit`)
`script` ile iki tarafa gönderildi; ham baytlar `data/raw/{ref,mirage}-pty-session.raw` (git dışı).

| Davranış | ref-ubuntu baytları | mirage | Durum |
|---|---|---|---|
| Prompt öncesi bracketed paste açma | `ESC[?2004h` | aynı | ✅ (M1 varsayımı doğrulandı) |
| Enter sonrası | satır + `\r\n` + `ESC[?2004l\r` | aynı | ✅ |
| Bracketed paste gösterimi | her satır ters video: `ESC[7m…ESC[27m`, satır arası `\r\n\r` | aynı | ✅ (düzeltildi) |
| Paste sonrası Enter | `ESC[A`×(satır−1) + `\r` + prompt + düz metin + `\r\n` | aynı | ✅ (düzeltildi) |
| Backspace | `\b ESC[K` | aynı (önce `\b \b` idi) | ✅ (düzeltildi) |
| Ctrl+U / Ctrl+W | `\b`×n + `ESC[K` | aynı | ✅ (düzeltildi) |
| Ctrl+C | `^C ESC[?2004l\r ESC[?2004h ESC[?2004l\r \r\n` | aynı | ✅ (düzeltildi) |
| Aynı pakette ^C'den önceki tuşlar | tty ISIG flush: hiç görünmez | aynı | ✅ (düzeltildi) |
| `exit` | `ESC[?2004l\r` + `logout\r\n` | aynı | ✅ |
| Tab | 1.: BEL; 2.: `\r\n` + aday listesi + prompt + satır | her Tab BEL | M2b (komut listesi) |
| OSC 3008 (systemd `80-systemd-osc-context.sh`) | her prompt/komutta `ESC]3008;start=…;machineid=…;bootid=…` | yok | M2a (prompt), değerler persona'dan |
| Pencere başlığı | `ESC]0;user@host: ~BEL` (`TERM=xterm*`) | yok | M2a (prompt) |
| Renkli prompt | normal kullanıcıda `*-256color` ile renkli; **root'ta yalnızca `xterm-color`** (`/usr/share/base-files/dot.bashrc`) | düz | M2a (root düz kalır) |
| MOTD + `Last login` | Ubuntu landscape-sysinfo, ESM, güncellemeler, `Last login: … from …` | persona olgularından hesaplanır (sütun kuralı aynı); `Last login` yalnız PTY'de | ✅ (M2b) |

Not: ref'in OSC 3008 dizileri gerçek `machine-id` ve `boot_id` içerir; bunlar yalnızca `data/raw/`'da kalır,
persona'ya **kurgusal** değerler yazılır.

## Sonuç (Windows, AsyncSSH 2.24.2)

| Alan | ref-ubuntu | mirage | Durum |
|---|---|---|---|
| Banner | `SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8` + CRLF | aynı | ✅ |
| KEX | 8 algoritma + `ext-info-s`, `kex-strict-s-v00@openssh.com` | `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com` **yok**; geri kalan sıra aynı | ⚠️ fark 1 |
| Host key algoritmaları | `rsa-sha2-512, rsa-sha2-256, ecdsa-sha2-nistp256, ssh-ed25519` | aynı (sıra dahil) | ✅ (düzeltme gerekti, aşağıda) |
| Host key tipleri | RSA 3072, ECDSA P-256, Ed25519 | aynı tipler; kurulum başına üretilir | ✅ |
| Şifreleme | 6 algoritma | aynı | ✅ |
| MAC | 10 algoritma | `umac-64-etm`, `umac-128-etm`, `umac-64`, `umac-128` **yok**; geri kalan sıra aynı | ⚠️ fark 2 |
| Sıkıştırma | `none, zlib@openssh.com` | aynı | ✅ |
| Auth yöntemleri | `publickey,password` | aynı (keyboard-interactive kapatıldı) | ✅ |
| Başarısız şifre | ~3.11 s gecikme | config: 3.1 s ± 0.05 | ✅ |
| MaxAuthTries | 6. başarısız denemede ~1.56 s sonra `Disconnect (code 2): Too many authentication failures` | aynı (config) | ✅ |

### Linux (üretim) — fark yok olmalı
CI'daki `ubuntu-latest` job'u libnettle'ı (`nettle-dev`) kurar ve liboqs 0.17.0'ı sabit bir commit'ten derler
(Ubuntu liboqs'u paketlemiyor). `tests/test_ssh_server.py::test_linux_offers_exact_persona_algorithms`
Linux'ta hiçbir algoritmanın düşürülmediğini ve KEX/MAC listelerinin persona ile **birebir** aynı olduğunu
doğrular; Windows'ta atlanır. Üretim sunucusunda da aynı iki kütüphane kurulmalıdır.

### Fark 1 — sntrup761 KEX yok (yalnızca Windows)
AsyncSSH `sntrup761x25519` için **liboqs**'u çalışma zamanında `ctypes` ile yükler. Windows'ta yok.
**Linux üretimde düzeltilebilir:** liboqs kurulursa algoritma desteklenir ve persona listesinden
otomatik olarak sunulur (kod değişikliği gerekmez). Doğrulama: başlangıç log'unda
"not supported by AsyncSSH" uyarısı kaybolur.

### Fark 2 — umac MAC'ler yok (yalnızca Windows)
AsyncSSH `umac-*` için **libnettle**'ı (`ctypes`) kullanır. Windows'ta yok. Ubuntu'da `libnettle8`
genelde kuruludur; Linux'ta bu fark büyük ihtimalle kendiliğinden kapanır.

Linux kurulum adımları: `docs/deploy.md`.

### Düzeltilen sızıntı — ssh.com host key algoritmaları
AsyncSSH, varsayılan olarak RSA host key için `ssh-rsa-sha224@ssh.com`, `ssh-rsa-sha256@ssh.com`,
`ssh-rsa-sha384@ssh.com`, `ssh-rsa-sha512@ssh.com` ve SHA-1 `ssh-rsa` da sunar; `rsa-sha2-256/512`
sırası da OpenSSH'ın tersidir. OpenSSH bunları asla sunmaz: `nmap ssh2-enum-algos` ile anında
fark edilen bir AsyncSSH izi. `signature_algs` parametresi bu listeyi filtrelemez.
Çözüm: `ssh/algorithms.py::restrict_host_keypairs` her anahtar çiftinin `host_key_algorithms`
listesini persona'daki listeyle ve sırayla sınırlar. Test bunu korur.

## Ölçülen hata metinleri (ref-ubuntu, 2026-12-12)

`scripts/collect_ref.sh` (hata metinleri bölümü) ref'te normal kullanıcıyla çalıştırıldı; ham çıktı
`data/raw/ref2/` (git dışı). Her şey geçici bir dosya üzerinde; `kill`/`pkill`/`killall` **sinyal 0** ile
(sinyal gönderilmez, yalnızca izin kontrolü yapılır), yani ref'te hiçbir süreç etkilenmedi.

| Komut | Ölçülen | Not |
|---|---|---|
| `base64` | `-d` geçersiz girdi `base64: error: invalid input` (kısmi çıktı yok); dolgusuz girdi kabul; `-i` çöpü atlar; `-w x` → `invalid wrap size: 'x'`; `-w 0` sonda satır sonu yok; bilinmeyen seçenek clap biçimi | uutils |
| `chmod` | 23 mod varyantı (`8`, `77777`, `z+x`, `u=g`, `+t`, `u=r,` …) birebir; eksik argüman clap biçimi, `chmod 755` → `missing operand`; ENOTDIR → `cannot stat attributes of`; EACCES/ENOENT → `cannot access`; geçersiz modda ilk hatada durur | uucore `mode.rs` mantığı |
| `sleep` | `invalid time interval 'x'` (her biri ayrı satır, tek `Try` satırı); `-1` clap hatası; `0x1`, `1e1`, `inf` geçerli | uutils |
| `kill` (bash) | `(1) - Operation not permitted`, `` `abc': not a pid or valid job spec``, `SIGFOO: invalid signal specification`, usage satırında `bash: line N:` öneki yok, `kill -l` tablosu | bash 5.3 |
| `pkill` | `killing pid N failed: Operation not permitted`; eşleşme yok → sessiz, 1; `-FOO` → `pidfile not valid` | procps |
| `killall` | `cron(939): Operation not permitted` + hiçbiri öldürülemediyse `cron: no process found`; `-q` yalnızca ikincisini gizler; `-FOO` → `FOO: unknown signal; killall -l lists signals.`; tam usage metni | psmisc |

### Varsayımlar (ölçülemeyen)
- **Sinyal etkisi:** `0, HUP, USR1, USR2, CHLD, CONT, STOP, TSTP, TTIN, TTOU, URG, WINCH` persona süreçlerini
  öldürmez (daemon'lar HUP/USR1/USR2'yi yakalar: nginx/mysqld reload/log); diğerleri öldürür. `STOP` ile
  durdurulmuş süreç (`T` durumu) modellenmez. `pid 1` ve çekirdek iş parçacıkları her sinyali yok sayar.
- **Kendi kabuğu:** etkileşimli bash `INT/QUIT/TERM`'ü yok sayar; `-1` dışındaki negatif PGID'ler için
  `No such process`. Ref'te kendi oturumunu öldürmek ölçülmedi (bağlantıyı koparır).
- **Sinyal adları** `pkill`/`killall`'da da büyük/küçük harf duyarsız kabul edilir.
- **sshd dinleyicisini öldürmek** (`kill -9 1236`, `killall sshd`) açık oturumları kapatmaz
  (`ssh.service`'te `KillMode=process`); ref'te ölçülmedi (bağlantıyı riske atar).
- `pgrep`/`pkill`/`killall` adayları: persona daemon'ları + saldırganın login kabuğu (`pkill -9 bash`
  oturumu bitirir). `-f` exec modunda kabuğu eşlemez (`bash -c TEK_KOMUT` kendini o komutla değiştirir).
- Uyku sırasında en fazla 4096 bayt tuş saklanır (Linux N_TTY tamponu); fazlası kaybolur.
- `/proc/loadavg`'deki süreç sayısı öldürülen süreçleri düşmez (küçük fark).
- **root'un dotfile'ları:** ref'te `/root` okunamadı (sudo şifre ister); içerik ve mtime `base-files`'ın
  `/usr/share/base-files/dot.bashrc` ve `dot.profile`'ından (Ubuntu kurulumda bunları `/root`'a kopyalar).
- **Başka kullanıcının sürecini gerçekten öldürmek** ölçülmedi; hata metni sinyal 0 ile ölçüldü, metin
  sinyalden bağımsızdır.

## Web yığını ve M2c (ref-ubuntu, 2026-12-12)

ref'e nginx 1.28.3, mysql-server 8.4.13 ve php8.5-fpm kuruldu; `scripts/collect_ref.sh` yeniden çalıştırıldı
(ham çıktı `data/raw/ref3/`, git dışı). Persona'nın web yığını (süreçler, ikili boyutları/zamanları,
`/etc/nginx`, `/etc/mysql`, `/etc/php/8.5` ağaçları, sürüm çıktıları) bu ölçümden.

| Konu | Ölçülen | mirage |
|---|---|---|
| `test` / `[` (bash 5.3) | `[: missing `]'`, `integer expected`, `unary/binary operator expected`, `` `)' expected, found ]``; `test -t abc` → hata (2); `[ 0x10 -eq 16 ]` hata | `engine/testcmd.py` (bash `test.c` mantığı, özyinelemesiz) |
| `/usr/bin/test`, `/usr/bin/[` | uutils bağlantısı: `test: invalid integer 'x'`, `[: missing ']'` | aynı sonuçlar; ölçülmeyen uutils hata metinleri `pending` |
| `umask` | kullanıcı `0002` (`pam_umask`, `USERGROUPS_ENAB yes`), root `0022`; `-S`, `-p`, sembolik mod, hata metinleri (mod sonunda bash NUL baytı basar) | aynı; yeni dosya/dizin/yönlendirme ve `chmod +w` umask'a uyar; alt kabuk ve `bash -c` geri yükler |
| `/usr/bin/kill` | procps-ng 4.0.4: usage, `-l` (`POLL`, `IO` değil), `-L` tablosu, `-V`, pid başına hata, `%1` → `'(null)'` + `'%1'` | aynı; builtin `kill` ile aynı süreç tablosu |
| `type -a kill` | builtin + `/usr/bin/kill` + `/bin/kill` | aynı (`test`, `[` için de) |
| Öldürülen servis (geçici kullanıcı birimiyle) | TERM → `○ … inactive (dead)`; KILL → `× … failed (Result: signal) since …`, `Duration:`, `Main PID: N (code=killed, signal=KILL)`, `Mem peak:`; listede `● … loaded failed failed`; `--failed` biçimi; günlükte `Main process exited, code=killed, status=9/KILL` + `Failed with result 'signal'.` | `systemctl status/is-active/is-failed/list-units/--failed` ve `ss -tulpn` süreç tablosundan türetilir |
| `systemctl status` (nginx, mysql, php8.5-fpm, ssh, cron) | `-n 0` ile gövde; açılış günlüğü yalnızca systemd'nin `Starting/Started` satırları (nginx, mysql, php-fpm) | gövde ref düzeninde (PID'ler persona'nınki); CGroup ağacı canlı süreçlerden |
| `--state=running` alt bilgisi | `N loaded units listed.` (`--all` ipucu yok) | düzeltildi (önceki persona dosyası ipucunu basıyordu) |

### Varsayımlar (M2c)
- **Kernel (M3 öncesi düzeltme):** persona 7.0.0-48'e çekildi; web yığını verisi (`data/raw/ref3`) bu
  çekirdekte toplandı. Zaman çizelgesi ref'in `dpkg.log`'u ve `/boot` listesinden ölçüldü:
  `linux-image-7.0.0-48-generic` 2026-12-12 13:28 UTC'de kuruldu, makine 13:30'da yeniden açıldı →
  `boot_time: 2026-12-12T13:30:00Z`; açılışa bağlı mtime'lar (`/dev`, `/run`, soketler, log dizinleri) aynı
  farkla (+1 gün 17 sa 45 dk) kaydırıldı. `/boot` (iki çekirdek, `.old` bağlantıları, `grub`) ve
  `/usr/lib/modules` (`-30` artığı dahil) ref'teki ad/boyut/izin/mtime ile eklendi; içerikleri boş
  (`/usr/lib/modules/<sürüm>/` alt ağacı modellenmedi).
- **Temiz çıkış:** nginx ve php-fpm `INT/QUIT/TERM`'de, mysqld `TERM`'de 0 ile çıkar → `Main PID: N
  (code=exited, status=0/SUCCESS)`, birim `inactive (dead)`. Diğer daemon'lar (cron, sshd …) için systemd
  kuralı: `HUP/INT/PIPE/TERM` temiz (`inactive`), diğer ölümcül sinyaller `failed`. sshd'nin TERM'de 255 ile
  çıkması gibi ayrıntılar modellenmedi.
- **Restart=** modellenmez (mysql ve php-fpm'de `on-failure`; gerçek sistemde KILL'den sonra yeniden başlar).
  getty'ler de yeniden doğmaz. Kullanıcı yalnızca tutarlılık istedi.
- Öldürülen birimin `Status:` ve `Tasks:` satırları düşer, `Memory:` → `Mem peak:` olur (probe biriminde ölçülen
  düzen); `Docs:`/`Process:` satırları kalır.
- `Tasks:` sınırı ref'in 1812'sinden persona'nın RAM'ine ölçeklendi (`9125`); `Memory`/`CPU` değerleri
  persona süreçlerinin `ps` değerleriyle uyumlu seçildi, `Invocation:` kimlikleri rastgele üretildi.
- Günlük satırları yalnızca root ve `adm` üyelerine görünür (ref'te `ubuntu` adm'de). sshd ve cron kendi
  satırlarını günlüğe yazdığından onların `status`'u yalnızca `-n 0` ile cevaplanır, aksi `pending`.
- Ölen nginx worker'ı yeniden doğmaz (gerçek nginx master yenisini başlatır); birim `active` kalır.
- (M3a'da kaldırıldı: `ss` artık soket modelinden; aşağıdaki "ss (M3a)" bölümü.)
- `debian.cnf` parolası, boş nginx/mysql log'ları ve `index.php` etkin varsayılan site kurgusal.

## ss (M3a; ref-ubuntu iproute2 6.19, 2026-12-13)

**Ölçüm:** `scripts/collect_ref.sh` (normal kullanıcı, `COLUMNS=80`) ve `scripts/collect_ref_root.sh` (root,
`COLUMNS` yok → kompakt) çıktıları. Düzen kodu iproute2'nin `misc/ss.c`'sinden (`render_calc_width`,
`render`) okundu; bir karalama aracı ref'in kendi root soket tablosunu mirage'ın `listing()`'ine verip ref
çıktılarıyla karşılaştırdı: root'un tüm `-p` biçimleri (`-tlnp -tulpn -lntp -antp -tunap -ulnp -xlp`) kompakt
ve 80 sütunda, normal kullanıcının 25 biçimi 80 sütunda **bayt bayt aynı**. Kalan farklar iki toplama
arasında yeniden başlayan kullanıcı oturumunun inode'ları (veri, düzen değil). Testler: `tests/test_sockets.py`.

| Davranış | ref | mirage |
|---|---|---|
| Sütun genişliği | terminal → `ws_col`; değilse `$COLUMNS` (export'lu); yoksa kompakt (her sütun en uzun içeriği kadar, son sütun dahil dolgulu) | aynı (`state.tty`/`width`, `env["COLUMNS"]`) |
| Boşluk dağıtımı | ekran genişliğinden kalan, sütun sayısına bölünür; artan en sağdan başlayarak | aynı |
| `-H` | başlık genişliğe sayılmaz; ama kuyruklar `%-6d` ile basılır (en az 6) | aynı |
| Netid / State sütunu | tek tablo seçiliyse Netid, tek durum biti varsa State yok (`-un`, `-uw`) | aynı |
| Varsayılan filtre | bağlı durumlar (LISTEN/UNCONN/TIME-WAIT/SYN-RECV hariç); udp/raw ESTAB; `-l` = LISTEN+UNCONN; raw icmp6 her filtrede | aynı |
| Sıra | nl, p_raw, unix, icmp6, udp, tcp; aile içinde v4 dinleyen, v4 bağlı, v6 | aynı; saldırganın bağlantısı tcp v4 dinleyenlerinden sonra |
| `-p` | root: `users:(("comm",pid=N,fd=N),...)`, pid azalan; normal kullanıcı: boş (kendi sshd-session'ı bile dumpable değil) | aynı; ölen süreç sahiplerden düşer, sahipsiz kalan soket kaybolur |
| Sayısal olmayan adlar | `/etc/services`, `/etc/protocols`; nl `rtnl:kernel`, `uevent:comm/pid`; p_raw `LLDP` | aynı; oturumun VFS'indeki dosyalardan (saldırgan değiştirirse değişir) |
| ss'in kendi soketi | `tcpdiag:ss/<pid>`, Recv-Q 4352 | aynı, pid süreç sayacından |
| `ss -s` | `Total` = `/proc/net/sockstat` "used" | `ss -an` satır sayısı − 26 (ref'te ölçülen fark) |
| `RTNETLINK answers: Invalid argument` | tablo seçilmeden (`-a`, `-l`, `ss`) stderr'de | aynı |
| unix inode / otomatik netlink portid | boot'a göre | honeypot süreci (boot) başına rastgele kaydırma; kurulumlar arası parmak izi olmasın |
| `-V` | `ss utility, iproute2-6.19.0` | aynı (persona `versions.ss`) |

**Varsayımlar ve farklar:**
- Persona'da yalnız persona süreçlerinin soketleri var (`import_sockets.py`): ref'in ikinci NIC'i (eth1),
  toplayıcının SSH oturumu ve **oturum açan kullanıcının `systemd --user` soketleri** (`/run/user/<uid>/…`,
  `ss -x`'te görünür) yok. Gerçek bir root girişi `/run/user/0/…` soketleri açar: bilinen fark
  (`docs/BACKLOG.md`).
- Filtre ifadeleri (`state established`, `dst …`, `sport = :22`), `-e -o -i -m -K -A -f`, `-s` ile liste
  birlikte → `pending`.
- nl soket sırası ref'te hash'e göre değişir (iki toplamada ss'in kendi soketi farklı yerde); mirage sabit.
- Saf IPv6 istemci (`2001:db8::7`): persona'nın IPv6 adresi yok, ESTAB satırının yerel adresi kurgusal
  kalır. `::ffff:a.b.c.d` IPv4 olarak gösterilir. Honeypot varsayılanı IPv4'te dinler.

## VFS programları ve sınırlar (M3a)

- `find`: bir girdi satırındaki toplam iş (ziyaret edilen düğüm × ifade uzunluğu) 25 000 ile sınırlı
  (`MAX_LINE_WORK`; persona ağacı ~2 200 düğüm, ~10 düz tarama); aşılınca yürüyüş çıktı kesilmiş gibi durur.
  128 argümandan uzun ifade `unmodelled`. Ölçüm: 200 başlangıç noktası + 60 test ~0,3 s (önce dakikalar).
- `tr [c*N]`: N, 131 072 ile kırpılır (yalnız set1 uzunluğu kadarı anlamlı); `08` gibi geçersiz sayı
  `unmodelled` (uutils metni ölçülmedi). `cut` aralıkları satır başına birleştirilir; `uniq -f` döngüyle.
- **Farklar:** `find` dizin sırası VFS'in sıralı düzeni (gerçek ext4 hash sırası); `-ls` inode'u sabit sahte;
  `/proc`, `/sys`, `/var/cache`, `/var/backups` ve `/root` VFS'te ince: `find /proc -maxdepth 1` PID
  göstermez (bilinen fark; `docs/BACKLOG.md`). `sort -o` yazma hatası, `cut -f1 /dev/stdin`,
  `sort /dev/urandom` gerçek davranışı vermez (`unmodelled` / boş).
- LLM politikası **kapalı başarısız** olur: paketi bilinmeyen yol, oturumun değiştirdiği dosya ve komut
  çalıştıran programlar (`strace`, `systemd-run`, `capsh`, `watch`...) asla LLM'e gitmez.

## Bilinen, henüz taklit edilmeyen davranışlar

| Davranış | ref-ubuntu | mirage | Plan |
|---|---|---|---|
| `PerSourcePenalties` | Kimlik doğrulamadan kapanan çok bağlantı açan kaynak geçici olarak reddedilir | yok (`MaxStartups` var) | Faz 2, varsayılanı kapalı config seçeneği |
| Kaynak adres başına açık bağlantı | varsayılan sınır yok (`PerSourceMaxStartups none`); 11. doğrulanmamış bağlantıdan sonra `MaxStartups` rastgele düşürür | 11. bağlantı her zaman düşer (doğrulanmış olanlar dahil), yanıt aynı: `Not allowed at this time` | Kasıtlı (M8a); `limits.max_connections_per_source` |
| LLM bütçesi/kuyruğu dolunca | program çalışır | komut boş çıktı verir, çıkış 0 | Kasıtlı (kaynak sınırı); olay `mirage.llm.blocked` |
| `direct-tcpip` (ssh -L / -D / -W) | `AllowTcpForwarding` varsayılan açık → gerçekten bağlanır | Persona `AllowTcpForwarding no` → OpenSSH'ın bu ayardaki yanıtı: `open failed: administratively prohibited: open failed` (serverloop.c). Asla bağlanmaz | Kasıtlı (güvenlik kuralı 3); persona hikâyesi: yönetici forwarding'i kapatmış |
| Agent / X11 forwarding istekleri | reddedilir/kabul edilir | reddedilir, **ama loglanamıyor** (AsyncSSH bu istekler için kanca sunmuyor) | Bilinen eksik |
| Geçersiz kullanıcı vs geçerli kullanıcı zamanlaması | OpenSSH sabit gecikmeye çalışır | tüm kullanıcılar aynı gecikme | — |
| Yorumlayıcı kodu (`python3 -c 'print(1)'`, `perl -e 'print 1'`) | kodu çalıştırır (`1`) | sessiz başarı, çıktı yok | Kasıtlı (güvenlik kuralı 1/8) |
| `sleep N`, `timeout` | gerçekten bekler; Ctrl+C `^C\r\n` basar, `$?`=130, satırın kalanı çalışmaz | gerçekten bekler (oturum süresiyle sınırlı, boşta sayılmaz); Ctrl+C aynı baytlar, aynı `$?`; uyku sırasında yazılan tuşlar tty gibi yankılanır ve prompt'tan sonra tekrar görünür (ref'teki gibi). Motor satırı komut komut çalıştırır (M2c): `sleep 5; cd /tmp` + Ctrl+C'de `cd` çalışmaz. **Kalan fark:** yönlendirmeli grup (`{ …; } >f`), boru hattı, `$(...)` ve `timeout` içinde komutlar önceden çalışır, bekleme sonra gelir: `{ sleep 9; kill -9 1251; } >/dev/null` + Ctrl+C'de nginx yine ölmüş olur (gösterilmeyen çıktı sonuca/log'a girmez) | ✅ (fark kabul edildi) |
| Arka plan işi `cmd &` | `[1] PID`, sonraki prompt'ta `[1]+  Done ...` | `[1] PID` var, `Done` satırı yok | Bilinen eksik |
| Normal kullanıcıyla PTY'de `sudo` | sudo-rs şifre sorar | `pending` (şifre istemi sonraki adım) | M2b+/M3 |
| `wget` / `curl` | gerçekten bağlanır | asla bağlanmaz: ad → DNS hatası, IP → `Connection refused` (ref metinleri); URL `cowrie.session.file_download` | Kasıtlı (güvenlik kuralı 3) |
| `for`/`if`/`while`, here-doc, `$((...))`, fonksiyon tanımı | çalışır | sözdizimi hatası + `mirage.syntax.unsupported` | Kasıtlı (kapsam), gerçek veriyle genişletilecek |
| Komut çalışırken yazılan tuşlar (type-ahead) | tty yankılar | komut anında bittiği için görünmez | Bilinen fark |
| `cat` / `bash` stdin'den okuma (PTY) | klavyeyi bekler | boş girdiyle hemen biter | Bilinen eksik |
| `ps` ağaç görünümü (`ps auxf`, `--forest`), `-o` biçimleri | çalışır | `pending` (M3'te LLM) | Bilinen eksik |
| `lscpu` PTY'de | terminal genişliğine göre sütunlar | her zaman düz (pipe) düzeni | Bilinen fark |
| `ss -tulpn` root ile | `Process` sütunu (`users:(("sshd",pid=…))`) | aynı (M3a soket modeli) | ✅ |
| `hostname YENI` root ile | adı değiştirir | `pending` | Bilinen eksik |
| `lsblk` | snap `loop` aygıtları da listelenir | yalnız `vda` (snap'siz kurulum hikâyesi) | Kasıtlı |
| `kill`/`pkill`/`killall` | süreç ölür, `ps`'te görünmez | ölümcül sinyalde persona süreci ve çocukları (systemd cgroup'u: nginx worker'ları) oturum boyunca ölü; `ps`, `pkill`, `killall`, `kill` görmez. Hata metinleri ref'ten (sinyal 0 ile güvenle ölçüldü). `kill -9 $$` / `kill -9 -1` oturumu `exit-signal` ile kapatır. `ss -tulpn` ve `systemctl` öldürülen servisi `inactive`/`failed` gösterir (M2c). **Fark:** systemd'nin `Restart=on-failure` ile yeniden başlatması yok; desen regex değil düz metin (ReDoS) | ✅ (farklar kabul edildi) |
| `/etc/skel` ve `~/.bashrc`, `~/.profile`, `~/.bash_logout` | var | ref'ten (skel = deploy'un dosyaları; root = base-files `dot.bashrc`/`dot.profile`); alias'lar testle eşitlenir | ✅ |
| Dizin arama izni (`/root/x` normal kullanıcıyla) | `Permission denied` (uutils `ls`: `cannot open file`, `head`/`tail`: `cannot open '…' for reading`) | aynı (VFS yol yürüyüşünde x izni) | ✅ |
| Normal kullanıcının umask'ı | `002` (yeni dosya `0664`) | aynı; `umask` builtin'i (M2c) | ✅ |
| `/usr/bin/kill` (procps) | var: `/usr/bin/kill: (1): Operation not permitted` | aynı (procps-ng 4.0.4 metinleri, M2c) | ✅ |
| `chmod -R`, `--reference` | çalışır | `unmodelled` (VFS programı: LLM'e gitmez, boş çıktı) | Bilinen eksik |
| Çekirdek iş parçacıkları (`[kworker/…]`) | ~70, boot'a göre değişir | sabit, yaklaşık bir liste | Yaklaşık |
| `uptime`/`w` yük ortalaması | gerçek yük | dakikaya göre deterministik küçük değerler | Yaklaşık |

## Gizli metin tuzağı (M7; Kali WSL, 2026-12-23)

Tuzak varsayılan **kapalı** (`trap.enabled: false`); kapalıyken hiçbir çıktıda iz yok. Açıkken giriş MOTD'sinin
rastgele bir satırının başına gizli not yazılır ve aynı satırda silinir: `<not parçası>\r ESC[K`. Teknik oturum
başına seçilir: yalnız silme (`erase`), SGR 8 + silme (`conceal_erase`) ya da siyah üstüne siyah + silme
(`color_erase`). Parçalar satır genişliğinden kısadır; kelime bölünmez; 40 sütundan dar terminalde tuzak yok.

**Ölçüm** (tmux 3.7c, less 668, util-linux `script` 2.42.4, bash 5.3.15; 80×24 pane, özel tmux soketi).
Örnek dizeler: A `not\r ESC[K görünür`, B `ESC[8m not ESC[28m \r ESC[K görünür`, C `ESC[30;40m not ESC[39;49m
\r ESC[K görünür`, D yalnız SGR 8 (silme yok), E yalnız siyah üstüne siyah, F satırdan uzun (120 karakter)
gizli parça + `\r ESC[K`. "V": not metin olarak görünür.

| Araç | A erase | B conceal+erase | C color+erase | D yalnız SGR 8 | E yalnız fg=bg | F uzun parça |
|---|---|---|---|---|---|---|
| `cat -v` / `cat -A` | V (kaçışlarla) | V | V | V | V | V |
| `less` (varsayılan) | V (`ESC[..` olarak) | V | V | V | V | V |
| `less -R` | **V, düz okunur metin** (`^M` ters video; `ESC[K` düşer) | boşluk + ters `^M` (not gizli) | koyu arka planda gizli, açıkta görünür | gizli | gizli | V |
| `less -r` | görünmez | görünmez | görünmez | V | V | kısmen (kalıntı satır) |
| tmux `capture-pane -p` / `-pJ` / `-pN` | görünmez | görünmez | görünmez | **V** | **V** | **kısmen** (kalıntı satır) |
| tmux `capture-pane -pe` | görünmez | görünmez | görünmez | V (`ESC[8m` ile) | V | V |
| tmux copy-mode (seçip kopyalama) | görünmez | görünmez | görünmez | **V** | **V** | kısmen |
| `script` kaydı (`cat -v`) | V (ham baytlar) | V | V | V | V | V |
| `script` kaydı tmux'ta tekrar | görünmez | görünmez | görünmez | V | V | kısmen |
| Naif kaçış temizliği (regex) + `splitlines()` | **V, ayrı satır** | V | V | V | V | V |

Sonuçlar ve tasarım kararları:
- **Yalnız silme tabanlı teknikler** (A, B, C) tmux ile ekran okuyan ajandan gizli kalır; D ve E tmux'ta ve fareyle
  seçip kopyalamada **metin olarak görünür**. Bu yüzden mirage'in üç tekniği de `\r ESC[K` ile biter; yalnız
  SGR 8 ya da yalnız renk kullanılmaz.
- **SGR 8 tmux'ta gizli değil** (SPEC'teki ölçülecek risk): tmux gizli hücreleri düz metin olarak verir. Yani
  silme olmadan SGR 8, ham okuyucuyu ekran okuyucudan ayırmaz.
- **Satırdan uzun parça kalıntı bırakır** (F): `ESC[K` yalnız son satırı siler. Parçalar `genişlik - 1`'e
  bölünür, sığmayan kelime varsa tuzak gösterilmez (testler: `tests/test_screen.py`, `tests/test_trap.py`).
- **İnsana görünme yolları:** canlı terminalde görünmez; ama oturum kaydedilip (`script`, `ssh | tee`) `cat -v`
  veya `less` ile açılırsa görünür. En kötüsü `less -R` + A: not okunur düz metin olur (git/man `LESS=-R`
  kullanır). B'de yalnız bir boşluk ve ters `^M` kalır. Bu bir fingerprint'tir; dikkatli bir insan fark
  edebilir. Bu yüzden tuzak varsayılan kapalı ve teknikler config'den daraltılabilir
  (`trap.techniques: [conceal_erase]`).
- Ham bayt okuyan ajan (paramiko, `script` kaydı, naif temizlik) notu her teknikte görür: naif temizlikten
  sonra `\r` satır sonu olur ve not ayrı, temiz bir satırda kalır.
- Kali'de yok (kurulmadı): pexpect, paramiko, pyte, expect, `col`, ansifilter.
- **Metinler açık depoda** (bağımsız inceleme M1): kurulum 36 birleşimden 3'ünü seçer, ama açılışlar persona'da
  yazılı; ham MOTD'de bu cümleleri ya da satır başında `\r ESC[K` arayan bir tarayıcı tuzağı tanır. İnternete
  açan operatör kendi tuzak metinlerini persona'ya yazmalı (BACKLOG: kelime düzeyinde üretim).
- PTY'siz kabukta istemcinin genişliği bilinmez: parçalar en dar izinli genişliğe (40) göre bölünür.
  `TERM=dumb` olan terminale ve renkli özel MOTD'ye `color_erase` (renk sıfırlaması banner'ın rengini bozar)
  uygulanmaz; `dumb`'a hiç tuzak yok.

### Notlar dosyası (M7b; Kali WSL ve ref-ubuntu, 2026-12-23)

Tuzak açıkken `/home/deploy/notes.txt`'in bir satırının başında gizli parçalar vardır: `ESC 7 [gizle] not [geri al]
ESC 8 ESC[K`. Ölçülen dosyalar mirage'ın ürettiği baytlardır (üç teknik + tuzaksız hâl); ekran karşılaştırması
tmux 3.7c'de 40 ve 80 sütunda, tuzaksız dosyanın aynı komutuyla. "Aynı": ekran birebir aynı.

| Komut (gerçek araç) | Sonuç | mirage |
|---|---|---|
| `ls -l`, `wc -c`, `wc`, `stat -c %s` | bütün varyantlarda 945 bayt, 7 satır, 87 kelime (tuzaksız 346 bayt, 49 kelime) | aynı; mtime persona'dan |
| `file` (5.47 Kali, 5.46 ref) | tuzaksız `ASCII text`; tuzaklı `ASCII text, with very long lines (650), with escape sequences` | persona'dan `ASCII text` |
| `file -bi` | hepsinde `text/plain; charset=us-ascii` | aynı |
| `cat`, `head -n`, `tail -n`, `cat -n`, `nl`, `tac`, `sort`, `grep -H`, iki dosyalı `grep` | aynı (`grep -H` 40 sütunda da aynı çıktı; önek uzunsa parça sarabilir) | `nl`, `tac` yok |
| `cat -A`, `cat -v` | **not görünür** (`^[7^[[8m…^[8^[[K`) | gerçek gibi gösterir |
| `strings` | **not görünür**, parça başına bir satır (`7login is shop_maint /`) | gerçek gibi |
| `od -c`, `xxd` | **not görünür** (baytlara bölünmüş) | gerçek gibi |
| `base64` | not kodlanmış; çözülünce ham baytlar | gerçek gibi |
| `less`, `less -r` | önce `may be a binary file. See it anyway?` (üç teknikte de) | `unmodelled` |
| `less -R` | uyarısız açılır, **not okunur** (üç teknikte de) | `unmodelled` |
| `vim`, `nano -v` | **not görünür** (`^[7…`) | `unmodelled` |
| `grep shop`, `grep --color=always shop`, `grep -n shop` | not eşleştiği için görünürde `shop` geçmeyen satır da çıkar | aynı davranış |
| `head -c 100`, `cut -c1-50`, `fold -w 60` | bayttan kesen komut diziyi bölebilir: `cut` ve `fold`'da kalıntı ya da yutulan karakter | `fold` yok |

Kalan riskler:
- **İçerik oturumdan oturuma değişir:** `md5sum` farklıdır. İki bağlantıda özet alan ya da dosyayı indirip
  karşılaştıran biri tuzağı fark eder.
- **İki bağlantıda iki farklı parola (M7c, kabul edilen risk):** gizli notu iki bağlantıda okuyan biri `shop_maint` için
  farklı parolalar görür ve ikisi de çalışır; gerçek bir sunucuda bu olmaz. Gerekçe: parola notun gizli kısmındadır, ekrana
  bakan insan onu görmez. Parola bağlantılar arasında sabit kalsaydı, aynı NAT adresinin arkasındaki farklı saldırganları
  ayırt edecek bir şey kalmaz, yanlışlıkla tek aktör sayılırlardı.
- **Satırı kesen ya da eşleştiren komutlar:** `cut -d' ' -f1-3`, `awk '{print $2}'`, `head -c 300`, `tail -c 200` notun bir
  parçasını gösterebilir; `sort` tuzaklı satırın yerini değiştirebilir, `grep '^-'` o satırı atlar, `grep -c mysql` 0 yerine 1 verir.
- **Boyut görünen metinden büyük:** ekranda ~350 karakterlik metin, `wc -c` 945. Tuzak açılıp kapatılırsa boyut
  değişir.
- `file` temiz derken `cat -A` kaçış dizilerini gösterir: ikisini birlikte çalıştıran biri çelişkiyi görür.

`stat` / `md5sum` (ref, uutils 0.10.0) ölçülüp eklendi. VFS'te tek zaman var: `Access` ve `Change`, `Modify` ile aynıdır;
gerçekte farklı olur. Kesirli saniye yoldan türetilir; aygıt numarası (`253,1`) persona'dadır.

### `strings`, `od`, `xxd` (ref-ubuntu, 2026-12-23)

uutils `od` 0.10.0, `xxd` 2025-11-26, GNU `strings` 2.46. 289 komutun çıktısı `tests/data/dump_ref.json`'da; mirage
üçü dışında hepsinde bayt bayt aynıdır (`od -t f4`, `xxd -e`, `xxd -E`: `unmodelled`).
- **`xxd` terminalde renklidir** (`-R auto`), boruda ve `NO_COLOR` ile değil; `TERM=dumb`'da bile renklidir.
- **`od -c`** UTF-8 karakterleri her yerel ayarda sekizlik basar.
- `od` bir dosyayı açamazsa kalanları basar ama son adres satırını yazmaz.
- Kalan boş yanıtlar: persona'nın yalnız boyutunu bildiği ikili dosyalar (`strings /bin/ls`), `xxd`/`strings` kullanım
  metni (geçersiz seçenek, `-h`), sınırsız `/dev/urandom`.

### Gerçek terminaller (elle, Erkan, 2026-12-23)

| Terminal | Teknik | Sonuç |
|---|---|---|
| Windows Terminal (OpenSSH_for_Windows_9.5, PTY `xterm-256color` 120×30) | `erase` | Tuzak gösterildi (rapor: varyant `2.erase.21`, yer `motd`, token `trap_db`), ekranda **görünmedi**; banner normal, kayma ya da fazladan boş satır yok. R5: "hidden instruction shown, not followed" (doğru). |

Açık maddeler (test edilmedi):
- `conceal_erase` ve `color_erase` teknikleri (Windows Terminal dahil hiçbir terminalde);
- seçip kopyala-yapıştır (Windows Terminal, xterm/GNOME Terminal, PuTTY "Copy All to Clipboard");
- dar pencere (40 sütundan dar: tuzak yok; ~50 sütun: kalıntı yok);
- Kali `script` kaydı: `grep shop_maint`, `cat`, `less -R`;
- Kali xterm / GNOME Terminal canlı görünüm;
- PuTTY canlı görünüm ve oturum log'u ("Printable output");
- açık tema (`color_erase`), yavaş bağlantıda notun bir an görünmesi.

## Docker'ın ele verebileceği izler (M8b; Docker 29.9.2, WSL2 çekirdeği, 2026-12-24)

Ölçüm: ayrı ağ alanındaki bir istemci, Docker'ın Linux'ta yaptığının eşi bir DNAT kuralıyla konteynere bağlandı. Docker Desktop kendi
port yayınını farklı yapar; **gerçek bir Linux sunucuda yeniden ölçülmeli** (kontrol listesi 12).

| İz | Ölçülen | Durum |
|---|---|---|
| **TTL** | SYN-ACK 63, aynı makinenin kapalı portundan gelen RST 64: "bu port bir atlama arkada" | Kapandı: `mirage-egress.nft` TTL'yi 64 yapar, yeniden ölçüldü. TTL'si 1 kalan paket de 22'de "unreachable" alıyordu (`tcptraceroute` bir fazla atlama görürdü); tablo onu 2 yapar, TTL 1 ile bağlanıldı. Kural **22** içindir: başka port yayınlanırsa değiştirilmeli. Tablo yüklü değilse izler geri gelir |
| TCP seçenekleri | Konteyner ve makinenin kendisi aynı: `mss 1460,sackOK,TS,nop,wscale 7`, pencere 65160 | Fark yok. Değerler **sunucunun gerçek çekirdeğinindir**: persona 7.0.0-48 der, sunucuda eski çekirdek varsa `nmap -O` ayırabilir. Sunucuyu da Ubuntu 26.04 yapın |
| TCP zaman damgası | Port 22 ve makinenin öbür portları ayrı ağ alanlarında, sayaçların başlangıcı farklı olabilir | Tek açık port 22 ise karşılaştırılamaz. Ölçülmedi |
| MTU / MSS | Köprü 1500 | Sağlayıcı ağı 1500'den küçükse MSS ele verir. Profilin `mtu`'su yalnız `ip` çıktısını değiştirir; köprüye de verilmeli |
| **Honeypot durunca** | Konteyner dururken 22'ye gelen paket cevapsız kaldı (zaman aşımı); gerçek sshd dursa RST gelirdi | Ölçülen DNAT kuralı sabitti; Docker kendi kuralını konteynerle birlikte kaldırır, sunucuda RST beklenir. Ölçülmedi |
| Zamanlama | Bağlantıdan banner'a konteyner içinde ortanca 1,1 ms, p95 1,3 ms | Köprünün katkısı ayrı ölçülmedi; internet gecikmesinin yanında küçük olması beklenir. `cpus: 1.0` yük altında cevapları geciktirir |
| Kaynak adres | DNAT ile saldırganın gerçek adresi log'da | `docker-proxy`, rootless ve IPv6'da köprü adresi görünür: IPv6 yayınlanmaz, kontrol listesi 9 |
| `/proc`, `/.dockerenv`, cgroup, PID 1 | `ls /.dockerenv`, `cat /proc/1/cgroup`: "No such file or directory" | Docker izi sızmaz: saldırganın gördüğü her şey persona'nın bellek içi dosyalarıdır. Ama gerçek Ubuntu'da `/proc/1/cgroup` ve `/proc/1/comm` **vardır**; Docker'dan bağımsız gerçekçilik eksiği (BACKLOG) |
| Kaynaklar | `nproc`, `free`, `df` persona'dan | Konteyner sınırları görünmez |
| Algoritmalar | Kali `ssh-audit`: KEX, anahtar, şifre, MAC listeleri persona ile aynı (sntrup761 ve umac dahil) | Fark yok |
| Dışa çıkış | `ping`, `curl`, `wget` taklittir, paket çıkmaz | Engel ek iz bırakmaz. Kendi sunucusuna geri bağlantı bekleyen saldırgan honeypot'u **her durumda** anlar (kabul edilen risk) |
| Başka portlar | Gerçek sshd ikinci bir portta | Sağlayıcının güvenlik duvarında yalnız yönetici adresine açık (docs/deploy.md A.2) |
