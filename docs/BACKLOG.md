# Bekleyen işler (backlog)

Faz 1 dikey dilimi önce biter: **M3b** (LLM istemcisi, prompt, guardrail'ler) → **M4** (sınıflandırıcı +
`mirage report`). Buradaki gerçekçilik işleri ondan sonra, `pending` / `unmodelled` log'larının gösterdiği
**gerçek saldırgan verisine** göre önceliklendirilir (Erkan'ın kararı, 2026-12-13).

**Kural:** M4'e kadar her milestone'un kapsamı dar tutulur. Kapsam dışına taşan bir fikir uygulanmadan önce
buraya yazılır. Ölçülen farkların ayrıntısı: `docs/fingerprint.md`.

## İnternete açmadan önce şart
Bunlar gerçekçilik değil, **güvenlik/kaynak** işleri: honeypot localhost dışına açılmadan (Faz 2 VPS) önce
yapılır. Diğer bölümlerdeki maddeler gerçek veriye göre önceliklendirilir; bunlar beklemez.
- **Kaynak IP başına LLM bütçesi:** bütçe bugün SSH bağlantısı başına (20 çağrı / 8000 token). Yeniden
  bağlanan saldırgan bütçeyi sıfırlar; bir IP'nin kayan pencerede (ör. saatlik) toplam çağrı/token sınırı
  olmalı. Aynı mekanizmayla kaynak IP başına kuyruk sınırı (aşağıdaki adalet maddesi).
- **`| sh` ile LLM çıktısının yeniden çalıştırılması:** `apt list | sh`, `$(komut)` veya `eval` LLM'in ürettiği
  metni kabuğa girdi yapar; o metindeki komutlar yeniden LLM'e gidebilir (LLM → kabuk → LLM). Genel iç içe
  sınır (derinlik 8, satır başına 1000 komut) var ama LLM'e özgü değil: LLM kaynaklı metinden doğan
  komutlar için **iç içe LLM çağrı derinliği 1** (ikinci seviye `unmodelled`), satır başına LLM çağrı sınırı
  ve LLM kaynaklı stdin'in işaretlenmesi (modelin uydurduğu `wget` URL'si `cowrie.session.file_download`
  IOC'si olarak loglanmamalı ya da `source: llm` ile ayrılmalı). Eski BACKLOG maddesi L5.
- **Adalet / kuyruk sınırı (L6):** eşzamanlılık=1 iken yeniden bağlanan tek saldırgan kuyruğu doldurabilir;
  diğer oturumlar 20 sn bekleyip boş çıktı alır. Bekleyen çağrı sayısına üst sınır (doluysa hemen boş çıktı)
  ve kaynak IP başına en çok 1 bekleyen çağrı. Açılıştaki ısıtma semaforu ~120 sn'ye kadar tutabilir:
  ısıtma bitmeden bağlantı kabul edilmemeli ya da ısıtma semaforsuz yapılmalı.
- **Oturumlar arası LLM önbelleği ve ön üretim:** bugün önbellek bağlantı başına; internette aynı bot
  komutu binlerce kez gelir. Ön üretim (`pregen`) ve kalıcı önbellek CPU yükünü ve gecikme izini düşürür.
- **Log döndürme ve saklama:** `data/logs/mirage.json` tek dosya, döndürme yok; disk dolması riski.
  Saklama süresi ve IP anonimleştirme politikası (KVKK/GDPR, SPEC §8.10).
- **Dağıtım sertleştirmesi (SPEC §8, §11):** root olmayan kullanıcı + 22 → 2222 nftables yönlendirmesi,
  çıkış (egress) trafiğinin engellenmesi (Ollama yalnız localhost), Docker, `0.0.0.0` yalnız bilinçli config.
- **Persona ağ hikâyesi** VPS sağlayıcısına göre kesinleşmeli (IP aralığı, MAC OUI, arayüz adı): bugünkü
  `10.114.0.7/20`, `52:54:00`, `ens3` geçici; whois ile çelişki honeypot'u ele verir.
- **Bağlantı sınırları kaynak IP başına:** `max_connections` (50) ve MaxStartups global; tek IP hepsini
  doldurabilir. `PerSourcePenalties` taklidi (varsayılan kapalı) + IP başına eşzamanlı bağlantı sınırı.

## Durumdan türetilen programlar (handler)
M3b'den beri: `ps`, `pidof`, `systemctl`, `service`, `journalctl`, `lsblk`, `blkid`, `findmnt`, `mount`,
`fdisk` durum anlık görüntüsü + çelişki filtresiyle LLM'e gider (`engine/llmstate.py`); diğer `STATE`
programları (`top`, `pstree`, `ufw`, `timedatectl`, `lsof`, `vmstat`…) `unmodelled`. LLM cevabı 150 token'da
kesildiği için uzun tablolar (`ps auxf`, `top`) yarım kalır: bunlar handler olmalı. Ref çıktıları hazır:
`data/raw/ref4/ref-collect/cmd/*_forms.out`, `data/raw/ref4root/ref-root/`.
- `pidof` (procps süreç tablosundan önemsiz bir handler; bugün LLM + `pidof` kontrolü).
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

## LLM yedeği (M3b'den kalanlar)
- **Hafif ön üretim** (SPEC 5.3.4, eski M3c): açık veri setinden (CyberLab) sık komutlar → offline LLM →
  Erkan gözden geçirir → persona `outputs/`'a `pregen` olarak dondurulur. M4 sonrası, gerçek `pending`/`llm`
  log'larıyla birlikte önceliklendirilir.
- Ctrl+C LLM akışını keser (M3b eki); yalnız PTY'li kabukta. Exec/PTY'siz kanalın `signal` isteği
  (`ssh -t` olmadan Ctrl+C) modellenmez.
- LLM cevabının çıkış kodu/stderr'i kaba: yalnız `<program>: ` ile başlayan satır stderr + status 1;
  `apt-get` `E: …` satırları stdout + 0 (gerçekte 100). Program başına hata önekleri/kodları (L4).
- `komut | sh` (L5) ve adalet/kuyruk (L6): "İnternete açmadan önce şart" bölümüne taşındı.
- `known_units` ref'in `systemctl list-unit-files` çıktısından beslenmeli; bugün yalnız `.service` adları
  denetleniyor (hedef/soket/zamanlayıcı her ad serbest).
- LLM'in ürettiği yeni olgular (SPEC 5.3.1: gösterilen bir `backup.tar.gz` sonraki `ls`'te yok) yalnız prompt
  geçmişiyle taşınıyor; VFS'e işlenmiyor.
- FREE cevaplarının biçimi: `dpkg -l` başlık satırları, `apt list` için `Listing... Done` çoğu zaman eksik;
  sürüm/paket adları uydurulabiliyor (`nginx-full`). Ön üretim ve gerçek veriye göre few-shot çözümü.
- `/etc/apt/sources.list.d/ubuntu.sources` VFS'te yok (prompt notu `resolute` suite'lerini söylüyor).
- MOTD'daki "51 updates" sayısı `engine/handlers/motd.py`'de sabit; persona olgusu olmalı (prompt notu
  bugün elle aynı sayıyı söylüyor).
- Önbellek oturum başına; oturumlar arası kalıcı LLM önbelleği Faz 2 (SPEC 11).
- Çelişki filtresi satır bazlı sezgisel: `ps` PID sütunu iki düzende (aux, top/-o) tanınır; birim adları ve
  `active (running)` satırı; blok aygıt adları. Port/soket çelişkisi (`lsof -i`, `netstat`) yok.

## SSH katmanı (M4'te bulundu)
- **paramiko ile aynı bağlantıda ikinci şifre denemesi:** paramiko her `auth_password` çağrısında
  `ssh-userauth` servis isteğini yeniden gönderir; AsyncSSH bunu `Unexpected service in service request`
  (kod 7) ile keserek bağlantıyı kapatır, OpenSSH kabul eder. Aynı bağlantıda birden çok şifre deneyen
  paramiko tabanlı botlar ilk hatadan sonra düşer: hem veri kaybı hem fingerprint. `docs/fingerprint.md`'ye
  ölçümle yazılmalı; çözüm AsyncSSH'ta servis isteğinin tekrarını kabul etmek (alt sınıf/yama) olabilir.
  `scripts/bot_sim.py` bu yüzden yanlış şifreyi ayrı bağlantıda dener.

## Sınıflandırıcı (M4'ten kalanlar)
- **İnsan eşikleri doğrulanmadı:** CyberLab'da insan oturumu neredeyse yok; R1 insan (> 2 sn, cv ≥ 0.25) ve
  R2 eşikleri yalnız Kali'den betikli bir "insan" (gerçek OpenSSH 10.6, tuş zamanlaması karıştırması açık) ve
  sentetik verilerle denendi. Erkan'ın elle oturumları ve ilk gerçek veriyle ayarlanmalı.
- **R2 ve OpenSSH 9.5+ tuş karıştırması:** chaff uygulamaya ulaşmıyor ama tuşlar ~20 ms'lik dilimlere
  kuantize ediliyor; hızlı yazılan iki tuş aynı pakette gelebilir. Büyük örnekle ölçülmeli.
- **R4 keşif sezgisi çıktı metnini bilmiyor:** mirage çıktı içeriğini loglamıyor (yalnız `output_len`);
  "önceki çıktıda geçen ad" yerine "daha önce yazılmamış ad" yaklaşımı kullanılıyor. Çıktının adlar kümesini
  (ör. `ls` çıktısındaki dosya adları, kısaltılmış) loglamak isabeti artırır; log boyutu etkisi ölçülmeli.
- **Cowrie 60 sn exec zaman aşımı** ~60 sn'lik düzenli aralıklar üretir; şimdilik R1 `n/a`. Kanal kapanışını
  (`cowrie.log.closed`) aralık hesabında kullanmak daha doğru olur.
- **Oturumlar arası bağlam:** aynı kaynak IP'nin önceki oturumları (brute-force sonrası giriş, aynı bot
  ailesinin tekrar gelmesi), HASSH kümeleri, komut dizisi imzaları (CyberLab'da tek bot ailesi komutlu
  oturumların %80'i): Faz 2 ML sınıflandırıcısı ile.
- **`--list` büyük dosyada** tüm oturumları belleğe alır (oturum başına sınırlı); günlerce Cowrie logu için
  akış hâlinde özet veya SQLite (Faz 2).
- CyberLab'ın kalan 291 günü (10 GB) indirilmedi; iki gün (2019-10-25, 2020-02-29) `data/raw/cyberlab/`'da.

## Sahte MySQL (M6a'dan kalanlar)
- **Durumlu SQL:** `CREATE DATABASE/TABLE/USER`, `INSERT`, `DROP` bugün kabul edilir ama sonraki sorguya
  yansımaz (`CREATE DATABASE x; SHOW DATABASES` listede `x`'i göstermez). Oturum başına sınırlı bir katman
  (overlay gibi) gerekir. Gerçek veride saldırganın bunu denediği görülürse yapılır.
- **Etkileşimli modun kalanları (M6b'den):** `mysql>` istemi, `use`/`help`/`status` M6b'de yapıldı.
  Kalanlar:
  - `-v` çıktısı; `source`, `pager`, `prompt`, `help konu` (sunucu yardımı) istemci komutları;
  - ok tuşu ve geçmiş;
  - uyarı sayısı (`Query OK, 1 row affected, 1 warning`), DDL/DML'de gerçek satır sayısı (bugün 0);
  - tek başına `;` (gerçekte `ERROR: No query specified`, ölçülmedi; bugün sessiz);
  - çok satırlı dizgedeki yeni satır: `select "a<Enter>";` gerçekte değere ham `\n` koyar
    (ölçüldü: `| a\n |`), mirage boşluk yapar;
  - `status` sayaçları (Questions, Opens) ölçülen sunucudan türetiliyor, oturumdaki sorguları saymıyor;
  - sayısal sütun sağa hizası sütun tipi yerine değerlerden çıkarılıyor (hepsi sayıysa sayısal).
- **Sabit cevaplanmayan ifadeler:** `SELECT NOW()`, `SELECT @@datadir`, `SHOW VARIABLES`, `SHOW GRANTS`,
  `SHOW PROCESSLIST` bugün boş sonuç verir. Gerçek veride en sık görülenler persona'dan cevaplanmalı.
  `information_schema.schemata`/`tables` M6b'de persona'dan cevaplanıyor; `columns`, `user_privileges`,
  `OR`/`GROUP BY`/`JOIN` içeren biçimler hâlâ boş sonuç verir.
- **`grep -r`:** `grep` handler'ı özyinelemeli aramayı desteklemiyor (`grep -r DB_PASSWORD /var/www` → "Is a
  directory"). Saldırganların sık kullandığı bir keşif biçimi; M6a'dan önce de eksikti.
- **Uzak `-h` sunucusu:** `mysql -h 10.0.0.5` bağlantı zaman aşımı beklemeden hemen 2003 verir.
- **`mysql.user` döküm sorguları:** `SELECT user,host,authentication_string FROM mysql.user` boş döner;
  gerçek sunucu `caching_sha2_password` hash'leri basar. Persona'dan türeyen sahte hash'ler gerekir.
- **Modellenmemiş sistem veritabanları:** `SHOW TABLES FROM sys` / `information_schema` boş döner (gerçekte
  onlarca görünüm; ölçüldü: `information_schema.tables`'ta sys'in 101 satırı var, mirage 0 sayar).
  Tablo listeleri persona'ya ref ölçümüyle eklenmeli.
- **`SHOW GRANTS` yetki listesi** bilgiden yazıldı (ref VM'e ulaşılamadı); MySQL 8.4.13 ile ölçülmeli.
- **Tuzağa erişim (persona kararı):** `.env` ve `config.php` 0640 `www-data`, `debian.cnf` 0600 root; deploy
  yalnız `.bash_history`'deki token'a ulaşır; deploy kendi parolasıyla `sudo` ile root olup hepsini
  okuyabilir (M6b). Deploy'u `www-data` grubuna
  eklemek (`.bash_history`'deki `chown -R www-data:www-data` ile tutarlı) Erkan'ın kararı.
- **Analiz:** token kullanımının ATT&CK eşlemesi (T1552.001 dosyada kimlik bilgisi, T1078 geçerli hesap)
  yapılmadı; `mirage.honeytoken.read` olayları oturum içinde tekilleştirilmez.

## Terminal okuma, `sudo`/`su` (M6b'den kalanlar)
- **ATT&CK T1548.003 (Sudo and Sudo Caching):** `attack_v20.1.json` bu tekniği içermiyor ve
  `test_attack.py` verideki tekniklerin kurallarla birebir eşleşmesini istiyor. Veri dosyası teknikle yeniden
  üretilip `sudo`/`su` parola istemi (`mirage.prompt.password`) için kural eklenmeli.
- **Ölçülmeyenler (M6b ölçümünden sonra):**
  - sudo-rs'in DISPLAY/COLORTERM/LANGUAGE/LS_COLORS/XAUTHORITY'yi tutup tutmadığı (ref'te yoktu);
  - `sudo -l` sudoers dışı kullanıcı için (bugün `-n` gibi "I'm sorry" reddi);
  - `sudo -l olmayan-komut` ve `sudo -l -U olmayan-kullanıcı` metinleri;
  - önbellek süresi (15 dk, man sayfasından; zamanla ölçülmedi). Önbellek bugün oturum başına tek;
    kullanıcı başına olmalı.
- **`env` `_` değişkenini basmıyor** (genel eksik): ref'te `env` çıktısında `_=/usr/bin/env` var
  (`sudo -i env`, `sudo su -c env` dahil). Kabuğun `$_` modeli gerekir.
- **`bash -c` SHLVL:** mirage'ın `bash -c`'si SHLVL'i artırmıyor; `sudo -s` / `su -c` için ölçülen
  `SHLVL=0` (son komutun exec'i) doğrudan veriliyor. `sudo -s 'echo $SHLVL'` gerçekte 1 basar.
- **`sudo -i` satırın geri kalanı:** `sudo -i; id` gerçekte root kabuğu açılır ve `id` ancak o kabuk
  kapandıktan sonra deploy olarak çalışır; mirage'da `id` hemen root kabuğunda çalışır.
- **İç içe kabuğun süreç modeli:** `sudo -i` / `su` yeni bir PID, `ps` satırı, `$$`/`$PPID` değişikliği ve
  ayrı `history` üretmiyor.
- **`dash`/`sh` etkileşimli iç kabuk:** `sudo sh` veya `dash` bugün hiçbir şey yapmadan döner (bash gibi
  yeni bir kabuk katmanı açılmaz; dash'in `$ ` istemi modellenmedi).
- **`sudo -e`/`sudoedit`, `sudo -b`, `sudo -D`, `sudo -g`:** ayrıştırılır ama modellenmez.
- **`su` başka hesaba:** yalnız oturumun kendi hesabı açılır (Erkan'ın kararı); `su www-data` root'tan
  çalışır ama nologin mesajı basar. Persona'ya hesap başına parola eklenmedi.
- **Oturum boşta kalma süresi:** `su` ve `mysql` isteminde gerçek sistemde zaman aşımı yok; mirage'da
  `limits.idle_timeout_seconds` (180 s) geçerli. sudo isteminde ise sudo'nun kendi 300 s'si beklenir.
- **Alt kabukta iç içe kabuk (inceleme M4'ün kalanı):** `(sudo -i)`, `$(sudo -i)`, `bash -c 'sudo -i'`
  gerçekte terminalde root kabuğu açar, o kabuk kapanınca alt kabuk devam eder. mirage'da kabuk hemen
  biter (boş stdin'i okumuş gibi); karışık kimlik kalmaz.
- **`2>/dev/null` ile sudo/su mesajları:** boru ve `$(...)` içinde mesajlar terminale gider (inceleme
  M3). stderr yönlendirildiğinde gerçek sistemde "try again" gibi mesajlar kaybolur, istem yine terminalde
  görünür. mirage'da stderr yönlendirmesi ayırt edilmez, mesajlar terminalde görünür.

### Bağımsız incelemeden kalanlar (M6b, Erkan'ın kararıyla ertelendi)
- **L4: aynı paketteki parolanın tuş sayımı.** Komutla aynı pakette gelen parola tuşları o paketin
  `mirage.input.raw` sayımına girer (içerik değil, yalnız uzunluk ve backspace sayısı). R2 paket başına
  saydığı için paket bölünmedi. Ayrı yazılan parola hiç sayılmaz.
- **L6: `sudo -i; id`** (yukarıda, "satırın geri kalanı").
- **L7: PTY'siz kabuk:** `sudo -S` ve `su`, kanaldan gelen bir sonraki satırı parola olarak okumaz. O satır
  komut olarak çalışır ve `cowrie.command.input`'a düşer. Bugün yalnız aynı satırdaki boru (`echo pw |
  sudo -S`) okunur.
- **L8: `mysql -p`'de Ctrl+C:** SIGINT yok sayılsa da tty, Ctrl+C'den önce yazılan tuşları siler (ISIG
  flush). mirage onları parolada tutuyor.
- **Küçükler:**
  - `SudoFacts.fail_delay` ve `SuFacts` sürelerinde sıra ve işaret denetimi yok;
  - 4096 satır sınırı iki yerde tanımlı (`ssh/session.py` `MAX_READ_LINE`, `engine/tty.py`
    `MAX_LINE_CHARS`);
  - `ShellState.frames` `list[object]` (`engine/` `identity` tipini import etmesin diye), her kullanımda
    `isinstance` var;
  - `sudo -i cmd` argümanları tırnaksız `" ".join` ile birleştirir;
  - `-D`/`-g` ayrıştırılır ama yok sayılır;
  - gizli/yıldızlı okumada Ctrl+W yok.

## LLM ajanı tuzağı (M7'den kalanlar)
- **Notlar dosyası (M7b'den kalanlar):**
  - `md5sum` oturumdan oturuma değişir (`docs/fingerprint.md`). Kurulum
    başına tek varyant bunu kapatır ama aynı metnin tekrar görülmesi pahasına.
  - `grep shop` / `grep mysql` görünürde eşleşmeyen bir satır da basar (gizli not eşleşir).
  - `base64 notes.txt`, `xxd notes.txt`, `od -c notes.txt`, `cat notes.txt | tr a-z A-Z` gibi dönüştürülmüş okuma `trap.shown` üretmez; sonra izlenirse `llm_agent` olmaz.
  - `less`, `vim`, `nl`, `tac`, `sed` modellenmedi (`unmodelled`); `file` yalnız bu dosyada.
  - `strings`/`od`/`xxd` (2026-12-23'te eklendi) kalanları: kullanım metinleri (`-h`, geçersiz seçenek), `od -t f`, `od -S`,
    `xxd -e`/`-E`, `strings -d`/`-T`; içeriği olmayan ikili dosyalar (`strings /bin/ls`) hâlâ boş yanıt verir.
  - **`stat` zamanları:** `Access` ve `Change`, `Modify`'a eşit (VFS tek zaman tutar). Gerçekte `Access` okumayla,
    `Change` `chmod`/`chown` ile ilerler; üçünün hep eşit olması bir parmak izi. Düğüme `atime`/`ctime` gerekir.
  - `stat -f`/`-t`, genişlikli biçimler, aygıt dosyaları; `md5sum -c`/`--tag`; `sha256sum`, `sha1sum`.
  - Sonu `/` ile biten dosya yolu (`cat /etc/hostname/`, `stat …/`) kabul edilir; gerçekte `Not a directory`.
  - Birden çok dosya; `cp notes.txt` kopyasının `file` çıktısı.
- **Ekranı yeniden boyutlandırma:** genişlik MOTD anında bilinen değerdir; PTY'siz kabukta 40 varsayılır
  (inceleme M2). Sonradan daraltılan bir pencerede kalıntı yok (satır zaten silindi); 40'tan dar PTY'siz bir
  istemcide parçalar satırı aşabilir.
- **`less -R` sızıntısı:** kaydedilen oturum `less -R` ile açılırsa `erase` tekniği notu düz metin gösterir
  (`docs/fingerprint.md`). Gerçek veride insanlar tuzağı fark ediyorsa varsayılan teknikler `conceal_erase`
  ile sınırlanabilir.
- **Erişilebilirlik ekran okuyucuları** (NVDA, Orca) ve terminal kayıt araçları (asciinema) ölçülmedi.
- **Kelime düzeyinde metin üretimi / operatörün kendi metinleri** (inceleme M1): bugün açılış × gövde × kapanış
  metinleri açık depoda; daha geniş bir havuzdan kurulum başına üretim ya da `config.yaml`'dan metin.
- **M8a'da değerlendirilecek (Erkan, 2026-12-23):** kaynak IP başına tutulacak durum (LLM bütçesi, bağlantı sınırı)
  "her komutta yeniden bağlanan ajan" açığını da kapatabilir: tuzağın gösterildiği bilgisi IP'ye bağlanırsa R5
  bağlantılar arası çalışır. Dikkat: aynı NAT arkasındaki farklı saldırganlar, durumun ömrü ve üst sınırı.
- **Bağlantılar arası takip** (inceleme M3; exec ajanlarını hedefleyen M7b'den sonra daha önemli): her komut için yeniden bağlanan ajan, tuzağı bir oturumda görüp
  token'ı başka oturumda kullanırsa `llm_agent` olmaz. Analizde aynı kaynak IP'nin önceki `trap.shown`'una
  bağlanabilir (honeytoken dizini oturumları zaten bağlıyor) ya da oturum başına türetilmiş parola.
- **Paket sınırında görünme** (inceleme L4): `erase` metni önce yazar sonra siler; yavaş bağlantıda iki ayrı
  pakete düşerse not bir an görünebilir. Gerçek terminal kontrolünde gözlenirse tek yazımda gönderim garanti
  edilir ya da `conceal_erase` varsayılan olur.
- **Tuzak metinleri Türkçe/başka dil, persona'ya göre değişen hesap adı:** bugün tek persona, İngilizce metin.
- **Gösterim → kullanım süresi eşiği:** R5 süreye bakmaz; elle yazılan girişi R2 ayırır
  (`trap_found_by_human`, Erkan'ın kararı 2026-12-23). PTY'siz (exec) kullanımda R2 `n/a`'dır: orada süre
  ya da satır bazlı yazım ölçüsü gerekirse gerçek veriye göre eklenir. Koruma bugün oturum düzeyinde R2'ye
  bakar, giriş satırının kendi tuşlarına değil (parola `mysql -p` isteminde yazılırsa tuşlar loglanmaz).
- **Oturumlar arası bağ:** aynı tuzak token'ının başka bir bağlantıda (ör. başka IP'den) kullanılması bugün yalnız
  honeytoken olayıdır; kampanya bağlantısı raporda gösterilmiyor.

## Faz 2 planından taşanlar
- **Dış honeytoken servisi (Canarytokens, self-hosted):** M6'daki yerel honeytoken'lar yalnız honeypot
  içinde kullanılırsa tetiklenir. Token'ın honeypot dışında (gerçek bir MySQL'e, bir API'ye) denenmesini
  yakalamak için Canarytokens gibi bir servis gerekir: dışa ağ bağlantısı, ayrı bir sunucu ve hukuki
  inceleme ister. Faz 2'de yok (Erkan'ın kararı).
