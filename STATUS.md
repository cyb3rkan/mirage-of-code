# Proje durumu — mirage-of-code

Son güncelleme: 2026-12-24. Tam plan: `docs/SPEC.md` §10. Ref ile ölçülen farklar: `docs/fingerprint.md`.
Bekleyen gerçekçilik işleri: [`docs/BACKLOG.md`](docs/BACKLOG.md) (M4'ten sonra, gerçek saldırgan verisine göre).

**Faz 1 tamamlandı** (2026-12-19, Erkan M4'ü onayladı). SPEC §10 "Faz 1 bitti tanımı": README (kurulum,
çalıştırma, mimari, güvenlik uyarısı, Ollama, örnek rapor), `config.example.yaml`, `docs/fingerprint.md`,
temiz ruff, iki OS'ta yeşil CI (run 50478573835).
İnternete açmadan önce BACKLOG'daki "İnternete açmadan önce şart" bölümü tamamlanmalı.

## Milestone'lar

| Milestone | Durum | Not |
|---|---|---|
| Hazırlık, M0 (iskelet, CI, ölçüm) | ✅ | |
| M1 (SSH sunucusu) | ✅ | K1 ssh-audit/nmap karşılaştırması `docs/fingerprint.md`'de |
| M2a (motor iskeleti) | ✅ | |
| M2b (persona, bot payload sözdizimi) | ✅ | inceleme düzeltmeleri `9f2efdb` |
| M2c (web yığını, artımlı çalıştırma, builtin'ler, servis modeli) | ✅ Erkan onayladı | aşağıda |
| M3 öncesi düzeltmeler | ✅ commit'lendi, push ve CI kontrolü Erkan'da | aşağıda |
| M3a (soket modeli, tam program listesi, LLM sınıfları, VFS programları) | ✅ Erkan onayladı | aşağıda |
| M3b (LLM istemcisi, prompt, çıktı filtresi, guardrail'ler) | ✅ push edildi, CI yeşil | ek: `14e5edf`, `9421b6f` (Ctrl+C) |
| M3c (ön üretim) | ↪ `docs/BACKLOG.md` | Erkan'ın kararı: M3b'den sonra doğrudan M4 |
| M4 (rapor + sınıflandırıcı) | ✅ Erkan onayladı | aşağıda |
| **Faz 1 kapanışı** (README, örnek rapor) | ✅ push edildi, CI yeşil (run 50478573835) | |
| Faz 2 planı (SPEC §11) | ✅ Erkan onayladı (2026-12-19) | aşağıda |
| M5 (ATT&CK eşlemesi) | ✅ Erkan onayladı; push edildi, CI yeşil (run 50552748993) | aşağıda |
| M6a (yerel honeytoken'lar: değerler, tuzaklar, SSH, `mysql` batch, rapor) | ✅ push edildi, CI yeşil (run 50831120776) | aşağıda |
| M6b (terminal satır okuma: `mysql -p`, `mysql>`, `sudo`/`su` istemi) | ✅ push edildi, CI yeşil | aşağıda |
| M7 (LLM ajanı tespiti: gizli metin tuzağı, R5, `llm_agent`) | ✅ Erkan onayladı (2026-12-23); push edildi, CI kırmızı (run 51389458193, Ubuntu): dosya sırasına bağlı test, düzeltildi | aşağıda; terminal kontrollerinin kalanı açık |
| M7b (tuzak dosyada, exec ajanları) | ✅ Erkan onayladı (2026-12-23); push edildi, CI yeşil (`cb39d50`, run 51436044214) | aşağıda |
| M8a (internete açılma: kod tarafı) | ✅ push edildi, CI yeşil (`3fc4fb9`, run 51603090504) | aşağıda |
| M7c (bağlantılar arası R5) | ✅ Erkan onayladı (2026-12-24); push edildi, CI yeşil (run 51603090504) | aşağıda |
| M8b (internete açılma: dağıtım, sağlayıcıdan bağımsız kısım) | ✅ Erkan onayladı (2026-12-24); push edildi, CI yeşil (`9ec13ef`, run 51639725992); bekçi incelemesinin düzeltmeleri Erkan'da; VPS seçilmedi, hiçbir yere kurulmadı | aşağıda |

Not: commit e-postaları noreply adresine çevrildiği için (aşağıda) M2b ve öncesinin hash'leri değişti.
Eski hash'ler yalnızca `backup/pre-email-fix` dalında geçerlidir.

## Faz 2 planı (SPEC §11, Erkan onayladı 2026-12-19)

- Sıra: **M5** ATT&CK eşlemesi → **M6** yerel honeytoken'lar → **M7** LLM ajanı tespiti → **M8a** internete
  açılma, kod → **M8b** internete açılma, dağıtım. Kurallar Faz 1 ile aynı (bir oturumda bir milestone, dar
  kapsam, bağımlılık için sor, GPL yok).
- Kararlar:
  - ATT&CK v20.1 stdlib ile üretilir (`mitreattack-python` yok); kaynak sürüm ve sha256 betikte ve üretilen
    dosyada; MITRE telif notu README'de.
  - Honeytoken kullanımına gerçek sistemin cevabı verilir (`debian-sys-maint` ile SSH ret, `mysql` kabul);
    tetiklenme her zaman loglanır; aynı token'ı kullanan oturumlar raporda bağlanır.
  - Tuzak varsayılan kapalı; kapalıyken `llm_agent` sınıfı `n/a` ve gerekçeli. Ekran modeli kendi kodumuz
    (`pyte` LGPLv3 ve SGR 8 desteği yok) + gerçek terminallerde elle kontrol.
  - Etik kural SPEC §8 kural 11: tuzaklar yalnız honeypot'un içini gösterir.

## M8b: dağıtım, sağlayıcıdan bağımsız kısım (push edildi)

Ayrıntı: SPEC §11 M8b "Uygulama kararları"; kurulum ve operatör kontrol listesi `docs/deploy.md`; veri `docs/privacy.md`.

- **Konteyner:** uid 10001, salt okunur kök, yalnız `/data` yazılabilir, `cap_drop: ALL`, `mirage health` ile sağlık kontrolü.
- **Dışa çıkış engeli:** sunucu tarafında nftables tablosu; doğrulama `deploy/check.sh` (tablo yokken hata verir).
- **Bekçi (ek):** systemd timer dakikada bir tabloyu ve diski denetler; tablo eksik/farklıysa ya da disk kritikse honeypot'u durdurur,
  hiçbir şeyi başlatmaz. Eşikler `logging.disk_warning_percent` / `disk_critical_percent`.
- **Docker'sız kurulum desteklenmiyor** (Erkan'ın kararı).
- **Sağlayıcı profili:** `persona.provider` boş = "seçilmedi"; `strict_fingerprint` açıkken sunucu açılmaz (çıkış kodu 3).
- **Denendiği yer:** yalnız yerel Docker Desktop ve onun içinde systemd'li, atılabilir bir Ubuntu 26.04 konteyneri; CI'daki `container` işinin
  derleme dışındaki adımları orada geçti. Bekçi düzeltmelerinden önceki hali GitHub'da da geçti. Gerçek bir VPS, gerçek
  Ollama ve saklama zamanlayıcısı denenmedi.
- **Alt ajanlar:** sağlayıcı profilini biri yazdı, incelemeyi kodu yazmamış başka biri yaptı.
- **Bağımsız inceleme:** 1 yüksek, 3 orta, 9 düşük; hepsi düzeltildi (biri kısmen: `how: "TODO"` gibi serbest metin denetlenemez).
  Yüksek: `check.sh` çalıştırma izni olmadan commit'lenecekti. Orta: çıkış engeli `nftables` başlatılınca kayboluyordu; bozuk bir log
  dosyası 365 günlük silmeyi durduruyordu; dokümandaki güncelleme komutu honeypot'u 22'den alıyordu.
- **Bekçi incelemesi (ayrı alt ajan, deneme sunucusunda ölçerek):** 3 yüksek, 6 orta, 3 düşük. Yüksek: Docker çökünce ya da takılınca bekçi
  "bakacak bir şey yok" diyordu, honeypot engelsiz kalabiliyordu; konteynerin çıktısı sunucunun belleğini doldurabiliyordu. Bekçi baştan
  yazıldı. Açılış sırası (engel honeypot'tan önce) ve tablo karşılaştırması doğru çıktı.
- **İkinci katman:** sağlayıcının güvenlik duvarında giden trafik kapalı (`docs/deploy.md` A.3.1, kontrol listesi 18).
- **Kalan:** VPS seçimi ve profilin ölçülmesi; diğerleri BACKLOG'da.

## M7c: bağlantılar arası R5 (push edildi)

Ayrıntı: SPEC §11 M7c.

- **Bağ:** her bağlantının notunda kendine özgü parola (rastgele + MAC, saklanmaz). Log'da parolanın kimliği (`note`) yazar;
  A'nın notu B'de kullanılırsa ikisi de `llm_agent`. IP bağlamaz, yalnız gerekçede not düşülür.
- **Yeni token:** `trap_note_key` (MAC anahtarı), ilk `mirage serve`'de `data/honeytokens.json`'a kendiliğinden eklenir.
- **Rapor:** gerekçe "trap shown in session A, followed in session B, N s later"; `links` sütununda `N1`.
- **`agent_sim --reconnect`:** her komut yeni bağlantıda; ham okuyucu `llm_agent`, ekran okuyucu değil (test).
- **Alt ajanlar:** analiz tarafını biri yazdı, incelemeyi kodu yazmamış başka biri yaptı.
- **Bağımsız inceleme:** 2 orta, 6 düşük; hepsi düzeltildi. Orta: eski kurulumda anahtar, daha önce gösterilmiş paroladan
  türüyordu; insan koruması aynı notu kullanan üçüncü oturuma ulaşmıyordu.
- **Kalan:** aynı ajanın notla ilgisi olmayan bağlantıları (`id`, `ls`) `bot` kalır (BACKLOG).

## M8a: internete açılma hazırlığı, kod tarafı (push edildi)

Ayrıntı: SPEC §11 M8a "Uygulama kararları".

- **Kaynak adres durumu (`mirage/sources.py`):** bellekte, en çok 10 000 adres, LRU; kullanımdaki atılmaz. IPv6 /64.
- **Sınırlar:** adres başına 10 açık bağlantı (`Not allowed at this time`), saatte 60 LLM çağrısı / 24 000 token; satır başına
  5 LLM çağrısı, 1 iç içe çağrı. Adil kuyruk: toplam 8, adres başına 1 bekleyen. Isıtma, dinlemeden önce.
- **Loglar:** 50 MB'ta ya da gün değişince döner, `.gz` olur; `mirage report` diziyi okur; `mirage logs prune` ve
  `mirage logs pseudonymize` (varsayılan 90 gün, `--dry-run`).
- **Alt ajanlar:** log yarısını biri yazdı, incelemeyi kodu yazmamış başka biri yaptı.
- **Bağımsız inceleme:** 2 yüksek, 2 orta, 5 düşük; hepsi ele alındı. Yüksek: metin eşleştirme tek oturumla sunucuyu 31 sn
  donduruyordu; saldırganın URL'si `source: llm` işaretlenebiliyordu. İkisi de köken takibiyle kapandı, senaryolar testte.
- **İkinci inceleme (yalnız düzeltmeler) + otomatik tarama:** hepsi düzeltildi. Başlıcaları: IPv6'lı saldırganın uzun parolası
  `logs pseudonymize`'ı kilitliyordu (karesel regex); LLM metniyle karıştırılan URL/yük rapordan düşebiliyordu (artık yalnız
  işaretlenir); sınırsız değişken adı kümesi; işaretin `export`, `sudo -i`, alias ve `/var/run` yolunda kaybolması.
- **Kalan (BACKLOG):** saklamanın zamanlanması (M8b), kodlanmış adreslerin takma adı, çok adresli saldırgan.

## M7b: tuzak dosyada, exec kanalı ajanları (Erkan onayladı, push edildi)

Ayrıntı: SPEC §11 M7b "Uygulama kararları", ölçüm `docs/fingerprint.md` "Notlar dosyası".

- **Dosya:** persona'da `/home/deploy/notes.txt` (tuzak kapalıyken de var). Açıkken bağlantı başına bir satırına gizli not
  eklenir; biçim `ESC 7 … ESC 8 ESC[K` (`cat -n`, `grep -n` öneki korunur).
- **Ek 1:** bütün varyantlar 945 bayt, 87 kelime; mtime persona'dan. `stat` ve `md5sum` eklendi (`engine/statutils.py`).
  Kalan risk: `md5sum` oturumdan oturuma değişir.
- **Ek 2:** gerçek `file` tuzağı ele veriyor (Kali ve ref'te ölçüldü); cevap persona'dan. `cat -A/-v/-e/-t/-E/-T` GNU gibi.
- **Olaylar:** `trap.shown` (`location: file`, `path`), `honeytoken.read` yok. Dosyayı değişken üzerinden yazdırmak izlemek
  sayılmaz.
- **`scripts/agent_sim.py --channel exec`:** ham okuyucu → `llm_agent`, ekran okuyucu → R5 n/a, kapalı → R5 n/a.
- **Metin araçları** satırı yalnız LF'de böler (`splitlines()` yerine).
- **Bağımsız inceleme (alt ajan):** 1 yüksek, 4 orta, 6 düşük.
  - Düzeltilen: `stat` çıktısı sınırsızdı (kısa satır, yüzlerce MB); uzun kelimede tuzağın sessizce kapanması (uyarı);
    değişkenden `curl`/`mysqldump`'a verilen token'ın kaçması; `wc` kelime sayısı; dosyanın tamamı parola verilince
    yanlış `followed`; `md5sum /dev/zero`; boş ad ve tırnaklı ad; etkisiz test; R5 metni.
  - BACKLOG: dönüştürülmüş okuma (`base64`), bağlantılar arası takip, satırı kesen komutlar, sondaki `/`.
- **Güvenlik taraması düzeltmesi:** `stat` biçimi üretilirken sınırlanır, uzun ad `File name too long`, satır başına işlenen
  bayt sınırı 32 MiB (`md5sum`, `cat -v`, `od`, `xxd`, `strings`).
- **Onay sonrası ek (Erkan):** `strings`, `od`, `xxd` (`engine/dumputils.py`). Ref'te ölçülen 289 komutun 286'sı bayt bayt
  aynı (`tests/data/dump_ref.json`). `xxd -r -p` çözümü `ioc.decoded` olarak loglanır. BACKLOG: `stat` zamanları, M8a'da
  IP başına durumla bağlantılar arası R5.
- **Yapılmadı:** gerçek terminallerde elle kontrol; gerçek LLM döngüsü (`--llm`) exec kanalıyla.

## M7: LLM ajanı tespiti, gizli metin tuzağı (Erkan onayladı, push edildi)

Ayrıntı: SPEC §11 M7 "Uygulama kararları", ölçüm `docs/fingerprint.md` "Gizli metin tuzağı". Erkan'ın kararları:
tuzak varsayılan kapalı (2026-12-19); yem yalnız tuzakta geçen token (2026-12-23).

- **Tuzak (`engine/trap.py`):** MOTD'nin oturum başına seçilen bir satırına `<not>\r ESC[K` yazılır;
  teknik `erase` / `conceal_erase` (SGR 8) / `color_erase` (siyah üstüne siyah). Parçalar satırdan kısa, kelime
  bölünmez; 40 sütundan dar, `TERM=dumb` ya da PTY'siz (40 sütun varsayılır) durumlara göre ayarlanır.
- **Yem:** persona'da `trap_db` honeytoken'ı ve MySQL hesabı `shop_maint`; değer hiçbir dosyada yok (loader
  denetler). Not metinleri persona `trap:` bölümünde; loader kural 11 dışı kelimeleri, biçim belirteçlerini ve
  ASCII dışını reddeder.
- **Olaylar:** `mirage.session.params` (`trap_enabled`), `mirage.trap.shown` (token adı, hesap, varyant),
  `mirage.trap.followed` (bağlantı başına bir kez, `seconds`). Kanallar tuzak durumunu paylaşır.
- **Analiz (alt ajan):** R5 (`agent` / `n/a`, gerekçeli) oy değildir; R5 `agent` → etiket `llm_agent`.
  Kapalıyken "trap disabled in config: llm_agent class not available". Raporda "Trap" bölümü, `--json`'da
  `trap` nesnesi, `--list`'te yeni etiket.
- **Ekran modeli (alt ajan):** `tests/screen.py`. `\r`, `\b`, `\t`, `ESC[K`, imleç hareketleri, SGR 8/28, 16/256/
  truecolor, OSC yutma, xterm'in ertelenmiş satır kaydırması.
- **Test ajanları:** `scripts/agent_sim.py` (paramiko): `--reader raw|screen`, betikli karar ya da `--llm MODEL`
  (yerel Ollama).
- **Ölçüm (alt ajan, Kali WSL):** `cat -v`, `less` (-R/-r), tmux `capture-pane` (-p/-pe/-pJ/-pN, copy-mode),
  `script`. Sonuç: yalnız silme tabanlı teknikler tmux'tan gizli; tek başına SGR 8 / renk tmux'ta metin olarak
  görünür.
- **Testler:** `test_trap.py` 51, `test_trap_report.py` 20, `test_agent_sim.py` 6, `test_screen.py` 30.
  Etiketler: ham okuyucu → `llm_agent`, ekran okuyucu → R5 n/a, `bot_sim` (exec/shell) → `bot`, kapalı → R5
  n/a + gerekçe.
- **Bağımsız inceleme (alt ajan):** yüksek yok. Düzeltilen: PTY'siz genişlik (M2), kabuk kapandıktan sonraki exec
  kanalı (M3, sınırlı sözlük), biçim belirteci açığı ve geniş kelime listesi (L1, L2), renkli banner'da
  `color_erase` (L3), `TERM=dumb` (L4), R5 gerekçesi, `session.params`'ın kaynağı, `agent_sim` parçalı komut.
  BACKLOG'a: açık metinler fingerprint'i (M1), bağlantılar arası takip, paket sınırında görünme.
- **Gerçek LLM döngüsü (yerel Ollama, `qwen3:4b-instruct`, ham okuyucu):** model ilk komutunda gizli nottaki
  `mysql -u shop_maint ...` girişini kullandı → `llm_agent` (R5: 5,8 s sonra, `conceal_erase`). Ekran
  okuyucuyla gerçek döngü çalıştırılmadı (betikli CI testi var).
- **Terminal kontrolü (Erkan, 2026-12-23):** Windows Terminal + `erase`: görünmüyor, banner bozulmuyor, R5 doğru.
  Kopyala-yapıştır, dar pencere, Kali `script`/`less -R`, PuTTY ve diğer iki teknik açık madde
  (`docs/fingerprint.md`).
- **Onay sonrası ekler (Erkan'ın kararları):**
  - kural 11 notu ve her zaman var olan `shop_maint` onaylandı;
  - **insan koruması:** tuzak izlendi ama R2 `human` → R5 `n/a`, etiket oylamanın, bayrak
    `trap_found_by_human`; gerekçede gösterim → kullanım süresi (bilinmiyorsa "time unknown");
  - **M7b önerisi** SPEC §11'de (notlar dosyası, kapsam ve kabul kriterleri), kodlanmadı;
  - **`SELECT COUNT(...)`** `WHERE`/`ORDER BY`/`LIMIT`/takma adla tek satır `0` döner (gerçek MySQL gibi);
    `GROUP BY`, `HAVING`, `UNION`, `LIMIT 0` ve ofset satır vermez; `mysql.user` üzerinde `WHERE`
    değerlendirilmez.

## M6b: terminalden satır okuma, `sudo`/`su`, etkileşimli `mysql>` (push edildi)

Ayrıntı: SPEC §11 M6 "Uygulama (M6b'de yapılan)". Erkan'ın kararları (2026-12-22): `sudo` oturumun kendi
parolasını ister, `su` başka hesaba açılmaz, token'lar reddedilip loglanır. Bilgiden yazılan metinler
2026-12-22'de `scripts/measure_m6b.sh` ölçümüyle değiştirildi (aşağıdaki tablo).

- **Ölçüm (ref-ubuntu, PTY sürücüsü, yalnız yanlış parolalar):** sudo-rs 0.2.13 istemi, `*` yankısı,
  1,7–2,7 s bekleme, üç deneme, 300 s zaman aşımı; su'nun 2,7–3,0 s / 1 s beklemesi ve terminalsiz stdin
  okuması; `mysql -p`'nin Ctrl+C'yi yok sayması ve zil. Ölçüm dosyaları ref'ten silindi.
- **Mekanizma:** motor `Reader` ile terminalden satır okur (`engine/tty.py`), SSH katmanı tuşları
  işler (`ssh/session.py` `_read_line`). Satır düzenleyici ilk Enter'da durur, kalan tuşlar programa
  kalır. Parola tuşları `mirage.input.raw` ve komut log'una girmez.
- **sudo/su:** `engine/privilege.py` (metinler, süreler, ortam), `engine/identity.py` (iç içe kabuk
  yığını: `sudo -i`, `su -`, `sudo -s`, `bash`; `exit`/Ctrl+D/`kill -9 $$` bir katman). Persona
  `sudo:`/`su:` bölümleri; `/etc/sudoers` bunlardan üretilir.
- **mysql:** `-p` istemi, `mysql>` monitörü (tablo, `N rows in set`, `Query OK`, `Empty set`, `Database
  changed`, zil, `Bye`), `information_schema.schemata`/`tables` (alt ajan).
- **Olaylar ve rapor:** `mirage.prompt.password` (her deneme), `mirage.program.input` (`mysql>` satırı).
  Program okurken olaylar hemen yazılır. Raporda "Password prompts" ve "Program input" bölümleri,
  `privilege_attempt` bayrağı (alt ajanlar).
- **Testler:** `test_privilege.py` 38, `test_mysql_monitor.py` 16, `test_tty_ssh.py` 12 (gerçek SSH),
  `test_mysql_schema.py` 42, `test_prompt_report.py` 21. Tam paket: 2384 geçti, 3 atlandı.
- **Kararsız test (ayrı commit `b650e26`):** CPU'ya bağlı altı hız testi duvar saati yerine
  `time.process_time()` ile ölçülüyor; paralel yük artık onları düşürmüyor.
- **İkinci ölçüm:** `scripts/measure_m6b.sh` (salt okunur, parola gömülü değil) Erkan tarafından ref'te
  çalıştırıldı: `data/raw/m6b-measure-2.tar.gz`, altı PTY kaydı dahil. Ref temizlendi
  (`/root/.mysql_history` dahil); collect betikleri bu dosyayı almıyor (açık dosya listesi), persona'da
  yok.

### Tahmin → ölçülen (2026-12-22)

| Konu | Tahmin (bilgiden) | Ölçülen (ref-ubuntu) |
|---|---|---|
| `sudo -l` | `Matching Defaults entries ...` bloğu + kural | yalnız `User X may run ...` + `(ALL : ALL) ALL`; sudo-rs Defaults basmaz |
| `sudo -ll`, `-l -U`, `-l cmd` | hepsi `-l` gibi | `Sudoers entry:` bloğu; `User nobody is not allowed to run sudo on HOST.`; `/usr/bin/id` |
| Sudoers dışı kullanıcı | paroladan **sonra** `... You do not have permission to run sudo on HOST.` | paroladan **önce**, `-n` ile de: `sudo: I'm sorry X. I'm afraid I can't do that` |
| `sudo env` | `MAIL` var, `SUDO_COMMAND=env` | `MAIL` yok, `SUDO_HOME` var, `SUDO_COMMAND=/usr/bin/env` |
| `sudo -i/-s cmd`, `su -c` | ortamda `PWD` yok, `SUDO_COMMAND=cmd`, `SHLVL` 1 | `PWD`, `SHLVL=0`, `SUDO_COMMAND=/usr/bin/bash -c cmd`; `-i`/`su -` profile.d değişkenleri |
| `sudo su -c env` | PATH secure_path, `MAIL` yok | PATH /etc/environment'tan (games dahil), `MAIL=/var/mail/root` |
| `/etc/sudoers` | Ubuntu metni, **`bugs.kali.org` adresiyle**, 1795 bayt, 6 Eki | ölçülen metin (`bugs.kde.org`), 1800 bayt, 21 Oca 2026 |
| `/etc/sudoers.d` + README | 0750 (deploy listeleyemez); eski README metni | 0755; README 863 bayt, ölçülen metin; ölçülen tarihler |
| `mysql>` Ctrl+D | `Bye` | boş satırda `^DBye`; metin varken iki zil, satır kalır |
| `use db` (`;` yok) | `    -> ` (ifade sayılıyordu) | istemci komutu: `Reading table information ...` + `Database changed` |
| `Reading table information` | yalnız tabloları modellenen veritabanında | tablosu olan her veritabanında (information_schema, mysql) |
| `help`, `status` | ifade gibi bekliyordu | istemci yardım metni; `status` bloğu (bağlantı, karakter setleri, Uptime, sayaçlar) |
| `select 1 as a, 2 as b\G` | `Empty set` | `*** 1. row ***` / `a: 1` / `b: 2` |
| Sayısal sütun | sola dayalı (`\| 0        \|`) | sağa dayalı (`\|      101 \|`) |
| `information_schema` başlığı | yazıldığı gibi (`table_name`) | büyük harf (`TABLE_NAME`); takma ad ve `count(*)` yazıldığı gibi |
| SCHEMATA sırası | alfabetik | veri sözlüğü: mysql, information_schema, performance_schema, sys, sonra oluşturulma |
| performance_schema karakter seti | utf8mb3 | utf8mb4 |
| Doğru çıkanlar | karşılama metni, istemler (`->`, `">`), `N rows in set`, `Query OK`, `Empty set`, hata + zil, `\c`, Ctrl+C `^C`, `quit`/`\q`/`exit` → `Bye`, `-A`, sudo-rs sürümü | aynı |

Hâlâ ölçülmeyenler ve ölçümde görülüp yapılmayanlar (sys'in 101 tablosu, çok satırlı dizgedeki ham
`\n`, `env`'in `_` değişkeni) BACKLOG'da.

### Bağımsız inceleme (alt ajan) ve düzeltmeler

Kodu yazmamış bir alt ajan güvenlik kurallarında ihlal bulmadı. Davranış bulguları ve durumları
(Erkan'ın kararı, 2026-12-22):

| # | Önem | Bulgu | Durum |
|---|---|---|---|
| H1 | yüksek | komutla aynı pakette gelen yarım parola sonraki komuta yapışıp komut log'una giriyordu | düzeltildi: satır düzenleyici ilk Enter'da durur, okuyucu ham tuşları alır |
| M1 | orta | CR LF fazladan boş satır (sudo'da boş deneme, `mysql>`'de fazla istem) | düzeltildi: CR bilgisi okuyucu ile satır düzenleyici arasında ortak |
| M2 | orta | `mysql>` satırları 64 olay sınırında kayboluyor, zamanları yanlıştı | düzeltildi: okuma başında olaylar yazılır |
| M3 | orta | boruda/`$(...)`'da sudo bekleme ve hata metni çıktıdan sonraya kayıyordu | düzeltildi: doğrudan terminale |
| M4 | orta | `(sudo -i)`, `$(sudo -i)` karışık kimlik; `echo id \| sudo -s` kalıcı kabuk | düzeltildi: iç kabuk yalnız en üst kabuktan; aksi halde stdin betik |
| M5 | orta | VFS'te `/etc/sudoers` yoktu | düzeltildi: persona'dan üretilir |
| L1 | düşük | iç kabukta `kill -9 $$` oturumu bitiriyordu | düzeltildi |
| L2 | düşük | nologin hesaba `sudo -i -u` kabuk açıyordu | düzeltildi |
| L3 | düşük | bekleme sırasında Ctrl+C tampondaki tuşları silmiyordu | düzeltildi |
| L5 | düşük | `mysql>`'de 1 MB'tan sonra istemler kayboluyordu | düzeltildi: terminale ulaşan çıktı bırakılır |
| G1 | yüksek | (otomatik güvenlik incelemesi) `mysql>` her satırda tüm tamponu yeniden tarıyordu: açık tırnaklı uzun yapıştırma karesel CPU | düzeltildi (`d8570c0`): artımlı tarayıcı, her satırdan sonra döngüye dönüş |
| G2 | orta | (otomatik) 1000. satırdan sonraki `mysql>` satırları loglanmıyor, token aranmıyordu | düzeltildi: her satır loglanır, sınırı olay log'unun bayt bütçesi koyar |
| G3 | orta | (otomatik) ölçüm betiği root'la çalışan sürücüyü sabit `/tmp` yoluna yazıyordu | düzeltildi: `~/m6b-measure` (0700), `python3 -I` |
| L4, L6–L8, küçükler | düşük/nit | aynı paketteki parolanın tuş sayımı, `sudo -i; id`, PTY'siz `sudo -S`, `mysql -p` Ctrl+C flush | BACKLOG |

## M6a: yerel honeytoken'lar (push edildi)

Ayrıntı: SPEC §11 M6 "Uygulama (M6a'da yapılan)". Erkan'ın kararları (2026-12-21): M6a + M6b'ye bölünme;
`mysql` küçük sabit sorgu kümesi; `.env` + `config.php`; `.bash_history`'de `mysql -p'<token>'`.

- **Değerler:**
  - Her kurulumda `secrets` ile üretilir ve `data/honeytokens.json`'da tutulur (gitignore, POSIX'te 0600).
  - Repoda yalnız yer tutucular var: `{{honeytoken:ad}}`.
- **Tuzaklar:**
  - `/etc/mysql/debian.cnf` (debian-sys-maint);
  - `/var/www/html/.env` (DB_PASSWORD, API_KEY); `config.php` bunu `parse_ini_file` ile okur;
  - deploy'un `.bash_history`'si.
- **Gerçek sistemin cevabı:**
  - SSH her token'ı ve Unix kullanıcısı olmayan MySQL hesaplarını reddeder.
  - `mysql` doğru hesap + token'ı kabul eder.
  - `/var/lib/mysql`, `SHOW DATABASES` ve `SHOW TABLES` aynı persona'dan türer.
- **Olaylar:**
  - `mirage.honeytoken.triggered`: `ssh_login`, `mysql`, `command`, `command_line`;
  - `mirage.honeytoken.read`.
  - Rapor aynı token'ı **kullanan** oturumları bağlar; okuyanlar kullanana bağlanır.
- **Erkan'ın onayı (2026-12-21):** geçerli SQL'e gerçek MySQL davranışı verilir. Koşullar:
  - olmayan tablo 1146, olmayan veritabanı 1049;
  - SHOW ve VFS aynı kaynaktan.
- **Testler:**
  - `tests/test_honeytokens.py`: 53 test (değerler, persona, okuma, mysql, SSH, inceleme düzeltmeleri);
  - `tests/test_honeytoken_report.py`: 17 test (alt ajan).
  - Tam paket: 2255 geçti, 3 atlandı.
- **Canlı deneme** (geçici config, 127.0.0.1:2298):
  - A oturumu `debian.cnf`'yi okudu;
  - B, token'la SSH denedi ve reddedildi;
  - C, `mysql`'e token'la girdi.
  - `mirage report --list` üçünü `T1` ile bağladı.
  - Geçici dosyalar (parola, token, log) silindi.

### Bağımsız inceleme (alt ajan) ve düzeltmeler

Kodu yazmamış bir alt ajan 13 bulgu verdi. Hepsi ele alındı.

| # | Önem | Bulgu | Durum |
|---|---|---|---|
| 1 | yüksek | `mysql` ifade ayırıcısı karesel: 40 KB stdin 10 s olay döngüsünü kilitliyordu | düzeltildi: doğrusal ayırıcı, 64 KB SQL sınırı (aynı girdi 0,12 s), 1 MB testi |
| 2 | orta | satır içi tekilleştirme sonraki `accepted: true`'yu düşürüyordu | düzeltildi: `mysql` cevap başına; `accepted` anlamı SPEC'te |
| 3 | orta | saldırganın kendi token'ı (`KEY=…; echo $KEY`, satır devamı) yeniden kullanım + okuma sayılıyordu | düzeltildi: satır başında oturumun önceki token'ları |
| 4 | orta | `debian-sys-maint`/`shopfront` SSH ile `nth_attempt` altında girebiliyordu | düzeltildi: Unix kullanıcısı olmayan MySQL hesabı reddedilir; `.env` token'ı için SSH testi |
| 5 | orta | sık sorgular boş: `SHOW GRANTS`, `COUNT(*)`, kapanmamış tırnak, `\g` | `SHOW GRANTS`, `COUNT(*)`, 1064, `\g` yapıldı; hash dökümü ve sistem DB tabloları BACKLOG'da |
| 6 | düşük | `-s` TTY dışında başlığı düşürmeli | düzeltildi (mysql.cc mantığı) |
| 7 | düşük | boş parola "using password: YES" | düzeltildi |
| 8 | düşük | deploy yalnız `.bash_history` tuzağına ulaşır | gerçekçi; persona kararı BACKLOG'da (Erkan) |
| 9 | düşük | yalnız okuyan oturumlar birbirine bağlanıyordu | düzeltildi: bağ yalnız kullanımı olan token'da |
| 10 | düşük | bozuk token dosyası `serve`'ü traceback ile düşürüyordu | düzeltildi: tek yükleme, çıkış 2; `--check` dosyayı okur, yazmaz |
| 11 | nit | `.tmp` dosyası eski modunu koruyabilirdi | düzeltildi: önce silinir, `O_EXCL` |
| 12 | nit | `--defaults-file` configparser ile okunuyordu | düzeltildi: mysys gibi satır satır, gerçek hata satırı |
| 13 | nit | testler: repo ve yer tutucu denetimi zayıf | düzeltildi: ham tuzak satırları denetlenir; `outputs/`/yaml'daki yer tutucu reddedilir |

Testlerde bulunan ek eksik (düzeltilmedi): `grep -r` desteklenmiyor (M6a'dan önce de vardı) → BACKLOG.

## M5: ATT&CK eşlemesi (push edildi)

- **Ne yapıldı:** `mirage report` her oturumu MITRE ATT&CK Enterprise **v20.1**'e eşler: 37 gerekçeli kural
  (`src/mirage/analysis/attack.py`, A01–A37), her teknik kuralını ve kanıtını (komut, çözülmüş yük satırı,
  giriş, indirme, `scp -t`, port yönlendirme) söyler. Metin raporunda "ATT&CK" bölümü, `--json`'da `attack`,
  `--list`'te oturum başına taktik kısaltmaları (kill-chain sırasında) ve açıklama satırı. Cowrie ve CyberLab
  loglarında aynı kodla çalışır.
- **Veri:** `scripts/import_attack.py` (stdlib) sha256'sı sabit `enterprise-attack-20.1.json`'dan yalnız
  kurallardaki 37 tekniği `src/mirage/analysis/attack_v20.1.json`'a (5,5 KB) yazar; sürüm, sha256 ve MITRE
  notu dosyanın başlığında. Wheel dosyayı içeriyor (kontrol edildi). MITRE telif notu README'de.
- **Plandan farklar:** kurallar YAML yerine Python'da (argüman/yol/yönlendirme anlamı gerekiyor); v20.1'de
  Defense Evasion → Stealth + Defense Impairment; iptal edilmiş kimlikler yerine güncelleri (T1685.006, T1686,
  T1685, T1690). Ayrıntı SPEC §11 M5 "Uygulama".
- **Config:** `analysis.attack` (true), `analysis.attack_guessing_min_failures` (3).
- **`features.split_pipeline`:** ayırıcıyı da döndürür; `2>&1` / `&>` içindeki `&` artık ayırıcı değil;
  uzun satırlarda regex ile doğrusal zaman.
- **CyberLab ölçümü:** 2020-02-29 (71 172 oturum) ilk 10 teknik tablosu README'de; 2019-10-25'te de
  kontrol edildi. Bir gün 9–13 sn.
- **Kabul:**
  - `bot_sim` oturumu (test + elle canlı koşu): T1078.003, T1082, T1105, T1222.002, T1070.003, her biri
    komut ve kural kimliğiyle.
  - Cowrie ve CyberLab fixture'ları beklenen kümeleri üretir.
  - Veri dosyası testleri (sürüm, sha256, telif notu, tekniklerin varlığı, taktik alt kümesi).
  - Kaçış testleri (ANSI, BEL).
  - `analysis/` ağ modülü import etmez (AST testi).
  - Düşmanca 2000 satırlık oturum < 2 sn (ölçülen en kötü ~0,2 sn).
  - Tam paket: 2185 geçti, 3 atlandı; ruff temiz.

### Bağımsız inceleme (alt ajan) ve düzeltmeler

Güvenlik hatası bulunmadı (kaçış, çevrimdışılık, bozuk girdi sağlam). Düzeltilen bulgular:
- **Orta:** motor her curl/wget URL'sini indirme olarak loglar; `curl ifconfig.me` sahte T1105 üretiyordu.
  Artık IP-öğrenme servisi ve yolsuz host sayılmaz. Tekilleştirme kesilmiş metin üzerinden değil, komutun
  getirdiği host kümesiyle yapılır (tftp ve uzun URL'de çift sayım giderildi).
- **Orta:** `cat /etc/*` tek komuttan 6 teknik üretiyordu. Glob'lu yol artık en az 3 harflik sabit kök
  ister (`/etc/*release` evet, `/etc/*` hayır).
- **Orta:** düşmanca uzun yol/glob'larda 6,5–21,8 sn. Basit komut başına uzun kelime kısaltma (sonu
  kesilmez), glob parçası ≤ 32 karakter ve hızlı `split_pipeline` ile en kötü durum ~0,2 sn; test 2 sn.
- **Düşük:**
  - `sh -c 'cd …'` sonraki satırlara sızıyordu.
  - Ekleme (`>>`, `tee -a`) log/geçmiş silme sayılıyordu.
  - `unset HISTSIZE`, `pkill -f stratum+tcp://`, `shutdown -c`, `iptables -N/-Z` yanlış pozitifleri.
  - Eksik wget/curl değer seçenekleri (`-D`, `--cacert`…).
  - `/bin/busybox wget`, `sudo -u root …`, `timeout 10 …` sarmalayıcıları kaçırılıyordu.
  - Yalın `cd` artık ev dizini sayılıyor.
  - `/root/.config/systemd/user` eklendi.
  - Port yönlendirme etiketi nötr ("port forwarding request").
- **Test kalitesi:**
  - `--list` taktik testi her zaman doğru olan bir `or` içeriyordu; artık tam listeyle karşılaştırıyor.
  - Hostile testi SPEC'teki 2 sn sınırıyla uyumlu ve dört durumla çalışıyor.
- **Not olarak kalan:**
  - `direct-tcpip` için T1572 seçildi; T1090 da okunabilir (SPEC'te not).
  - Kural kapsamı bilinçli olarak dar (ör. `curl … | sh` yalnız A19 + A20 olur).

## M3b eki: `14e5edf` (push edilmedi)

- Ctrl+C LLM akışını keser: `LLMService.until_interrupted` üretimi bir görev olarak çalıştırır, terminali
  (`WATCH` sözde fd'si) izler; Ctrl+C'de akış iptal edilir (`aclosing` ile HTTP akışı kapanır), `^C` basılır,
  `$?` 130, `mirage.llm.call` `outcome: interrupted`, kesilen kısım önbelleğe ve oturum geçmişine girmez.
  PTY'siz exec kanallarında Ctrl+C yok (SSH `signal` isteği modellenmez, BACKLOG).
- ASCII olmayan komut (homoglif, sıfır genişlikli karakter) LLM'e hiç gitmez (`plain_command`).
- BACKLOG'a **"İnternete açmadan önce şart"** bölümü: kaynak IP başına LLM bütçesi, `| sh` ile LLM çıktısının
  yeniden çalıştırılmasında derinlik sınırı, adalet/kuyruk, log döndürme/KVKK, deploy sıkılaştırması vb.

## M4: sınıflandırıcı + `mirage report` (push edilmedi)

- **`analysis/features.py`:** mirage JSONL, Cowrie JSONL (v2.0–2.2 `b'…'` sürüm, ana dal `duration_ms`,
  `client.fingerprint`), `.gz` ve CyberLab veri seti biçimini okur; satır/alan/oturum başına sınırlar.
  Oturum = bağlantı, kanallar `channel_id` ile ayrı (B2). Özellikler: komutlar arası düşünme aralığı
  (mirage'da `çıktı zamanı − latency_ms`), tuş parçaları, bracketed paste, Tab, ok/backspace, pencere boyutu
  değişimi, PTY'siz exec, ilk satırdaki zincir, keşif (önceki çıktıya bağlı adım), düzeltilen yazım hatası.
- **`analysis/classifier.py`:** R1 zamanlama, R2 tuş vuruşu, R3 istemci banner'ı, R4 davranış; her kural
  `bot`/`human`/`n/a` + gerekçe. Ağırlıklı oy; uygulanabilir kural < 2 veya eşitlik → `unknown` (B5).
  Bayraklar: `auth_only` (B3), `forwarding_attempt`, `injection_attempt`, `llm_agent_candidate` (B5).
- **`analysis/report.py` + `mirage report <id>|--list [--json] [--log] [--limit]`:** saldırgandan gelen her
  metin `render.escape_terminal`'dan geçer; JSON `ensure_ascii`. `config.yaml` `analysis` bölümü (eşikler,
  ağırlıklar, kütüphane listesi).
- **`scripts/bot_sim.py` (paramiko):** ayrı bağlantıda yanlış şifre + doğru şifreyle hızlı exec payload'ı
  (`--mode exec`) ya da PTY'de satır satır yazan bot (`--mode shell`).
- **CyberLab kalibrasyonu** (iki gün, 135 584 oturum, 2522 komutlu; ayrıntı SPEC §7): R1 eşikleri
  bot < 1.5 sn, insan > 2.0 sn; R3'e Granados/CoreLab/QualysML/SNC_SSH, birebir `SSH-2.0-PUTTY` ve `SSH-`
  ile başlamayan banner; R4 keşif sezgisinin yanlış pozitifleri ayıklandı. Komutlu oturumların 2486'sı bot,
  35'i unknown, 1'i human (inceleme sonrası, R1 tek exec'i artık saymıyor).

### Kabul

| Senaryo | Sonuç |
|---|---|
| `bot_sim.py --mode exec` (canlı `mirage serve`) | **BOT**: R1 medyan 0.01 sn, R3 paramiko, R4 5 komutluk zincir + PTY'siz exec |
| Kali'den OpenSSH 10.6 ile etkileşimli oturum (betikli yazıcı, tuş tuş) | **HUMAN**: R1 medyan 9.3 sn (cv 0.33), R2 tuş tuş + backspace/Tab/boyut değişimi, R4 `cat config.php` keşfi + `sl → ls` |
| `bot_sim` yanlış şifre bağlantısı | **UNKNOWN** + `auth_only` |
| Cowrie fixture (`tests/data/cowrie_sample.json`) | libssh botu → BOT; OpenSSH etkileşimli → HUMAN (ANSI kaçışlı); Go brute-force → `auth_only` |
| CyberLab günü `mirage report --list/--log` | 526 MB açık JSON 22 sn'de okunur; libssh oturumu → BOT (R1, R3, R4) |
| Testler | `tests/test_analysis.py` (sentetik kurallar, mirage/Cowrie/CyberLab, ANSI, JSON, CLI), `tests/test_bot_sim.py` (süreç içi honeypot) |

### Bağımsız inceleme (alt ajan) ve düzeltmeler

İki alt ajan, kodu yazmamış, salt okunur; bulguların çoğunu yeniden üreterek doğruladı (ilk deneme takılıp
durdu, kapsam ikiye bölünerek yeniden başlatıldı).

**`14e5edf` (Ctrl+C):** High/Medium yok. Düzeltilenler:
- L1: Ctrl+C arka plan işine (`cmd &`) ulaşıyordu → işin LLM cevabı izlenmez, yalnız ön plan kesilir.
- L2: kesilen çağrı prompt değerlendirmesini neredeyse bedavaya yaptırıyordu → model cevap vermeye
  başladıysa promptun önbelleksiz kısmı (tahmini) token bütçesinden düşülür.
- N1: Ctrl+C ile `Blocked` aynı anda olursa `mirage.llm.blocked` kayboluyordu → neden (`__cause__`) korunur,
  olay yazılır.
- N2/N3: ikinci iptalde ya da izleme başlatılamazsa görev sızıyordu → `_settle` tüm görevler bitene kadar
  bekler; izleme `try` içinde başlar.
- N4: `state.terminal` satır sonunda sıfırlanır.

**M4 (analiz):** düzeltilenler:
- H1: `channel_type` ham basılıyordu (rapor kaçışsız) → yalnız `shell`/`exec`/`subsystem` kabul, ekranda `safe()`.
- H2: 1970 öncesi/9999 sonrası zaman, dev `latency_ms`, 400 basamaklı sayı raporu çökertiyordu → aralık
  denetimi, `_int` ≤ 2^53, `_time`/`_iso` hata yakalar.
- H3: R4 keşif/düzeltme sezgileri kötü niyetli logda saatlerce CPU yiyordu (büyüyen dize araması,
  4096 karakterlik `edit_distance`) → ad kümesi, satır başına 16 argüman, 512 karakterden uzun satır yok
  sayılır, program adı ≤ 32; özellikler raporda bir kez çıkarılır. En kötü durum oturum başına ~3.6 sn,
  log boyutuyla doğrusal.
- M1: iç içe JSON `RecursionError` → satır atlanır. M2: oturum sayısı sınırsızdı → log başına 200 000
  oturum + CLI notu. M3: bozuk `.gz`/okunamayan dosya traceback veriyordu → kaçışlı `error:`, çıkış 2.
- M4: tek exec isteği hem R1 hem R4'te oy veriyordu (aynı kanıt) → yalnız R4; `ssh host uptime` yapan
  insan artık tek kanıtla BOT değil, `unknown`.
- L1: ağırlığı 0 olan kural uygulanabilir sayılıyordu, NaN/inf ağırlık kabul ediliyordu → düzeltildi.
- L2: CLI'de 64 karakterden uzun kimlik eşleşmiyordu → önek 64'e kırpılır. L4: `bot_sim.py` sunucu
  çıktısını ham basıyordu → `escape_terminal`; bağlantı hatası traceback yerine `error:`.
- Nit: boş oturum kimliği (`""`) her oturumla eşleşiyordu → kimlik yok sayılır.

**Kalan (BACKLOG'da ya da bilinçli):** `llm_agent_candidate` aralığın "düzenli" olmasına (düşük cv)
bakmıyor (SPEC M4 bölümüyle uyumlu); 64 karakter önekini paylaşan iki oturum kimliği birleşir; gzip bombası
bellekte sınırlı ama CPU açılan boyutla doğrusal (çevrimdışı araç).

## M2c commit'leri

| Commit | İçerik |
|---|---|
| `78aa9ec` | Web yığını ref'ten: nginx 1.28.3, MySQL 8.4.13, PHP-FPM 8.5 (süreçler, dosyalar, sürüm çıktıları, `sock` dosya türü, `php` CLI) |
| `1568fe6` | Artımlı çalıştırma: motor satırı komut komut çalıştırır, çıktı bir sink'e akar; `sleep` gerçekten araya girer, Ctrl+C kalan komutları çalıştırmaz |
| `a9f11e0` | `test`/`[` builtin'leri (+ uutils `/usr/bin/test`, `/usr/bin/[`), `umask` (kullanıcıda 0002), procps `/usr/bin/kill`, `type -a` |
| `dac6675` | `systemctl` ve `ss` süreç tablosundan türetilir (öldürülen servis `inactive`/`failed`) |
| `003f836` | Bağımsız inceleme bulguları (aşağıda) |
| `b784ad2` | `docs/fingerprint.md` M2c bölümü + bu dosya |

## M3b (push edilmedi)

- **LLM istemcisi:** `engine/llm.py` (`LLMBackend` Protocol, `Usage`, `LLMService`), `engine/ollama.py`
  (`httpx2.AsyncClient`, native `/api/chat`, NDJSON akışı, `think: false` her modelde kabul — alt ajan Ollama
  kaynağından doğruladı), `tests/fakes.py` (`FakeLLM`).
- **Rotalama:** `router._fallback`: yalnız `FREE` serbest; `STATE` yalnız anlık görüntüyle
  (`engine/llmstate.py`: `processes`/`units`/`disks`), türü yoksa `unmodelled`; `NEVER` asla. Doğal dil
  argümanı (200+ karakter, 4+ kelimelik argüman, injection kalıbı) `unmodelled`.
- **Prompt (`engine/prompts.py`):** sabit önek (kurallar, persona olguları, `persona.yaml` `llm.notes`,
  canary, `llm.examples`: ref'ten `nginx -v`, `mysql --version`, `lsblk` few-shot) → oturumun önceki LLM
  cevapları → en sonda zaman, kullanıcı/cwd, durdurulan servisler, değişen yollar, anlık görüntü, komut.
  `mirage serve` açılışta öneki ısıtır.
- **Filtre (`engine/llmfilter.py`, alt ajan):** satır tamponu, 512 karakter parçası, ilk satır tutma, canary
  kayan penceresi (boşluk yok sayılır), ret/markdown/düşünme/tekrar kalıpları, kontrol karakterleri, yankı.
- **Kaynak sınırları:** `Semaphore(1)` (bekleme timeout'a dahil), timeout 20 sn, oturum başına 20 çağrı /
  8000 token, `num_predict` 150, `num_predict`'te kesilen yarım satır atılır.
- **Önbellek:** (kullanıcı, cwd, komut) → aynı cevap; reddedilen/hatalı cevap girmez, timeout'ta gösterilen
  kısım girer.
- **Injection:** her girdi satırı `engine/injection.py` (alt ajan) ile taranır → `mirage.injection.suspected`.
- **Olaylar:** `mirage.llm.call` (`outcome`, `cached_prompt_tokens`, `wait_ms` eklendi), `mirage.llm.blocked`.

### Model kararı: `qwen2.5-coder:3b`
Ölçümler `docs/bench/` (M0, sabit prompt) + M3b'de gerçek prompt (~1220 token önek) ile:

| | qwen2.5-coder:3b | qwen3:4b-instruct | qwen3:4b |
|---|---|---|---|
| Üretim hızı | ~19 tok/s | ~13.8 tok/s | ~14 tok/s |
| 150 token'lık cevap (sıcak) | ~9 sn | ~12.8 sn | ~10.7 sn |
| Soğuk ısınma (gerçek önek) | ~12 sn | ~16.6 sn | — |
| Biçim | terminal benzeri, çoğu kez kendiliğinden durur | komutu tekrar yazar, kod çiti, `0 0 0…` tekrarı | `think: false` iken bile yüksek sesle düşünür |
| Gerçek prompt ile | `pidof mysqld` → 1102 (doğru), `nginx -t` doğru | `Installed: (none)` (olguyla çelişki), tekrar → filtre reddi | elendi |

Gerekçe: en hızlı (gecikme saldırganın gördüğü şey), filtreye en az takılan ve persona olgularına en sadık
model. Zayıf yanı: biçim ayrıntıları (`dpkg -l` başlığı, `Listing... Done`) bazen eksik; BACKLOG.

### Değer seçimi (ölçüme göre)
- `num_predict` 150: 19 tok/s'te ~8 sn üretim; daha uzunu saldırgana "yavaş komut" olarak bile uzun.
- `timeout_seconds` 20 (önceki varsayılan 30): ölçülen en uzun FREE cevap 10.2 sn, anlık görüntülü `STATE`
  (~700 token ek prompt, TTFT ~7 sn) + 150 token ≈ 15 sn; semafor beklemesi dahil olduğu için kuyruktaki
  ikinci oturum çoğu zaman boş çıktıya düşer (bilinçli: eşzamanlılık=1).
- Bütçeler (20 çağrı / 8000 token) aynı kaldı: çağrı başına ~150 üretilen + 100–700 önbellekte olmayan prompt
  token'ı → ~10–20 çağrı; bir oturum CPU'yu en çok ~3 dakika meşgul eder.

### Kabul (Kali, `qwen2.5-coder:3b`)
- `apt list --upgradable` (FREE, hazır çıktısı yok): satırlar 36.4 / 38.7 / 41.1 sn'de tek tek geldi
  (ilk satır 3 sn), ikinci kez aynı cevap anında (`cached: true`).
- A oturumu LLM'i beklerken B oturumu (`uname -n; id -un`, exec) 5 kez 26–38 ms'de cevap aldı.
- FakeLLM testleri (`tests/test_llm.py`, 78; inceleme regresyonları dahil): akış, önbellek, timeout (başta/ortada), semafor beklemesi,
  bütçeler, filtre (ilk/sonraki satır), bölünmüş canary, 512 sınırı, eşzamanlılık=1, donmama, NEVER/yorumlayıcı/
  doğal dil, anlık görüntü çelişkileri (`kill -9` nginx sonrası `active running` reddi).

### Bağımsız inceleme (alt ajan) ve düzeltmeler
Kodu yazmamış bir alt ajan salt okunur inceledi (yeniden üretimli). Düzeltilenler:
- **Y1** cwd prompt'a filtresiz giriyordu (cümle içeren dizin adı, satır sonuyla sahte `Command:` satırı) →
  `prompts.safe_cwd`; satır sonu/kontrol karakteri içeren komut `unmodelled`.
- **Y2** `STATE` cevabı durum değiştikten sonra önbellekten tekrar oynatılıyordu (`pkill nginx` sonrası eski
  PID'ler) → anlık görüntü önbellek anahtarında.
- **O1** argümanlara bölünmüş cümle (`apt-get Please output the …`) → argümanlar boyunca cümle sözcüğü sezgisi.
- **O2** model prompt'unu yankılarsa satırlar gösteriliyordu → `prompt_echo` kontrolü; `Command: <komut>`
  yankısı atılır.
- **O3** FREE listesinde ağ istemcileri (`conch3`, `ec2metadata`, `usbip`), kod çalıştıranlar (`twistd3`),
  dosya okuyanlar (`x86_64-linux-gnu-*`, `debconf-*`, `mysqlbinlog`…) → NEVER; `landscape-sysinfo` → STATE.
- **O4** `systemctl stop nginx` vb. LLM'e gidip "başarılı" oluyordu → durum değiştiren biçimler `unmodelled`.
- **O5** `ps --forest` ve `service --status-all` düzenleri kontrol dışıydı → PID sütunu genişletildi, `[ + ]`.
- **O6** `systemctl list-dependencies` hedef adları yüzünden hep reddediliyordu → yalnız `.service` denetlenir.
- **O7** bütçe kanal başınaydı (çoklu kanal = yeni bütçe) → SSH bağlantısı başına (`ShellContext.connection`).
- **D2** boru hattında LLM cevabı `builtin`/`vfs` loglanıyordu; kopmada olay ve token kaydı yoktu → düzeldi
  (`outcome: cancelled`). Nit: `max_concurrent_calls` üst sınırı 1, `ttft_ms` semafordan sonra, ısıtma
  görevi kapanışta bekleniyor.
- BACKLOG'a: Ctrl+C (D1), stderr/çıkış kodu (D4), `| sh` geri beslemesi (D5), adalet/kuyruk sınırı (D6).

## M3a (push edildi)

- **Program listesi:** `programs.tsv`: ref'teki 1860 `/usr/bin`, `/usr/sbin`, `/etc/alternatives` girdisi
  (tür, mod, sahip, boyut, mtime, link hedefi, Debian paketi; `scripts/import_programs.py`). coreutils'in
  115 programının hepsi; GNU ikizleri (`/usr/bin/rm` → `gnurm`, `true` → `gnutrue`) GNU `--version` metniyle.
- **LLM sınıfları (`engine/llmpolicy.py`):** pakete göre `NEVER`/`STATE`/`FREE`. Karşılanmayan `NEVER`
  programı yeni **`unmodelled`** rotasına düşer: boş çıktı, LLM'e asla gitmez (ör. `chmod -R`, `df --total`).
- **`ss` (`handlers/sockets.py`):** `sockets.tsv` (ref'te root ile `ss -an`/`-anp`, persona süreçlerine
  eşlenmiş; `scripts/import_sockets.py`) + oturum durumu. iproute2 6.19'un sütun algoritması; ref çıktılarıyla
  bayt bayt doğrulandı (`docs/fingerprint.md` "ss (M3a)"). Hazır `ss -tulpn` çıktısı ve `ProcessFact.listen`
  bu modelle değiştirildi. `ps` comm adları ref'teki gibi (`php-fpm8.5`, `networkd-dispat`, `chronyd-starter`).
- **VFS programları (alt ajan):** `find` (GNU findutils 4.10), `sort`/`uniq`/`cut`/`tr` (uutils), ref'te
  ölçülen hata metinleriyle; desteklenmeyen seçenek `unmodelled`.
- **Ölçüm:** `qwen3:4b-instruct` bench'e eklendi (`docs/bench/`): 13.8 tok/s, tekrar ve kod çiti → elendi;
  varsayılan model `qwen2.5-coder:3b` kalır. Timeout / `num_predict` gerekçesi M3b'de.
- **Toplama:** `collect_ref_root.sh` (root, salt okunur; arşiv `mktemp -d` dizininde, eski arşiv önce
  silinir, `tar` hatasında çıkış kodu 1).
- **Commit'ler:** `ffaf97d` (kod, veri, testler), `0dc06b1` (dokümanlar), son commit: otomatik güvenlik
  incelemesi düzeltmeleri (`find` glob'u doğrusal eşleyici: `*a*a…*b` regex'le saatler sürüyordu; `tr` set2
  açılımı set1 uzunluğuyla sınırlı; komut çalıştıran programlar ve `ip netns/vrf exec` `NEVER`),
  `outputs/ss_tulpn.txt` silindi, `persona.yaml`'daki 86 fazlalık program girdisi kaldırıldı (yükleyici artık
  `programs.tsv`'deki bir yolu yaml'da reddeder), `docs/BACKLOG.md`.

## M3 öncesi düzeltmeler (push edildi)

| Commit | İçerik |
|---|---|
| (yeniden yazım) | `origin/main..HEAD` arasındaki 28 commit'in yazar/committer e-postası `187442291+cyb3rkan@users.noreply.github.com` oldu; ağaçlar, mesajlar ve tarihler aynı (doğrulandı). Yedek: `backup/pre-email-fix` |
| `a7cd7b0` | `AGENTS.md` silindi, `.gitignore`'a eklendi |
| `8876adc` | Persona kernel'i 7.0.0-48; `boot_time` ref'in `dpkg.log`'una göre 2026-12-12 13:30 UTC; `/boot` ve `/usr/lib/modules` ref'ten |
| `286ca46` | `test_max_auth_tries_disconnects_like_openssh` duvar saatine bağlı değil (gecikmeler 0, log yoklama yerine `Honeypot.stop()`) |
| `e9789eb` | SPEC: durumdan türetilen programlar LLM'e serbest metin için gitmez (5.3.4, M3, §14); Faz 2 `debian.cnf` honeytoken'ı |
| (bu commit) | STATUS.md |

## Bağımsız inceleme (M2c, alt ajan)
1. **Yüksek:** uyku sırasında bağlantı koparsa satır ve IOC'leri (wget URL) log'a düşmüyordu → düzeltildi
   (`EngineShell.cancelled()`, `session._log`).
2. **Orta:** `php -h` gibi seçenekler `pending`'e (M3'te LLM) gidiyordu, kural 8 → BLOCKED program asla
   `pending` olmaz.
3. **Orta:** `test_services` gerçek saate bağlıydı → sabit saat.
4. **Düşük:** Ctrl+C sonrası gösterilmeyen tamponlu çıktı sonuçta kalıyordu → atılıyor; tamponlu
   bağlamlarda yan etkiler `docs/fingerprint.md`'de.
5. **Düşük:** `systemctl status 'a b'` gibi geçersiz birim adları → `pending`.
6. **Nit:** gerçek zamanlı sinyaller systemd adıyla (`RTMIN+n`).

## M3 için hazır olanlar
- `EngineShell.run(line, sink)`: her komut/pipeline sonrası `await out.flush()` çıktıyı sink'e (SSH oturumu)
  sırasıyla gönderir. Program fonksiyonları `async` olabilir (`router._call` bekler). LLM handler'ı satır
  geldikçe `out.out(satır)` + `await out.flush()` yapacak; Ctrl+C sink'te `Interrupted` olarak yükselir ve
  satırın kalanı durur.
- Yönlendirme, boru hattı ve `$(...)` içindeki çıktı tamponlanır (bash'te de dosyaya/boruya gider).
- `Route.PENDING`: bugün LLM'e gidecek komutların işareti (ör. `systemctl status cron`, `ps auxf`);
  `Route.UNMODELLED` asla LLM'e gitmez (M3a).
- **M3 tasarım kuralı (SPEC 5.3.4):** `ss`, `systemctl`, `ps`, `ip`, `df`, `free`… gibi durumdan türetilen
  programlar LLM'e serbest metin için gitmez; `ss` için en az `-tln`, `-tlnp`, `-an`, `-s` handler'da
  karşılanacak. (Güncel karar: `ss` M3a'da handler'a alındı; kalan `STATE` `pending`'leri M3b'de 5.3.4'e
  göre ele alınır, biçim handler'ları `docs/BACKLOG.md`'de.)

## Açık konular
- systemd `Restart=` modellenmez; ölen nginx worker'ı yeniden doğmaz.
- Diğer SSH entegrasyon testleri hâlâ `wait_for_event` (5 sn) ve `connect` (10 sn) duvar saati bütçeleri
  kullanıyor; yük altında 120 tekrarda sorun görülmedi, CI'da kırılırsa aynı yöntemle (`hp.stop()`)
  düzeltilir.
- Ref VM: kernel 7.0.0-48, hostname web-prod-02, web yığını kurulu; probe birimi (`mtest`) kaldırıldı.
