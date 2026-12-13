# Proje durumu — mirage-of-code

Son güncelleme: 2026-12-14. Tam plan: `docs/SPEC.md` §10. Ref ile ölçülen farklar: `docs/fingerprint.md`.
Bekleyen gerçekçilik işleri: [`docs/BACKLOG.md`](docs/BACKLOG.md) (M4'ten sonra, gerçek saldırgan verisine göre).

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
| M3b (LLM istemcisi, prompt, çıktı filtresi, guardrail'ler) | ✅ commit'lendi, Erkan'ın onayı bekleniyor | aşağıda |
| M3c (ön üretim) | ↪ `docs/BACKLOG.md` | Erkan'ın kararı: M3b'den sonra doğrudan M4 |
| M4 (rapor + sınıflandırıcı) | ⏳ sıradaki | kapsamı dar |

Not: commit e-postaları noreply adresine çevrildiği için (aşağıda) M2b ve öncesinin hash'leri değişti.
Eski hash'ler yalnızca `backup/pre-email-fix` dalında geçerlidir.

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
