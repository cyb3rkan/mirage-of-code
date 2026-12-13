# Proje durumu — mirage-of-code

Son güncelleme: 2026-12-13. Tam plan: `docs/SPEC.md` §10. Ref ile ölçülen farklar: `docs/fingerprint.md`.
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
| M3b (LLM istemcisi, prompt, çıktı filtresi, guardrail'ler) | ⏳ sıradaki (yeni oturum) | `STATE` sınıfında `pending` kalanlar SPEC 5.3.4'e göre, olmazsa `unmodelled` |
| M3c (ön üretim, kabul testleri) | ⏳ | |
| M4 (rapor + sınıflandırıcı) | ⏳ | M3b'den sonra; kapsamı dar milestone'lar |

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

## M3a (push edilmedi)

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
  karşılanacak. Bugün `pending` olan bu düzenler M3'te ilk iş handler'a alınmalı.

## Açık konular
- systemd `Restart=` modellenmez; ölen nginx worker'ı yeniden doğmaz.
- `ss` yalnızca `-tulpn` harfleriyle; diğer düzenler `pending` (M3'te handler, yukarıda).
- `/usr/lib/modules/<sürüm>/` ve `/boot/grub/` içleri boş (yalnızca dizinler ref'ten).
- Diğer SSH entegrasyon testleri hâlâ `wait_for_event` (5 sn) ve `connect` (10 sn) duvar saati bütçeleri
  kullanıyor; yük altında 120 tekrarda sorun görülmedi, CI'da kırılırsa aynı yöntemle (`hp.stop()`)
  düzeltilir.
- Ref VM: kernel 7.0.0-48, hostname web-prod-02, web yığını kurulu; probe birimi (`mtest`) kaldırıldı.
