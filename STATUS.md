# Proje durumu — mirage-of-code

Son güncelleme: 2026-12-12. Tam plan: `docs/SPEC.md` §10. Ref ile ölçülen farklar: `docs/fingerprint.md`.

## Milestone'lar

| Milestone | Durum | Not |
|---|---|---|
| Hazırlık, M0 (iskelet, CI, ölçüm) | ✅ | |
| M1 (SSH sunucusu) | ✅ | K1 ssh-audit/nmap karşılaştırması `docs/fingerprint.md`'de |
| M2a (motor iskeleti) | ✅ | |
| M2b (persona, bot payload sözdizimi) | ✅ | inceleme düzeltmeleri `304b517` |
| M2c (web yığını, artımlı çalıştırma, builtin'ler, servis modeli) | ✅ commit'lendi, **Erkan'ın onayını bekliyor** | aşağıda |
| M3 (LLM yedeği, guardrail'ler, ön üretim) | ⏳ başlamadı (yeni oturumda) | |
| M4 (rapor + sınıflandırıcı) | ⏳ | |

## M2c commit'leri (push edilmedi)

| Commit | İçerik |
|---|---|
| `8ee8f14` | Web yığını ref'ten: nginx 1.28.3, MySQL 8.4.13, PHP-FPM 8.5 (süreçler, dosyalar, sürüm çıktıları, `sock` dosya türü, `php` CLI) |
| `c47388a` | Artımlı çalıştırma: motor satırı komut komut çalıştırır, çıktı bir sink'e akar; `sleep` gerçekten araya girer, Ctrl+C kalan komutları çalıştırmaz |
| `d2fc6be` | `test`/`[` builtin'leri (+ uutils `/usr/bin/test`, `/usr/bin/[`), `umask` (kullanıcıda 0002), procps `/usr/bin/kill`, `type -a` |
| `d858462` | `systemctl` ve `ss` süreç tablosundan türetilir (öldürülen servis `inactive`/`failed`) |
| (fix) | Bağımsız inceleme bulguları (aşağıda) |
| (docs) | `docs/fingerprint.md` M2c bölümü + bu dosya |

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
- `Route.PENDING`: bugün LLM'e gidecek komutların işareti (ör. `systemctl status cron`, `ss -s`, `ps auxf`).

## Açık konular
- `AGENTS.md`: 2026-12-12 16:49'da repoda belirdi (CLAUDE.md'nin kopyası), ajan tarafından oluşturulmadı,
  commit'lenmedi. Erkan karar verecek.
- systemd `Restart=` modellenmez; ölen nginx worker'ı yeniden doğmaz.
- `ss` yalnızca `-tulpn` harfleriyle; diğer düzenler `pending`.
- Ref VM: kernel 7.0.0-48, hostname web-prod-02, web yığını kurulu; probe birimi (`mtest`) kaldırıldı.
