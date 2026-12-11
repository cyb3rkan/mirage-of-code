# mirage-of-code — Ajan Kuralları

LLM destekli, orta/yüksek etkileşimli SSH honeypot'u. Saldırgana sahte bir Ubuntu kabuğu sunar (statik çıktı
önce, LLM son çare), oturum sonunda saldırganı gerekçeli olarak sınıflandırır (bot / insan / LLM ajanı adayı).
**Tam spesifikasyon: `docs/SPEC.md`** — bir milestone'a başlamadan önce ilgili bölümleri oku.

## Dil
- Kod, yorumlar, commit mesajları, README: **İngilizce**.
- Kullanıcıya açıklamalar, milestone özetleri, `docs/SPEC.md`, bu dosya: **Türkçe** (doğru Türkçe karakterlerle).

## Çalışma kuralları
Proje sahibi Erkan (GitHub `cyb3rkan`), siber güvenlik odaklı bilgisayar mühendisliği öğrencisi. Kodu ajan yazar,
Erkan inceleyip öğrenir.
1. **Her oturumda bir milestone** (SPEC §10). Sırayı atlama; bir milestone bitmeden sonrakine başlama;
   sonraki adım için Erkan'ın onayını bekle.
2. **Milestone sonunda Türkçe özet:** eklenen/değişen dosyalar ve görevleri; yeni kavramlar ve kütüphaneler
   (kısa, örnekli); nasıl çalıştırılıp test edileceği (komutlarla); bilinen eksikler; "Varsayımlar" başlığı.
3. **Küçük, hedefli değişiklikler.** Çalışan bir şeyi kırma, gereksiz refactor yapma.
4. **Commit:** her milestone sonunda anlamlı commit(ler) at, **push etme** — push'u Erkan inceleme sonrası yapar.
5. **Bağımlılık eklemeden/kaldırmadan önce sor.** SPEC §4 dışındaki paketler onaysız eklenmez.
6. **Bir şey silmeden önce sor.**
7. **Belirsizlikte sor.** Varsayım yaptıysan özette açıkça yaz.
8. AsyncSSH, Ollama, bashlex API ayrıntılarını **resmi dokümandan doğrula**; SPEC'teki ipuçları yön gösterir.
9. `exercises/` Erkan'ın kişisel alıştırmalarıdır: dokunma, `src/` içinden import etme.
10. Cowrie / DECEIVE referans kodları **sadece okunur**, çalıştırılmaz.
11. Güvenlik kuralları (aşağıda) hiçbir koşulda gevşetilmez.

## Çalışma verimi
- Geliştirirken sadece değişen modülün testlerini çalıştır; tam paketi (`pytest -n auto`) commit'ten önce bir kez.
- Birbirinden bağımsız ve farklı dosyalara dokunan işlerde alt ajan kullan (ör. ref'ten toplama ile test yazımı).
  Aynı dosyalara dokunan işleri paralelleştirme.
- Her milestone sonunda kodu yazmamış bir alt ajana bağımsız güvenlik + tutarlılık incelemesi yaptır; bulgular özete.
- Milestone özetinde alt ajan kullanılıp kullanılmadığını ve ne için kullanıldığını belirt.

## Ortam
- Windows 11 + PyCharm, PowerShell 7. Proje: `D:\Cyber Security Project\Projects-2\mirage-of-code`.
- Python 3.12 (uv yönetir), paket `mirage` (`src/mirage/`), CLI `mirage`.
- Ollama Windows'ta yerel: `http://localhost:11434`, native API `/api/chat`.
- ref-ubuntu (Ubuntu 26.04, Hyper-V): `ssh ubuntu@10.40.40.10`. PowerShell'de `<` yok → `scp` + `ssh` kullan.
- Kali (WSL, mirrored) = saldırgan makine: honeypot'a `127.0.0.1:2222`; `ssh-audit`, `nmap` buradan.
- CI: GitHub Actions, `ubuntu-latest` + `windows-latest`. Üretim Linux.

## Mimari kurallar (ihlal edilmez)
1. `engine/` asla `ssh/` import etmez; motor testleri SSH olmadan çalışır.
2. LLM `LLMBackend` Protocol'ü arkasındadır; testler `FakeLLM` kullanır, Ollama/ağ gerektirmez.
3. `analysis/` oturum sırasında çalışmaz; log'lardan offline çalışır (mirage + Cowrie JSONL).
4. Konfigürasyon sadece `config.yaml`'dan (pydantic). Kodda sabit port/şifre/model adı yok.
5. Tüm olaylar `storage/events.py` üzerinden (Cowrie uyumlu JSONL). Başka `print`/dosya log'u yok
   (`logging` ile debug hariç).
6. Persona tek doğruluk kaynağıdır (hostname, kernel, IP, kullanıcılar, dosyalar, hata metinleri).
7. Sanal dosya sistemi tamamen **bellek içinde**; saldırgan yolları **`PurePosixPath`** ile işlenir, asla gerçek
   bir yola çevrilmez.
8. Operatör ekranına giden saldırgan kaynaklı **her** metin `render.py`'den geçer: `mirage report`, konsol
   logging (`render.SafeFormatter`; AsyncSSH logları ve traceback'ler dahil), debug çıktısı. Saldırganın kendi SSH
   terminaline giden motor çıktısı ham kalır (bash gerçekçiliği; orası operatör ekranı değil). Faz 2 web paneli:
   şablonlarda HTML autoescape zorunlu, saldırgan verisi asla `|safe`/`Markup` ile işaretlenmez.
9. LLM istemcisi: `httpx2.AsyncClient` + Ollama native API, satır tamponlu stream. Senkron istemci yok.

## Platform kuralları
- Kod Windows ve Linux'ta aynı çalışır. Dosyalar `encoding="utf-8"` ile açılır.
- Dosya izinleri (`chmod 0o600`) sadece POSIX'te; Windows'ta atla.
- `loop.add_signal_handler` kullanma (Windows'ta yok); kapanışı `KeyboardInterrupt` ile ele al.
- Satır sonları LF (`.gitattributes`); `.sh` dosyaları CRLF içeremez.

## Güvenlik kuralları (kesin)
1. Saldırgan girdisi **asla çalıştırılmaz**: `subprocess`, `os.system`, `eval`, `exec`, shell çağrısı yok.
2. Gerçek dosya sistemine erişim yok; path traversal testleri zorunlu.
3. Saldırgan girdisinden dışa ağ bağlantısı yok: `wget`/`curl` URL'leri sadece loglanır; port yönlendirme,
   `direct-tcpip`, agent, X11 reddedilir.
4. Varsayılan bind `127.0.0.1`. `0.0.0.0` sadece bilinçli config ile — Windows'ta LAN'a açar (Defender
   Firewall'da public ağa izin verme), WSL mirrored modda da Linux servisleri LAN'da görünür.
5. Root/Administrator olmayan kullanıcıyla çalışır.
6. Gizli değerler repoya girmez: `config.yaml`, `data/host_keys/`, `data/raw/`, `data/logs/` `.gitignore`'da.
7. LLM prompt'una gerçek sistem bilgisi (Windows, Kali, WSL, Hyper-V, gerçek IP/kullanıcı) girmez — sadece persona.
8. Yorumlayıcılar (`python`, `perl`, `php`, `node`...) ve doğal dil argümanları LLM'e gitmez.
9. Kaynaklar sınırlı: girdi uzunluğu, overlay, log baytı, LLM bütçesi/timeout/eşzamanlılık=1, bağlantı sayısı.

## Sık komutlar (PowerShell)
```powershell
uv sync                                  # bağımlılıkları kur / eşitle
uv run mirage --help                     # CLI
uv run mirage serve                      # honeypot (config.yaml)
uv run pytest -n auto                    # tam test paketi (paralel, pytest-xdist)
uv run pytest tests/test_engine.py -q    # geliştirirken: sadece değişen modülün testleri
uv run ruff check; uv run ruff format --check
uv run ruff format                       # biçimlendir
uv run python scripts/bench_llm.py --models qwen3:4b,qwen2.5-coder:3b
git status; git diff                     # commit öncesi kontrol (push yok)
```
```bash
# Kali (saldırgan makine)
ssh -p 2222 root@127.0.0.1
ssh-audit -p 2222 127.0.0.1
nmap -p 2222 --script ssh2-enum-algos,ssh-hostkey 127.0.0.1
```
