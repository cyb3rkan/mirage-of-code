# SSH parmak izi: ref-ubuntu ↔ mirage

> M1 kabul kriteri (SPEC §5.1, §9): honeypot'un SSH parmak izi ref-ubuntu ile **neredeyse aynı**,
> farklar burada belgelenmiş olmalı. Ölçüm tarihi: 2026-12-10.

## Nasıl ölçüldü

| Ölçüm | Yöntem | Ham veri |
|---|---|---|
| Banner + KEXINIT | Tek TCP bağlantısı; banner okunur, istemci banner'ı gönderilir, sunucunun şifresiz KEXINIT paketi ayrıştırılır (anahtar değişimi yapılmaz) | `data/raw/ref-ssh-kexinit.json` (git dışı) |
| Auth yöntemleri, başarısız şifre gecikmesi, MaxAuthTries | paramiko, tek bağlantı, var olmayan kullanıcı + bilerek yanlış şifreler | `data/raw/ref-ssh-auth-probe.json` (git dışı) |
| RSA host key boyutu | `asyncssh.get_server_host_key` | — |

ref-ubuntu kısa sürede çok bağlantıya kesintili yanıt veriyor (bağlantı hızı sınırı olabilir —
ör. `ufw limit` veya OpenSSH `PerSourcePenalties`); ölçümler bu yüzden tek bağlantıyla yapıldı.

Otomatik karşılaştırma: `tests/test_ssh_server.py::test_banner_and_kexinit_match_persona`.
Elle karşılaştırma (Kali, `ssh-audit` kurulu olmalı):

```bash
ssh-audit 10.40.40.10          > ref.txt
ssh-audit -p 2222 127.0.0.1    > mirage.txt
diff ref.txt mirage.txt
nmap -p 2222 --script ssh2-enum-algos,ssh-hostkey,ssh-auth-methods 127.0.0.1
```

## K1 durumu

- **nmap `ssh2-enum-algos`, `ssh-auth-methods` (Kali → honeypot, 2026-12-10):** aşağıdaki tabloyla aynı; tek
  fark Windows'ta sntrup761/umac yokluğu.
- **ssh-audit karşılaştırması: henüz yapılmadı.** Kali'de `ssh-audit` komutu bulunamadı (`dpkg` paketi yok,
  PATH'te yok); geçici `uvx ssh-audit` çalıştırması da bu ortamda onay gerektirdi. Çalıştırılınca ham çıktılar
  `data/raw/ssh-audit-{ref,mirage}.txt`'ye, özet buraya eklenecek.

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

### Düzeltilen sızıntı — ssh.com host key algoritmaları
AsyncSSH, varsayılan olarak RSA host key için `ssh-rsa-sha224@ssh.com`, `ssh-rsa-sha256@ssh.com`,
`ssh-rsa-sha384@ssh.com`, `ssh-rsa-sha512@ssh.com` ve SHA-1 `ssh-rsa` da sunar; `rsa-sha2-256/512`
sırası da OpenSSH'ın tersidir. OpenSSH bunları asla sunmaz: `nmap ssh2-enum-algos` ile anında
fark edilen bir AsyncSSH izi. `signature_algs` parametresi bu listeyi filtrelemez.
Çözüm: `ssh/algorithms.py::restrict_host_keypairs` her anahtar çiftinin `host_key_algorithms`
listesini persona'daki listeyle ve sırayla sınırlar. Test bunu korur.

## Bilinen, henüz taklit edilmeyen davranışlar

| Davranış | ref-ubuntu | mirage | Plan |
|---|---|---|---|
| `PerSourcePenalties` / bağlantı hızı sınırı | Çok bağlantı yapan kaynak geçici olarak yanıt alamıyor | yok | Faz 2 (internete açılmadan önce değerlendirilecek) |
| `direct-tcpip` (ssh -L / -D / -W) | `AllowTcpForwarding` varsayılan açık → gerçekten bağlanır | Persona `AllowTcpForwarding no` → OpenSSH'ın bu ayardaki yanıtı: `open failed: administratively prohibited: open failed` (serverloop.c). Asla bağlanmaz | Kasıtlı (güvenlik kuralı 3); persona hikâyesi: yönetici forwarding'i kapatmış |
| Agent / X11 forwarding istekleri | reddedilir/kabul edilir | reddedilir, **ama loglanamıyor** (AsyncSSH bu istekler için kanca sunmuyor) | Bilinen eksik |
| Geçersiz kullanıcı vs geçerli kullanıcı zamanlaması | OpenSSH sabit gecikmeye çalışır | tüm kullanıcılar aynı gecikme | — |
| Etkileşimli giriş: MOTD, `Last login`, bracketed paste dizileri, Tab tepkisi | ref'ten toplanacak | MOTD boş, `Last login` yok; bracketed paste bash 5.x varsayımıyla | M2 (`collect_ref.sh`, `script` kaydı) |
