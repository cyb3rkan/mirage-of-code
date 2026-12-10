# Linux kurulumu (üretim)

> Üretim platformu Linux'tur (SPEC §2). Bu belge honeypot'u bir Linux sunucuda **ref-ubuntu ile aynı SSH
> parmak iziyle** çalıştırmak için gereken adımları toplar. Windows yalnızca geliştirme içindir.
> Güvenlik kuralları (CLAUDE.md) burada da geçerlidir: root olmayan kullanıcı, varsayılan bind `127.0.0.1`.

## 1. Sistem paketleri

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends git nettle-dev cmake ninja-build build-essential
```

`nettle-dev` → AsyncSSH'ın `umac-*` MAC'leri için libnettle (ctypes ile yüklenir).

## 2. liboqs derlemesi (sntrup761 için zorunlu)

Ubuntu liboqs'u paketlemiyor. **Bu adım atlanırsa** honeypot `sntrup761x25519-sha512` ve
`sntrup761x25519-sha512@openssh.com` olmadan açılır; KEX listesi OpenSSH 10.2'den farklı olur ve
`ssh-audit`/`nmap ssh2-enum-algos` ile **honeypot olduğu anlaşılır** (docs/fingerprint.md, fark 1).

CI ile aynı sabit commit (liboqs 0.17.0) kullanılır:

```bash
LIBOQS_COMMIT=53cad902c0e2b9104de2497c0cf2c86d1f6a2b83   # 0.17.0
git init -q /tmp/liboqs && cd /tmp/liboqs
git fetch -q --depth 1 https://github.com/open-quantum-safe/liboqs "$LIBOQS_COMMIT"
git checkout -q FETCH_HEAD
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON \
  -DCMAKE_INSTALL_PREFIX=/usr/local -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build
sudo cmake --install build
sudo ldconfig
```

Doğrulama:

```bash
ldconfig -p | grep liboqs.so                                   # ctypes.util.find_library bunu kullanır
nm -D /usr/local/lib/liboqs.so | grep OQS_KEM_ntruprime_sntrup761_keypair
```

## 3. Uygulama

```bash
sudo useradd --system --create-home --shell /usr/sbin/nologin mirage   # root olmayan kullanıcı
sudo -u mirage -H bash -c '
  curl -LsSf https://astral.sh/uv/install.sh | sh
  git clone https://github.com/cyb3rkan/mirage-of-code.git ~/mirage-of-code
  cd ~/mirage-of-code && ~/.local/bin/uv sync --locked --no-dev
  cp config.example.yaml config.yaml
'
```

`config.yaml`'da üretim için:

```yaml
server:
  strict_fingerprint: true   # bir persona algoritması sunulamıyorsa sunucu AÇILMAZ (exit 3)
```

`strict_fingerprint: true` iken liboqs/libnettle eksikse `mirage serve` şu hatayla durur:
`persona algorithms not available (kex: sntrup761x25519-sha512, ...)`. Böylece eksik kurulum sessizce
parmak izi vermez.

## 4. Doğrulama

```bash
uv run mirage serve --check
uv run pytest tests/test_ssh_server.py -k linux_offers_exact   # Linux'ta birebir algoritma testi
```

Başka bir makineden (ör. Kali): `ssh-audit -p <port> <adres>` çıktısının `# key exchange algorithms` ve
`# message authentication code algorithms` bölümleri ref-ubuntu ile aynı olmalı (docs/fingerprint.md).

## 5. Ağ

- Varsayılan bind `127.0.0.1`. Dışarı açmak için `server.host: 0.0.0.0` + `server.allow_non_loopback: true`
  bilinçli olarak ayarlanır.
- Port 22'yi dinlemek için root yerine: `sudo setcap 'cap_net_bind_service=+ep'` **kullanmayın** (uv'nin
  python'una yetki verir); bunun yerine honeypot 2222'de dinler ve güvenlik duvarı yönlendirir:
  `sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 2222`
  (gerçek sshd'yi önce başka bir porta taşıyın).
