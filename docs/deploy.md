# Linux kurulumu (üretim)

> Honeypot'u bir Linux sunucuda, ref-ubuntu ile aynı SSH parmak iziyle ve **dışarıya bağlantı açamadan** çalıştırma adımları.
> Windows yalnız geliştirme içindir. **Sağlayıcı henüz seçilmedi; hiçbir yere kurulmadı.** Adımların parçaları yerelde
> (Docker Desktop) denendi; CI işi hazır ama ilk kez push'tan sonra koşacak. Bir VPS'te uçtan uca denenmedi.

Önerilen yol Docker'dır (A). Docker'sız kurulum B bölümünde.

## Operatör kontrol listesi: internete açmadan önce

Honeypot, **her satır ✅ olmadan** dışarı açılmaz. Durum sütunu depodaki durumdur; "sunucuda" yazanlar her kurulumda yeniden yapılır.

| # | Madde | Durum | Nasıl doğrulanır |
|---|---|---|---|
| 1 | Sağlayıcının kullanım şartları honeypot'a izin veriyor | ⬜ sağlayıcı seçilmedi | Şartları oku; belirsizse destekten yazılı cevap al |
| 2 | Persona'nın ağ hikâyesi sağlayıcıyla uyumlu | ⬜ profil **seçilmedi** (kod hazır) | `serve --check` sağlayıcının adını yazar, uyarı yok, çıkış kodu 0 |
| 3 | `strict_fingerprint: true` | ✅ örnek config'de açık | `serve --check`: eksik varsa çıkış kodu 3 |
| 4 | KVKK taslağı tamamlandı, hukukçu gördü | ⬜ taslak | `docs/privacy.md` sonundaki liste |
| 5 | Gerçek sshd başka portta, yalnız anahtarla ve yönetici adresinden | ⬜ sunucuda | A.2'deki kontroller; ikinci bir oturumla giriş |
| 6 | Konteyner yetkisiz: root değil, salt okunur, yeteneksiz | ✅ depoda; sunucuda yeniden bak | `sudo deploy/check.sh` |
| 7 | Dışa çıkış engelli (DNS dahil) | ✅ depoda; sunucuda yeniden bak | `sudo deploy/check.sh`: "nothing got out" **ve** "the table dropped the attempts" |
| 8 | Engel yeniden başlatmadan sonra da var | ⬜ sunucuda | `sudo reboot`, sonra 7'yi tekrarla |
| 9 | Saldırganın gerçek adresi log'a geçiyor | ⬜ sunucuda | Dışarıdan bağlan; `mirage report --list` kendi adresini göstermeli, `172.*` değil |
| 10 | Log saklama zamanlandı | ⬜ sunucuda (birimler hazır) | `systemctl list-timers mirage-retention.timer` ve `systemctl start mirage-retention.service`; sonra düzenli olarak `systemctl --failed` (bozuk log dosyası takma ad adımını durdurur) |
| 11 | Disk doluluk uyarısı | ⬜ yapılmadı: sağlayıcının izleme aracına bağlı | %80'de uyarı; dene. Log'un toplam boyut sınırı **yok** |
| 12 | Parmak izi dışarıdan ref ile aynı | ⬜ sunucuda | `ssh-audit`, `nmap` (docs/fingerprint.md); 22 dışındaki açık portlar beklediklerin mi |
| 13 | LLM: kalıcı önbellek ve ön üretim | ⬜ yapılmadı (BACKLOG) | LLM kapalı açılırsa (`llm.model: null`) gerekmez |
| 14 | `PerSourcePenalties` taklidi | ⬜ yapılmadı (BACKLOG) | Yapılacak ya da kabul edilen risk olarak Erkan karar verecek |
| 15 | Takma ad biçimleri, LLM metni işareti, çok adresli saldırgan | ⬜ bilinen sınırlar (BACKLOG) | Yapılacak ya da kabul edilecek: Erkan karar verecek |
| 16 | Acil durdurma biliniyor | ⬜ sunucuda | `docker compose down` (veriyi silmez); sağlayıcının konsolundan erişim denendi |

## A. Docker ile

### A.1 Gerekenler

- Yalnız bu işe ayrılmış bir sunucu: Linux, Docker Engine ve compose eklentisi, `nftables`. Başka servis ve gizli bilgi yok.
- **Rootless Docker kullanmayın** (ve Docker Desktop): saldırganın adresi yerine köprünün adresi görünür.
- Sağlayıcının konsol (seri/VNC) erişimi: sshd'yi taşırken kendinizi dışarıda bırakırsanız tek yol budur.

### A.2 Gerçek sshd'yi başka porta taşı

Bu sırada **açık oturumu kapatmayın**; yeni portu ikinci bir pencereden deneyin.

```bash
# 1. Yeni portu ÖNCE sağlayıcının güvenlik duvarında aç: yalnız kendi adresinden (örnek port 50022)
# 2. İki portta birden dinle; parola ile girişi kapat (önce anahtarla girebildiğinden emin ol)
sudo tee /etc/ssh/sshd_config.d/10-admin.conf <<'EOF'
Port 22
Port 50022
PasswordAuthentication no
EOF
sudo sshd -t                          # hata yoksa çıktı da yok
sudo systemctl daemon-reload          # Ubuntu 22.10+: portu ssh.socket açar, bu dosyadan üretilir
sudo systemctl restart ssh.socket 2>/dev/null || sudo systemctl restart ssh
sudo ss -ltnp | grep -E ':(22|50022) '
# 3. İkinci pencereden: ssh -p 50022 kullanici@sunucu   -> girdiysen "Port 22" satırını sil
sudo sed -i '/^Port 22$/d' /etc/ssh/sshd_config.d/10-admin.conf
sudo sshd -t && sudo systemctl daemon-reload
sudo systemctl restart ssh.socket 2>/dev/null || sudo systemctl restart ssh
sudo ss -ltnp | grep ':22 '           # boş olmalı: 22 artık honeypot'un
```

Yönetim portunu herkese açık bırakmayın: `nmap` ikinci bir OpenSSH'ı görür, bu da honeypot'u ele verir. Kısıtlamayı sağlayıcının
güvenlik duvarında yapın. `ufw` Docker'ın açtığı portları **süzmez**.

### A.3 Çıkış engeli (Docker'dan önce)

```bash
sudo install -D -m 0644 deploy/nftables/mirage-egress.nft /etc/mirage/mirage-egress.nft
sudo install -m 0644 deploy/systemd/mirage-egress.service /etc/systemd/system/
for unit in docker nftables; do
  sudo install -D -m 0644 -t "/etc/systemd/system/$unit.service.d" "deploy/systemd/$unit.service.d/mirage-egress.conf"
done
sudo nft -c -f /etc/mirage/mirage-egress.nft      # yalnız sözdizimi
sudo systemctl daemon-reload
sudo systemctl enable --now mirage-egress.service
sudo nft list table inet mirage_egress
```

- Konteynerler yalnız **gelen bağlantılara cevap** verir. Kendileri bağlantı açamaz: internet, DNS, bulut metadata adresi,
  sunucunun kendisi dahil. Yönetim `docker exec` ile yapılır, ağ gerektirmez.
- Tablo Docker'ın her başlangıcında yeniden yüklenir; yüklenemezse Docker başlamaz. `nftables` servisi başlatılınca ya da yeniden
  yüklenince de geri gelir (iki drop-in dosyası).
- **Elle `nft flush ruleset` tabloyu siler ve Docker yeniden başlayana kadar engel yoktur.** Docker'ın kendi kuralları da silinir.
  Ardından `sudo systemctl restart docker` ve `sudo deploy/check.sh`. Bunu kendiliğinden fark eden bir izleme yok (BACKLOG).
- Sunucunun kendi trafiği (apt, imaj derleme) etkilenmez. İmaj derlenirken ağ gerekir; derleme başka bir köprüdedir.

### A.4 Yapılandır, önce yalnız localhost'ta çalıştır

```bash
cp deploy/config.docker.example.yaml deploy/config.yaml   # git'e girmez
chmod 644 deploy/config.yaml                              # konteynerin kullanıcısı (10001) okuyabilmeli
docker compose build
docker compose run --rm honeypot serve --check --config /etc/mirage/config.yaml
```

Profil seçilmemişken son komut **3 koduyla** durur; beklenen budur. Profil: aşağıda "Sağlayıcı profili".
Yerel deneme için `strict_fingerprint: false` yapın (internette asla).

```bash
docker compose up -d --wait          # 127.0.0.1:2222
sudo deploy/check.sh                 # her satır "ok", çıkış kodu 0
docker exec mirage-honeypot-1 mirage report --list --config /etc/mirage/config.yaml
```

`check.sh` konteynerin içinden gerçekten dışarı bağlanmayı dener (genel DNS sunucuları, metadata adresi, sunucunun kendisi).
Denemeleri nftables sayacının da görmesi gerekir; internetsiz bir makine bu yüzden kontrolü geçemez.

### A.5 22 → 2222

Yalnız kontrol listesi bittiğinde:

```bash
echo 'MIRAGE_PUBLISH=0.0.0.0:22' | sudo tee /etc/mirage/compose.env
docker compose --env-file /etc/mirage/compose.env up -d --wait
sudo deploy/check.sh
```

Yönlendirmeyi Docker yapar: sunucunun 22'si konteynerin 2222'sine gider, honeypot yetki almadan 2222'de dinler. Yalnız IPv4
yayınlanır; IPv6'da Docker'ın vekili saldırganın adresini gizlerdi.

### A.6 Saklama

```bash
sudo install -m 0644 deploy/systemd/mirage-retention.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now mirage-retention.timer
```

90 günden eski log'larda adresler takma ada çevrilir, 365 günden eskiler **silinir** (docs/privacy.md). Etkin log'a dokunulmaz.

### A.7 Güncelleme ve durdurma

- Güncelleme: `git pull`, `docker compose build`, `docker compose --env-file /etc/mirage/compose.env up -d --wait`,
  `sudo deploy/check.sh`. `--env-file` unutulursa honeypot 22'den 127.0.0.1:2222'ye döner; `check.sh` ilk satırda yayınlanan adresi
  yazar. Taban imajlar digest ile sabittir; güvenlik
  güncellemesi için `Dockerfile`'daki digest değiştirilmelidir.
- Durdurma: `docker compose down`. `--volumes` **eklemeyin**: log'lar ve host anahtarları silinir (yeni anahtar = dönen
  saldırgana "host key changed" uyarısı).

### LLM (isteğe bağlı)

`docker-compose.llm.yml` Ollama'yı dışa çıkışı olmayan ayrı bir ağa koyar. **Gerçek Ollama ile denenmedi**; yalnız ağ, yerine konan
küçük bir HTTP sunucusuyla sınandı. Model çıkış engeli yüzünden konteynerden indirilemez; `mirage_ollama` birimine önceden
konmalıdır. `check.sh` yalnız honeypot'u sınar; Ollama için:
`docker exec -i mirage-ollama-1 …` (imajda Python yoktur) yerine `nft list counter inet mirage_egress dropped` izlenir.

## Sağlayıcı profili

Saldırganın `ip a`, `ip r`, `ss`, `resolv.conf`, `/etc/netplan` çıktısında gördüğü ağ, sunucunun gerçek adresiyle (whois) çelişmemeli.
Bu değerler sağlayıcıya bağlıdır ve **seçilmedi**: `persona.provider: null`. Profil seçilmeden `strict_fingerprint: true` sunucuyu açmaz.

1. Sağlayıcıdan ayrı bir deneme makinesi al (Ubuntu 26.04, honeypot'un taklit edeceği plan).
2. `data/providers/TEMPLATE.yaml`'ı `data/providers/<ad>.yaml` olarak kopyala; her alanın yanında ölçüm komutu yazar. Tahminle doldurma:
   boş kalan alan varsa profil reddedilir.
3. `deploy/config.yaml`: `persona.provider: <ad>`, bu kuruluma özgü `persona.address` ve `persona.mac`.
4. `docker compose build` (profil imaja girer), sonra `serve --check`.

Sınırlar: tek ağ kartı, DHCP adresi, alt ağın içinde ağ geçidi, IPv6'sız; `ip` çıktısı hep `qdisc mq` der. Statik adres ya da /32 veren
sağlayıcıda önce `engine/handlers/net.py` değişmeli. `files` yalnız düz dosyadır (`/var/lib/cloud/instance` gibi bağlantılar yok).
Çekirdek sürümü persona'dan farklıysa profil reddedilir: `/boot`, modüller ve çıktılar yeniden ölçülür.

## B. Docker'sız

### B.1 Sistem paketleri

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends git nettle-dev cmake ninja-build build-essential
```

`nettle-dev` → AsyncSSH'ın `umac-*` MAC'leri için libnettle (ctypes ile yüklenir).

### B.2 liboqs derlemesi (sntrup761 için zorunlu)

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

### B.3 Uygulama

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

### B.4 Doğrulama

```bash
uv run mirage serve --check
uv run pytest tests/test_ssh_server.py -k linux_offers_exact   # Linux'ta birebir algoritma testi
```

Başka bir makineden (ör. Kali): `ssh-audit -p <port> <adres>` çıktısının `# key exchange algorithms` ve
`# message authentication code algorithms` bölümleri ref-ubuntu ile aynı olmalı (docs/fingerprint.md).

### B.5 Ağ

`config.yaml`: `server.host: 0.0.0.0` ve `server.allow_non_loopback: true` (bilinçli olarak). Honeypot 2222'de dinler; 22'yi güvenlik
duvarı yönlendirir. `setcap cap_net_bind_service` **kullanmayın**: uv'nin python'una yetki verir. Önce A.2.

```
# /etc/mirage/mirage-host.nft  (arayüz adını kendinize göre yazın)
table inet mirage_host
delete table inet mirage_host
table inet mirage_host {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "eth0" tcp dport 22 redirect to :2222
    }
    # 2222'ye doğrudan gelen, kapalı port görür: iki portta aynı OpenSSH honeypot'u ele verir
    chain input {
        type filter hook input priority filter; policy accept;
        iifname "eth0" tcp dport 2222 ct original proto-dst 2222 reject with tcp reset
    }
    # mirage kullanıcısı yalnız cevap verir; istisna: aynı makinedeki Ollama
    chain output {
        type filter hook output priority filter; policy accept;
        meta skuid "mirage" jump honeypot
    }
    chain honeypot {
        ct state established ct direction reply accept
        oifname "lo" ip daddr 127.0.0.1 tcp dport 11434 accept
        counter drop
    }
}
```

Kontrol: `sudo -u mirage python3 -I deploy/egress_probe.py` her satırda `blocked` demeli. Bu tabloyu açılışta yükleyen ve honeypot'u başlatan
birimler **yok**; yeniden başlatmadan sonra ikisi de elle yapılır. Bu yol CI'da denenmez. `uv sync` ve `git pull` da `mirage` kullanıcısıyla çalıştığı için güncellerken tabloyu kısa süre kaldırmak ve honeypot'u
durdurmak gerekir.
