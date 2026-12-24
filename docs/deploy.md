# Linux kurulumu (üretim)

> Honeypot'u bir Linux sunucuda, ref-ubuntu ile aynı SSH parmak iziyle ve **dışarıya bağlantı açamadan** çalıştırma adımları.
> Windows yalnız geliştirme içindir. **Sağlayıcı henüz seçilmedi; hiçbir yere kurulmadı.** Adımların parçaları yerelde
> (Docker Desktop) denendi; CI işi hazır ama ilk kez push'tan sonra koşacak. Bir VPS'te uçtan uca denenmedi.

Tek desteklenen yol Docker'dır (A). **Docker'sız kurulum desteklenmiyor** (B): çıkış engeli, bekçi ve kontrol komutu konteynere
göre yazıldı; onlarsız bir honeypot internete açılmaz.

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
| 11 | Disk doluluğu izleniyor | ⬜ sunucuda (bekçi hazır) | A.7'deki deneme: eşiği düşür, `journalctl -u mirage-guard -p warning` uyarıyı göstermeli. Uyarı yalnız journal'a yazılır; e-posta/SMS için sağlayıcının izleme aracı. Log'un toplam boyut sınırı **yok** |
| 12 | Parmak izi dışarıdan ref ile aynı | ⬜ sunucuda | `ssh-audit`, `nmap` (docs/fingerprint.md); 22 dışındaki açık portlar beklediklerin mi |
| 13 | LLM: kalıcı önbellek ve ön üretim | ⬜ yapılmadı (BACKLOG) | LLM kapalı açılırsa (`llm.model: null`) gerekmez |
| 14 | `PerSourcePenalties` taklidi | ⬜ yapılmadı (BACKLOG) | Yapılacak ya da kabul edilen risk olarak Erkan karar verecek |
| 15 | Takma ad biçimleri, LLM metni işareti, çok adresli saldırgan | ⬜ bilinen sınırlar (BACKLOG) | Yapılacak ya da kabul edilecek: Erkan karar verecek |
| 16 | Bekçi çalışıyor: engel kaybolursa honeypot durur | ⬜ sunucuda (birimler hazır) | `sudo deploy/check.sh` (zamanlayıcıya da bakar); sonra A.7'deki deneme: tabloyu sil, konteyner bir dakika içinde durmalı ve kendiliğinden açılmamalı |
| 17 | Acil durdurma biliniyor | ⬜ sunucuda | `docker compose down` (veriyi silmez); sağlayıcının konsolundan erişim denendi |
| 18 | İkinci katman: sağlayıcının güvenlik duvarı giden trafiği kapatıyor | ⬜ sağlayıcı seçilmedi | A.3.1'deki komutlar **sunucunun kendisinde** başarısız olmalı |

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
# bekçi (A.7): engel kaybolursa ya da disk dolarsa honeypot'u durdurur
sudo install -m 0755 deploy/guard.sh /usr/local/sbin/mirage-guard
sudo install -m 0644 deploy/systemd/mirage-guard{,-failed}.service deploy/systemd/mirage-guard.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now mirage-guard.timer
```

- Konteynerler yalnız **gelen bağlantılara cevap** verir. Kendileri bağlantı açamaz: internet, DNS, bulut metadata adresi,
  sunucunun kendisi dahil. Yönetim `docker exec` ile yapılır, ağ gerektirmez.
- Tablo Docker'ın her başlangıcında yeniden yüklenir; yüklenemezse Docker başlamaz. `nftables` servisi başlatılınca ya da yeniden
  yüklenince de geri gelir (iki drop-in dosyası).
- **Elle `nft flush ruleset` tabloyu siler ve Docker yeniden başlayana kadar engel yoktur.** Docker'ın kendi kuralları da silinir.
  Bekçi (A.7) bunu en geç bir dakikada fark edip honeypot'u durdurur (istisnalar A.7'de); aradaki süreyi ikinci katman (A.3.1) kapatır. Düzeltmek için
  `sudo systemctl restart docker`, honeypot'u başlat, `sudo deploy/check.sh`.
- Kural dosyasını değiştirirsen hemen yükle (`sudo systemctl restart mirage-egress`): bekçi yüklü tabloyu dosyayla karşılaştırır.
- Sunucunun kendi trafiği (apt, imaj derleme) etkilenmez. İmaj derlenirken ağ gerekir; derleme başka bir köprüdedir.

#### A.3.1 İkinci katman: sağlayıcının güvenlik duvarı

nftables tablosu sunucunun içindedir; silinirse bekçi honeypot'u durdurana kadar en çok bir dakika engel yoktur. Sağlayıcının
panelindeki güvenlik duvarı sunucunun dışındadır, tablo silinse de çalışır. İkisi birden kurulur; biri ötekinin yerine geçmez.

| Yön | Kural |
|---|---|
| Gelen | TCP 22: herkes. Yönetim portu (50022): yalnız kendi adresin. Gerisi kapalı |
| Giden | **Hepsi kapalı**, IPv4 ve IPv6 |

- **Duvar durum tutmalı (stateful):** gelen bağlantının cevabı kendiliğinden geçmeli. Durum tutmuyorsa gideni kapatmak honeypot'u da
  yönetim SSH'ını da keser. Sağlayıcının belgesine bak; kapattıktan sonra ikinci bir pencereden girişi dene, konsol açık dursun.
- **Sunucunun kendisi de dışarı çıkamaz:** duvar, konteynerin trafiğini sunucununkinden ayıramaz (NAT, aynı adres). `apt`, `git pull` ve
  `docker compose build` için: önce honeypot'u durdur, gideni geçici aç, güncelle, gideni kapat, sonra başlat.
- Saat eşitlemesi gerekiyorsa yalnız sağlayıcının NTP sunucusuna UDP 123 aç. DNS'i açma: DNS'le veri kaçırılabilir.
- **Kapatmayabileceği yollar:** bulut metadata adresi (169.254.169.254), sağlayıcının DNS'i ve aynı özel ağdaki makineler çoğu zaman bu
  duvardan geçmez; sunucunun kendi servislerine erişim de hiç geçmez. Bu yüzden sunucuya bulut kimliği (IAM rolü, kullanıcı verisinde
  parola) verme, onu özel ağa bağlama.

Doğrulama, sunucunun kendisinde (konteynerde değil; orada zaten nftables durdurur):

```bash
curl -m 5 https://1.1.1.1 ; echo "çıkış kodu $?"       # 28 (zaman aşımı) ya da 7; 0 ise giden trafik açık
curl -6 -m 5 'https://[2606:4700:4700::1111]' ; echo "çıkış kodu $?"
timeout 5 bash -c 'exec 3<>/dev/tcp/9.9.9.9/53' ; echo "çıkış kodu $?"   # 0 olmamalı
curl -m 5 http://169.254.169.254/ ; echo "çıkış kodu $?"   # 0 ise metadata bu katmanda açık: yalnız nftables korur
```

`check.sh` bu katman varken de anlamlıdır: paketleri nftables sayacının da görmesini ister, yani tablo yokken yine başarısız olur.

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

### A.7 Bekçi: çıkış engeli ve disk

Kurulumu A.3'te. Dakikada bir çalışır. Her olay journal'a yazılır: `journalctl -u mirage-guard -p warning`.

| Durum | Ne olur |
|---|---|
| Tablo yok, bir kuralı farklı ya da denetlenemiyor | Konteyner **durur** |
| Honeypot, engelin süzmediği bir ağa bağlı | Konteyner **durur** |
| Engel yok, Docker da honeypot'u durduramıyor (takılmış, çökmüş) | Bekçi süreçleri öldürür ve `mirage0` köprüsünü kapatır |
| Bekçinin kendisi çalışmıyor: betik yok, hatalı ya da takıldı | `mirage-guard-failed.service` konteyneri **durdurur** (betik takılırsa 2 dakika sonra) |
| Disk `logging.disk_warning_percent` (80) ve üstü | Uyarı, honeypot çalışır |
| Disk `logging.disk_critical_percent` (90) ve üstü | Konteyner **durur** |
| Disk denetlenemiyor | Hata yazılır, honeypot çalışır |

- Bekçi hiçbir şeyi **başlatmaz**; Docker ya da sunucu yeniden başlayınca da honeypot kapalı kalır. Siz başlatana kadar
  `systemctl --failed` listesinde `mirage-guard.service` görünür. Nedeni düzeltip A.5'teki `up` komutuyla başlatın.
- **Zamanlayıcı kapatılırsa kimse bakmaz.** Docker'ın her başlangıcı onu yeniden açar ve `check.sh` kapalıysa hata verir; arada tek
  koruma nftables ile ikinci katmandır (A.3.1).
- Honeypot'u adından değil, kullanıcı numarasından (10001) tanır; sunucuda bu numarayla başka bir şey çalıştırmayın.
- Diski (`/data`'nın bulunduğu disk) sunucudan ölçer; konteynerin yazabildiği hiçbir şeyi okumaz. Eşikleri config'den düz sayı olarak
  okur, her biri kendi satırında olmalı. Elle bakmak için: `docker exec mirage-honeypot-1 mirage disk --config /etc/mirage/config.yaml`.
- Disk iki denetim arasında da dolabilir: `/data`'nın kendi kotası yok. Mümkünse ona ayrı bir disk bölümü verin.
- Docker takılıyken öldürülen honeypot'u Docker sonradan yeniden açabilir; köprü kapalı olduğu için ağa ulaşamaz. Düzeltmek için
  `sudo systemctl restart docker`: köprüyü ve tabloyu birlikte geri getirir.
- `deploy/config.yaml` değişince konteyneri yeniden başlatın: çoğu düzenleyici dosyayı yenisiyle değiştirir, konteyner eskisini görür.
- Bekçi yalnız honeypot'a bakar ve onu durdurur; Ollama konteyneri kullanılıyorsa çalışmaya devam eder.

Deneme (honeypot internete açılmadan önce):

```bash
sudo nft delete table inet mirage_egress
sleep 70; docker ps -a --filter name=mirage-honeypot-1     # Exited
sudo journalctl -u mirage-guard -p err -n 5
sudo systemctl restart mirage-egress                       # tablo geri; honeypot'u siz başlatın
```

### A.8 Güncelleme ve durdurma

- Güncelleme: `git pull`, `docker compose build`, `docker compose --env-file /etc/mirage/compose.env up -d --wait`,
  `sudo deploy/check.sh`. `--env-file` unutulursa honeypot 22'den 127.0.0.1:2222'ye döner; `check.sh` ilk satırda yayınlanan adresi
  yazar. Taban imajlar digest ile sabittir; güvenlik
  güncellemesi için `Dockerfile`'daki digest değiştirilmelidir.
- `deploy/` altındaki dosyalar değiştiyse A.3 ve A.6'daki `install` komutlarını da yineleyin: sunucudaki kopyalar kendiliğinden
  güncellenmez.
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

## B. Docker'sız: desteklenmiyor

Honeypot'u Docker olmadan internete açmayın: çıkış engeli, `check.sh`, bekçi ve saklama birimleri yalnız konteyner içindir.
Aşağıdaki iki adım **yalnız geliştirme** içindir: Linux'ta testleri persona'nın tam algoritma listesiyle çalıştırmak.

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

### B.3 Test

```bash
uv sync
uv run pytest tests/test_ssh_server.py -k linux_offers_exact   # Linux'ta birebir algoritma testi
```
