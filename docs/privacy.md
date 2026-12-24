# Kişisel veriler (KVKK taslağı)

> **Bu belge hukuki tavsiye değildir.** Teknik bir taslaktır; bir hukukçu görmemiştir. Kanun maddeleri yol göstermek için
> yazıldı, doğruluğu ve bu duruma uygunluğu teyit edilmelidir. Honeypot internete açılmadan önce bir hukukçuya danışın.

Durum: **taslak**. Veri sorumlusu, iletişim adresi, sunucunun ülkesi: **seçilmedi**.

## Hangi veri toplanıyor

Hepsi `logging.event_log` dosyasına (JSONL) yazılır. Bir IP adresi, bir kişiyle ilişkilendirilebildiği ölçüde kişisel veridir.

| Veri | Olay | Neden |
|---|---|---|
| Kaynak IP ve port, zaman, süre | `cowrie.session.*` | Oturumları ayırmak, kaynak başına sınır, saldırı kaynağını bildirmek |
| Denenen kullanıcı adı ve **parola (açık metin)** | `cowrie.login.*`, `mirage.prompt.password` | Hangi sözlüklerin kullanıldığını görmek |
| Denenen açık anahtarın türü ve parmak izi | `mirage.auth.publickey` | Aynı anahtarı kullanan oturumlar |
| SSH istemci sürümü, terminal boyutu, ortam değişkenleri | `cowrie.client.*` | Bot / insan ayrımı |
| Yazılan komutlar ve sahte programlara girilen satırlar; verilen cevap | `cowrie.command.input`, `mirage.program.input`, `mirage.command.output` | Saldırı tekniği (ATT&CK) |
| Yazma ritmi: karakter sayısı, silme, yapıştırma, aralıklar (**tuşların kendisi değil**) | `mirage.input.raw` | Bot / insan / LLM ajanı ayrımı |
| İndirilmek istenen adresler (**indirilmez**), çözülmüş yükler | `cowrie.session.file_download`, `mirage.ioc.decoded` | Tehdit göstergeleri |

Beklenmeyen veri: sunucuyu kendi sunucusu sanan biri **gerçek** parolasını yazabilir; komutlarda üçüncü kişilerin adı,
e-postası, adresi geçebilir. Bu yüzden ham log'un tamamı kişisel veri sayılır ve paylaşılmaz.

Toplanmayan: tarayıcı verisi, konum sorgusu, dış kaynaklardan zenginleştirme. Veri dışarıya gönderilmez; LLM açıksa komut
yalnız aynı makinedeki Ollama'ya gider.

## Amaç ve dayanak (taslak)

- **Amaç:** saldırı tekniklerini incelemek, savunma ve eğitim. Kimlik tespiti, profil çıkarma, reklam amacı yok.
- **Olası dayanak:** veri sorumlusunun meşru menfaati (6698 sayılı Kanun md. 5/2-f). Bunun için yazılı bir **denge testi**
  gerekir: menfaat, gereklilik, ilgili kişiye etkisi, alınan önlemler. *Henüz yapılmadı.*
- **Aydınlatma (md. 10):** saldırgana önceden haber vermek honeypot'un amacını ortadan kaldırır. Çözüm (ör. genel bir
  sayfada açıklama) **hukukçuya sorulacak**.
- **Yurt dışına aktarım (md. 9):** sunucu Türkiye dışındaysa gündeme gelir. Sağlayıcı seçilmeden cevaplanamaz.
- **VERBİS kaydı** ve AB'deki kişiler için **GDPR**: hukukçuya sorulacak.

## Saklama süresi (öneri)

| Yaş (döndürmeden sonra) | Ne olur | Komut |
|---|---|---|
| 0–90 gün | Ham log | — |
| 90 gün | Saldırgan adresleri takma adla değişir | `mirage logs pseudonymize` (`logging.retention_days`) |
| 365 gün | Dosya silinir | `mirage logs prune --older-than 365` |

- **Hiçbiri kendiliğinden olmaz:** komutları `deploy/systemd/mirage-retention.timer` günde bir çalıştırır (docs/deploy.md).
- Log gün değişince ilk olayda döner; etkin dosyaya dokunulmaz. Trafik yoksa son dosya döndürülmeden bekler.
- Yedekler ve elle alınan kopyalar bu komutların dışındadır; onları da aynı sürelerle silmek operatörün işidir.
- Konteynerin kendi log'u (`docker logs`) uyarı ve hata içerir, 30 MB'ta döner. Yaşa göre silinmez; hata metinlerinde
  adres geçebilir.

## Takma ad (HMAC), anonim değildir

`ip-<16 hex>` = adresin HMAC-SHA256'sı; anahtar `data/pseudonym_secret`. Aynı adres aynı takma adı alır, oturumlar
bağlanabilir kalır.

- **Anahtarı olan geri çevirebilir** (bütün IPv4 adreslerini dener). Bu yüzden veri hâlâ kişisel veridir. Anahtarı log'larla
  aynı yere kopyalamayın.
- Anahtar silinirse geri dönüş yolu kapanır, ama yeni dosyalar farklı takma ad alır (komut önceden uyarır).
- **Yalnız adresler değişir.** Kullanıcı adları, parolalar, komutlar olduğu gibi kalır; kodlanmış adresler
  (`1-2-3-4.isp.net`, ondalık) ve metinde geçen başka adresler de kalır (docs/BACKLOG.md).

## Silme ve başvuru

- Süresi dolan log: `mirage logs prune` (önce `--dry-run`). Silinen dosya geri gelmez.
- Her şeyi bitirmek: konteyneri ve veri birimini kaldırmak (`docker compose down --volumes`: host anahtarları, honeytoken'lar
  ve takma ad anahtarı dahil **bütün veri** gider).
- Bir kişinin başvurusu (md. 11): başvuranın o adresi o zamanda kullandığını doğrulamak gerekir. Tek kişinin kayıtlarını silen
  bir komut **yok**; ilgili dosya elle ayıklanır ya da tümüyle silinir.

## Erişim ve güvenlik

- Log ve anahtarlar yalnız honeypot kullanıcısının okuyabildiği birimde (`/data`, 0700); sunucuya yalnız yönetici girer.
- Rapor ya da örnek paylaşırken: takma adlı log bile parola içerir. Adresleri belgeleme adresleriyle değiştirin, parolaları çıkarın.
- Sızıntı olursa bildirim yükümlülüğü doğabilir (md. 12/5): süre ve yol hukukçuya sorulup buraya yazılacak.

## Yayımdan önce tamamlanacaklar

- [ ] Hukukçu görüşü
- [ ] Veri sorumlusu ve iletişim adresi
- [ ] Denge testi
- [ ] Sunucunun ülkesi ve aktarım değerlendirmesi
- [ ] Aydınlatma yöntemi
- [ ] Saklama sürelerinin onayı; zamanlayıcının kurulması
