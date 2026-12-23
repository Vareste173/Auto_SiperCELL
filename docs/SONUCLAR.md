# Doğruluk Sonuçları (1., 2., 3. Katman + Gerçek Ağ Testi)

Bu belge, `src/evaluate.py` ve `src/coklu_test.py` ile elde edilen test
sonuçlarını özetler. Testler, gerçek bir ağ yerine **etiketli yapay trafik**
(`src/traffic_simulator.py`) üzerinde yapılmıştır; her senaryonun gerçek
cevabı (hangi IP'nin saldırgan olduğu) bilindiği için Precision/Recall/F1
gibi standart metrikler hesaplanabilmektedir.

## Yöntem

- Her test turunda: 10 normal kullanıcı, 3 hızlı port tarayıcı, 2 yavaş/sinsi
  port tarayıcı, 2 brute-force saldırganı, 2 trafik hacmi (flood) saldırganı
  üretildi.
- Veri rastgele (`random`) üretildiği için tek bir çalıştırma yeterince
  güvenilir değildir. Bu yüzden test **20 kez tekrarlanmış** ve sonuçların
  **ortalaması, standart sapması, min/max değerleri** raporlanmıştır.

## Birleştirilmiş Sonuç (Port Tarama + Brute-Force + Hacim Anomalisi)

| Metrik | Ortalama | Min | Max | Std. Sapma |
|---|---|---|---|---|
| Precision (kesinlik) | %80.94 | %64.29 | %100.00 | %10.43 |
| Recall (yakalama oranı) | %100.00 | %100.00 | %100.00 | %0.00 |
| F1 Skoru | %89.12 | — | — | %6.40 |

**Yorum:** Sistem, test edilen tüm gerçek saldırganları **hiç kaçırmadan**
yakalamıştır (Recall %100). Precision'daki değişkenlik, "hedef bazlı hacim
kontrolü" modülünden kaynaklanmaktadır (aşağıda açıklanmıştır).

## Kategori Bazlı Sonuçlar

| Saldırı Türü | Modül | Sonuç |
|---|---|---|
| Hızlı port taraması | `port_scan_watch.py` | %100 yakalama |
| Yavaş/sinsi port taraması | `port_scan_watch.py` | %100 yakalama |
| Brute-force giriş denemesi | `bruteforce_watch.py` | %100 yakalama |
| Trafik hacmi anomalisi (flood) | `volume_anomaly_watch.py` | %100 yakalama |
| ARP sahteciliği / MITM | `arp_watch.py` | Ayrı senaryoda başarılı |
| DNS sahteciliği | `dns_spoof_watch.py` | Ayrı senaryoda başarılı |

## Bilinen Sınırlar ve Mühendislik Kararları

### 1. Yavaş/sinsi port taraması — başlangıçta kaçırılıyordu, düzeltildi
İlk sürümde `port_scan_watch.py` yalnızca kısa bir zaman penceresi (5 sn)
kullanıyordu. Testte, 12+ saniye aralıklarla yapılan "yavaş tarama"
senaryosunun tamamen kaçırıldığı görüldü (Recall bu senaryoda %60'a
düşmüştü). Çözüm: kısa pencereye ek olarak, daha uzun bir pencerede
(180 sn) daha düşük yoğunluklu bir eşik de kontrol edilmeye başlandı.
Düzeltme sonrası Recall tekrar %100'e çıktı.

### 2. Trafik hacmi anomalisi — hedef bazlı kontrolün kesinlik bedeli
`volume_anomaly_watch.py` iki yönlü çalışır:
- **Kaynak bazlı:** Bir IP'den kısa sürede çok fazla paket çıkışı.
- **Hedef bazlı:** Bir porta kısa sürede çok fazla paket girişi (çok
  kaynaklı / dağıtık saldırıları yakalamak için).

İlk sürümde hedef bazlı kontrol, bir porta **tüm test süresi boyunca**
giden her IP'yi suçluyordu (zaman sınırı yoktu). Bu, masum kullanıcıların
sadece aynı portu (örn. 80) farklı bir zamanda kullandıkları için yanlış
alarma dahil olmasına sebep oluyordu. Bu hata düzeltilerek sadece şüpheli
zaman penceresi içindeki IP'ler suçlanacak şekilde güncellendi
(Precision ~%56'dan ~%75'e çıktı, tek bir çalıştırmada).

Kalan değişkenlik (bazı çalıştırmalarda hâlâ birkaç yanlış alarm) **bilinçli
bir tasarım tercihinin bedelidir**: hedef bazlı kontrol, çok kaynaklı
(distributed) saldırıları yakalayabilmek için saldırı penceresine denk gelen
TÜM kaynakları işaretler; bu bazen saldırı anında tesadüfen aynı porta istek
atan masum kullanıcıları da kapsayabilir. Gerçek güvenlik ürünlerinde de
(DDoS tespiti) benzer bir "yakalama oranı - kesinlik" dengesi vardır.

### 3. ARP sahteciliği — "kim suçlu" sorusunun farklı cevabı
ARP seviyesinde tespit edilen şey, saldırganın kendi IP'si değil,
**hangi kimliğin (genelde ağ geçidinin) taklit edildiğidir**. Bu yüzden
ARP tespiti, diğer modüllerin "saldırgan IP" listesiyle doğrudan
birleştirilmemiş, ayrı bir senaryo olarak değerlendirilmiştir.

## 2. Katman — Bağlamlandırma (Risk Puanlama)

1. Katman'daki 5 modül birbirinden bağımsız çalışıyor ve her biri kendi
   "şüpheli" tespitini ayrı ayrı üretiyordu. `src/risk_engine.py`, bu
   dağınık tespitleri **tek bir IP bazlı risk puanına** dönüştürür; amaç,
   kullanıcıya "17 farklı uyarı" değil, "bu IP şu an ne kadar tehlikeli"
   cevabını vermektir.

### Yöntem: ciddiyet ağırlığı + çoklu sinyal bonusu + kritik tür kuralı

- **Ciddiyet ağırlığı:** Her tespit türüne, ne kadar tehlikeli olduğuna
  göre 0-100 arası sabit bir puan verilir:

  | Tespit Türü | Ağırlık | Gerekçe |
  |---|---|---|
  | ARP sahteciliği / MITM (`ARP_MITM_SUPHESI` / `ARP_SPOOF_SUPHESI`) | 50 | Trafiği doğrudan ele geçirme riski |
  | DNS sahteciliği (`DNS_SAHTECILIGI_SUPHESI`) | 50 | Kullanıcıyı sahte siteye yönlendirme riski |
  | Brute-force (`BRUTEFORCE_SUPHESI`) | 40 | Aktif giriş ele geçirme girişimi |
  | Hızlı port taraması (`HIZLI_PORT_TARAMASI_SUPHESI`) | 30 | Genelde saldırı öncesi keşif adımı |
  | Yavaş/sinsi port taraması (`YAVAS_PORT_TARAMASI_SUPHESI`) | 25 | Keşif, ama daha belirsiz/sinsi |
  | Trafik hacmi anomalisi (`TRAFIK_HACMI_ANOMALISI`) | 20 | Tek başına normal kullanım da olabilir, en düşük güven |

- **Bir IP için temel puan**, o IP'de tetiklenen **farklı** türlerin
  ağırlıklarının toplamıdır (aynı tür birden fazla kez tetiklenirse tekrar
  sayılmaz — set kullanılır).

- **Çoklu sinyal bonusu:** Bir IP, 2 veya daha fazla **farklı türde**
  şüpheli davranış gösteriyorsa (örn. hem port taraması hem brute-force),
  bunun tesadüf olma ihtimali düşüktür. Bu yüzden 2. ve sonraki her farklı
  tür için ekstra **+15 puan** eklenir. Toplam puan 100'de sınırlandırılır
  (cap).

- **Kritik tür kuralı:** ARP sahteciliği ve DNS sahteciliği, puan eşiğinden
  bağımsız olarak **her zaman YÜKSEK** seviyeye zorlanır. Gerekçe: bu iki
  saldırı türü, diğerlerinden farklı olarak "keşif" değil, doğrudan
  **trafiği ele geçirme veya yönlendirme** anlamına gelir — tek başına bile
  son derece ciddidir, başka bir sinyal beklemeye gerek yoktur. Bu kural
  olmasaydı, örneğin sadece ARP sahteciliği yapıp başka hiçbir şey
  yapmayan bir saldırgan 50 puanla "ORTA" seviyede kalır ve gerçek
  tehlikesi düşük gösterilmiş olurdu.

- **Seviye eşiği:** `YUKSEK` (kritik tür VEYA puan ≥ 60), `ORTA`
  (puan ≥ 30), `DUSUK` (puan < 30).

### Uçtan uca entegrasyon testi (`src/pipeline.py`)

`pipeline.py`, 1. Katman'ın tüm modüllerini aynı yapay veri seti üzerinde
çalıştırıp çıkan tüm tespitleri `risk_engine.risk_hesapla()`'ya besler.
Doğrulama adımı, testteki **her gerçek saldırganın** (port tarayıcılar,
brute-force'çular, hacim saldırganları, ARP hedefi, DNS saldırganı) risk
motorunun çıktısında göründüğünü ve beklenen seviyede olduğunu kontrol eder.

Son çalıştırmanın özeti:

| IP grubu | Puan | Seviye | Tetiklenen Tür(ler) |
|---|---|---|---|
| Hızlı tarama + brute-force yapan IP'ler | 85 | YÜKSEK | `BRUTEFORCE_SUPHESI`, `HIZLI_PORT_TARAMASI_SUPHESI` |
| ARP hedefi (`192.168.1.1`) | 50 | YÜKSEK | `ARP_SPOOF_SUPHESI` (kritik kural ile) |
| DNS saldırganı | 50 | YÜKSEK | `DNS_SAHTECILIGI_SUPHESI` (kritik kural ile) |
| Sadece brute-force yapan IP'ler | 40 | ORTA | `BRUTEFORCE_SUPHESI` |
| Yavaş tarama yapan IP'ler | 25 | DÜŞÜK | `YAVAS_PORT_TARAMASI_SUPHESI` |
| Hacim anomalisi gösteren IP'ler (gerçek + birkaç yanlış alarm) | 20 | DÜŞÜK | `TRAFIK_HACMI_ANOMALISI` |

**Sonuç:** Doğrulama adımında tüm gerçek saldırganlar "YAKALANDI" olarak
işaretlendi ve beklenen seviyede çıktı. 1. Katman'dan miras kalan
`volume_anomaly_watch` kaynaklı birkaç yanlış alarm risk motoruna da
taşındı, ancak bunlar bilinçli olarak en düşük ağırlığa (20 puan, DÜŞÜK)
sahip olduğu için **kritik hatalı kararlara yol açmıyor** — yani 2. Katman,
1. Katman'ın bilinen zayıf noktasının etkisini otomatik olarak küçültüyor.
Bu, ağırlıklandırma tasarımının kasıtlı bir faydası.

### Bulunan ve düzeltilen hata: isim uyuşmazlığı ("sihirli string" hatası)

İlk entegrasyon testinde, ARP tespiti beklenenden çok daha düşük puanla
(10 puan, DÜŞÜK) çıktı — beklenen 50 puan/YÜKSEK değil. Kök neden:
`arp_watch.py` dosyası tespitleri `"ARP_SPOOF_SUPHESI"` ismiyle
etiketliyordu, ama `risk_engine.py`'deki ağırlık tablosu ve kritik tür
listesi yalnızca `"ARP_MITM_SUPHESI"` ismini tanıyordu. İki modül,
bağımsız yazıldığı için aynı kavrama farklı isim vermişti; puanlama
kodundaki `.get(tur, 10)` çağrısı tanınmayan ismi sessizce varsayılan
(10) ağırlığa düşürdü — hata fırlatmadı, sadece **yanlış ama makul
görünen** bir sonuç üretti.

Bu, gerçek yazılım projelerinde sık görülen bir hata sınıfıdır: modüller
arasında paylaşılan bir sabitler dosyası/enum olmadığında, aynı anlama
gelen iki farklı string ortaya çıkabilir ve derleyici/yorumlayıcı bunu
yakalamaz. Düzeltme: her iki ismi de ağırlık tablosuna ve kritik tür
kümesine ekleyip, ileride tüm modüllerin tek bir ortak isimlendirme
kullanması gerektiği not edildi. Düzeltme sonrası `pipeline.py` yeniden
çalıştırıldı ve `192.168.1.1` için beklenen `Puan: 50, Seviye: YUKSEK`
sonucu doğrulandı.

## 3. Katman — Tepki (Bildirim, Loglama, Simüle Aksiyon)

2. Katman'dan gelen risk puanı/seviyesi tek başına yeterli değildir —
   sistemin "bu bilgiyle ne yapacağız" sorusuna da cevap vermesi gerekir.
   `src/tepki_motoru.py`, bu katmanı üstlenir.

### Yöntem

- **Aksiyon eşleştirmesi:** Her risk seviyesine sabit bir aksiyon atanır:
  `DUSUK → IZLE` (sadece logla, kullanıcıyı rahatsız etme),
  `ORTA → UYAR` (kullanıcıya bildirim gönder),
  `YUKSEK → ENGELLE` (kullanıcıya bildir + otomatik izolasyonu simüle et).
- **Kanıt tabanlı bildirim metni:** 2. Katman'a eklenen `kanitlar` alanı
  (bkz. aşağı), her tespit türüne özel bir şablonla okunabilir bir cümleye
  çevrilir (örn. *"port 22 üzerinde 8 başarısız giriş denemesi"*). Böylece
  kullanıcı sadece "şüpheli" değil, **neden** şüpheli olduğunu da görür —
  bu, hem raporun inandırıcılığını artırır hem de ileride kurulacak web
  arayüzünün bildirim metinlerinin temelini oluşturur.
- **Kalıcı olay kaydı (log):** Her bildirim, zaman damgasıyla birlikte
  `olay_kayitlari.log` dosyasına eklenir (append, üzerine yazılmaz). Bu,
  gerçek bir sistemde "audit log" görevi görecek mekanizmanın ilk halidir.
- **Simüle edilmiş izolasyon:** YUKSEK seviyede ek bir "otomatik izolasyon"
  kararı üretilip loglanır. **Bilinçli bir sınır:** bu, gerçek ağda hiçbir
  cihazı bloklamaz — sadece kararı kaydeder. Gerçek bir engelleme (örn.
  router/modem seviyesinde bir kural eklemek) MVP'nin kapsamı dışındadır
  ve dokümante edilmiş bir sonraki adımdır.

### 2. Katman'a eklenen iki destekleyici yetenek

3. Katman'ı anlamlı kılmak için 2. Katman'a (`risk_engine.py`) şu iki
   özellik eklendi:

1. **Kanıt toplama (`kanitlar`):** Her IP için, o puanı oluşturan ham
   tespit sözlükleri saklanır. Önceden risk motoru sadece "hangi türler
   tetiklendi" diyordu; artık "hangi somut olaylar" sorusuna da cevap
   verebiliyor.
2. **Güvenilir cihaz listesi (whitelist, `guvenilir_ipler`):** Bu kümedeki
   IP'lerden gelen tespitler risk motoruna hiç dahil edilmez. Gerçek
   üründe bu, kullanıcının web arayüzünden "bu cihaza güveniyorum" diyerek
   işaretlediği cihazlardan oluşur. `pipeline.py`'de örnek olarak sabit
   MAC'li bir cihaz (`192.168.1.50`) güvenilir işaretlendi ve test
   sonucunda bu IP'nin ne risk tablosunda ne de tepki raporunda hiç
   göründüğü doğrulandı — mekanizma beklendiği gibi çalışıyor.

*(Not: zaman tabanlı bir üçüncü iyileştirme olarak, her IP için
`son_gorulme_zamani` alanı da eklendi; ancak "risk puanının zamanla
sönmesi" gibi tam bir zaman-bazlı davranış henüz uygulanmadı — bu, sistem
sürekli/canlı çalışmaya başladığında ele alınacak bir sonraki adım olarak
not edildi.)*

### Uçtan uca doğrulama (`src/pipeline.py` + `src/tepki_motoru.py`)

`pipeline.py` çalıştırıldığında: 1. Katman tüm modülleri çalıştırır → 2.
Katman risk puanlarını hesaplar (whitelist uygulanmış halde) → 3. Katman
her IP için bir bildirim üretip konsola yazar ve log dosyasına kaydeder.

Son çalıştırmada doğrulanan davranışlar:
- Tüm gerçek saldırganlar doğru seviyede "YAKALANDI" (bkz. 2. Katman
  bölümündeki tablo).
- Her YUKSEK seviyeli IP için hem bildirim hem "simüle izolasyon" kaydı
  üretildi ve log dosyasına yazıldı.
- Güvenilir işaretlenen cihaz (`192.168.1.50`) hem risk tablosunda hem
  tepki raporunda tamamen görünmez oldu — whitelist'in doğru çalıştığının
  kanıtı.
- Log dosyası her çalıştırmada önceki kayıtların üzerine yazmadı, yeni
  satırlar olarak eklendi (zaman damgalarıyla ayırt edilebilir iki ayrı
  test koşusu log dosyasında yan yana görüldü).

## Gerçek Ağ Testi (VirtualBox, İzole VM Ortamı)

Şimdiye kadarki tüm testler **yapay (sahte) veriyle** yapılmıştı. Bu bölüm,
sistemin **gerçek ağ paketleriyle**, gerçek saldırı araçlarına karşı nasıl
davrandığını belgeler.

### Test ortamı

- VirtualBox üzerinde, internete ve ev/okul ağına **tamamen kapalı** bir
  "Host-Only" ağ kuruldu (`192.168.56.0/24`).
- İki Ubuntu VM: **hedef** (`192.168.56.102`, Auto_SiperCELL'in çalıştığı
  makine, SSH servisi açık) ve **saldırgan** (`192.168.56.101`, `nmap` ve
  `hydra` kurulu).
- Paket kurulumları (apt/pip/git) için VM'lere **ayrıca** geçici bir NAT
  bağdaştırıcısı eklendi; test trafiğinin kendisi yine sadece izole
  Host-Only arayüzünden (`enp0s3`) geçti.

### Yöntem: `src/canli_akis.py`

1-2-3. Katman'ı GERÇEK paketlerle beslemek için yeni bir dosya yazıldı:
`canli_akis.py`. Bu dosya, `scapy` ile belirli bir süre (örn. 30-60 sn)
boyunca ham TCP paketlerini dinler, her yeni bağlantı denemesini (SYN
bayrağı) bizim "ağ olayı" formatımıza çevirir, süre bitince aynı
`pipeline.py` mantığıyla (1→2→3 Katman) analiz eder.

**Dokümante edilen bir tasarım sınırı:** Şifreli trafiğin (örn. SSH) içeriğini
okuyamadığımız için, bir bağlantı denemesinin "başarılı mı değil mi"
olduğunu paket seviyesinde bilemiyoruz. Bu yüzden her yeni bağlantı
denemesi `basarili: False` kabul edildi. Bu, `bruteforce_watch`'ı aslında
"bu IP kısa sürede çok fazla bağlantı denemesi yapıyor" diyen bir hız
sınırlayıcıya (rate limiter) yaklaştırıyor; kimlik doğrulama sonucunu
gerçekten denetleyen bir mekanizma değil. ARP ve DNS modüllerinin canlı
testi bu turun kapsamı dışında bırakıldı (sahte DNS sunucusu gibi ek
araçlar gerektiriyor) — sonraki adım olarak not edildi.

### Sonuç 1: `nmap` port taraması

Saldırgan VM'den: `sudo nmap -p 1-1000 -T4 192.168.56.102` (1000 porta,
~1.6 saniyede istek). Sonuç:

| IP | Puan | Seviye | Tetiklenen Türler |
|---|---|---|---|
| 192.168.56.101 | 100/100 | YUKSEK | BRUTEFORCE_SUPHESI, HIZLI_PORT_TARAMASI_SUPHESI, TRAFIK_HACMI_ANOMALISI |

**Bulgu:** Üç modül de aynı anda tetiklendi. Sebebi: `basarili: False`
yaklaşıklaması yüzünden, çok sayıda FARKLI porta giden paketler hem "tarama"
hem "brute-force" tanımına birden uyuyor (ikisi de "kısa sürede çok fazla
bağlantı denemesi" diyor, port çeşitliliğine bakmadan). Yanlış bir sonuç
değil — sistem bu IP'yi doğru şekilde en yüksek risk seviyesinde
işaretledi — ama "neden"in birden fazla modülden gelmesi, paket-seviyeli
yaklaşıklamanın bir sınırı olarak not edilmelidir.

### Sonuç 2: `hydra` ile SSH brute-force (karşılaştırma testi)

Aynı anda, farklı bir koşuda, saldırgan VM'den SADECE tek bir porta (22)
yönelik bir saldırı üretildi: `hydra -l hedef -P sifreler.txt
ssh://192.168.56.102` (8 şifre denemesi). Sonuç:

| IP | Puan | Seviye | Tetiklenen Türler |
|---|---|---|---|
| 192.168.56.101 | 40/100 | ORTA | BRUTEFORCE_SUPHESI |

**Bulgu:** Bu sefer SADECE `BRUTEFORCE_SUPHESI` tetiklendi — port taraması
ve hacim anomalisi hiç tetiklenmedi. Bu, Sonuç 1'deki bulguyu doğruluyor:
sistem, saldırı TEK bir porta yoğunlaştığında temiz bir brute-force imzası
üretebiliyor; saldırı ÇOK SAYIDA porta yayıldığında ise (port taraması),
birden fazla modül aynı anda (doğru şekilde) tetikleniyor. İki sonuç
birbirini tamamlıyor ve modüllerin gerçek trafikte de tutarlı çalıştığını
gösteriyor.

### Sonuç 3: ARP sahteciliği (gerçek canlı test)

Saldırgan VM'den, gerçekte var olmayan bir "ağ geçidi" IP'si (`192.168.56.50`)
için `src/arp_saldiri_uret.py` ile art arda FARKLI MAC adresleri iddia eden
sahte ARP cevapları gönderildi. Hedef VM'de aynı anda `arp_watch.py`
(mevcut `canli_izle()` fonksiyonu, yeni kod yazmaya gerek kalmadı) bu
trafiği pasif olarak dinledi.

**Sonuç:** 3. MAC değişiminden itibaren (varsayılan `tekrar_esigi=3` ile
birebir uyumlu), hedef VM'in ekranında gerçek zamanlı `[KRİTİK] ... olası
ARP sahteciliği (MITM) saldırısı şüphesi!` uyarıları üretildi — yapay
veriyle elde edilen sonuçla (Katman 1 testleri) tamamen tutarlı. Bu, ARP
modülünün tek bir yeni satır kod yazılmadan, doğrudan gerçek ağda
çalıştığını kanıtlıyor.

### Sonuç 4: DNS sahteciliği (gerçek canlı test)

Gerçek bir DNS sunucusu kurmaya gerek kalmadan, `src/dns_saldiri_uret.py`
ile scapy kullanılarak doğrudan sahte bir DNS CEVAP paketi üretildi:
`"test.local"` alan adı için gerçekte doğru olan `192.168.56.102` yerine
YANLIŞ bir IP (`66.66.66.66`) döndürüldü. Hedef VM'de `dns_izle_test.py`
(yeni yazılan, `dns_spoof_watch.tespit_et()`'i gerçek paketlere bağlayan
küçük bir dinleme katmanı) bu trafiği pasif olarak dinledi.

**Sonuç:** Paket ağa gönderildiği anda hedef VM'in ekranında gerçek
zamanlı `[KRİTİK] DNS sahteciliği şüphesi: {..., 'domain': 'test.local',
'beklenen_ip': '192.168.56.102', 'gelen_ip': '66.66.66.66', ...}` uyarısı
üretildi — yapay veriyle elde edilen sonuçla tam tutarlı.

**Bulunan ve düzeltilen hata (yine bir "sürüm uyumsuzluğu" hatası):**
İlk denemede hiçbir uyarı üretilmedi, ancak `tcpdump` ile ham trafiğe
bakıldığında paketin ağda doğru şekilde gittiği doğrulandı — yani sorun
ağda değil, kodumuzdaydı. Kök neden: kurulan scapy sürümü (`2.8.0`),
eski sürümlerden farklı olarak DNS cevap kaydını (`dns.an`) artık TEK bir
obje değil, bir **liste** olarak döndürüyor. `dns_izle_test.py`, eski
davranışı varsayıp `isinstance(dns.an, DNSRR)` kontrolü yapıyordu; bu
kontrol yeni sürümde her zaman `False` dönüyor ve tespit sessizce
atlanıyordu (hata fırlatmadan, yanlış ama "sorunsuz görünen" bir sonuç --
tıpkı 2. Katman'da bulunan "sihirli string" hatası gibi). Düzeltme:
`dns.an` hem liste hem tekil obje olabileceği için ikisini de destekleyen
bir kontrol eklendi. Bu, kütüphane sürüm farklarının da sessiz hatalara
yol açabileceğini gösteren, rapora eklenmeye değer bir başka bulgu.

### Genel değerlendirme

Gerçek ağ testleri, yapay veriyle elde edilen sonuçlarla **tutarlı**:
sistem gerçek saldırı araçlarını (nmap, hydra, elle hazırlanmış sahte ARP
ve DNS trafiği) doğru şekilde yakalıyor, doğru risk seviyesine çıkarıyor
ve doğru aksiyonu öneriyor. **Dört saldırı türünün tamamı** (port taraması,
brute-force, ARP sahteciliği, DNS sahteciliği) artık hem yapay veri hem
gerçek ağ trafiğiyle doğrulanmış durumda. Paket-seviyeli yaklaşıklamanın
getirdiği sınır (başarı/başarısızlık bilgisi eksikliği) ve bu turda
bulunan sürüm uyumsuzluğu hatası açıkça belgelendi.

## Web Arayüzü

`src/disa_aktar.py`, `pipeline.py` ile aynı 1-2-3. Katman akışını çalıştırıp
sonucu `web/results.json` dosyasına yazar. `web/index.html` + `style.css`
+ `script.js`, bu JSON'u okuyup koyu temalı bir risk panelinde gösterir:
özet sayı kartları (Yüksek/Orta/Düşük/Ham Tespit), seviye bazlı filtreleme,
renkli risk kartları (puan çubuğu, tespit türü etiketleri, kanıt listesi).
Hem geliştirici ortamında hem kullanıcının kendi Windows makinesinde
(`py -m http.server` ile `web/` klasöründen sunularak) test edilip görsel
olarak doğrulandı.

## 4. Katman (Yenilik): Agent Tabanlı Akıllı Analiz

Projeye, temel 3 katmanın üzerine **isteğe bağlı bir 4. katman** eklendi:
`src/agent_analiz.py`, Google Gemini API'sini kullanarak iki ayrı LLM
çağrısından oluşan gerçek bir **agent zinciri (pipeline)** çalıştırır:

1. **Triyaj Agent** — risk motorunun ham verisini (puan, tespit türleri,
   kanıtlar) alır, olayı teknik bilgisi olmayan bir kullanıcıya 2-3
   cümleyle, sade Türkçe ile açıklar.
2. **Tavsiye Agent** — Triyaj Agent'ın ÇIKTISINI (kendi ham veriyi değil)
   girdi olarak alır, sistemin önerdiği aksiyonla (İZLE/UYAR/ENGELLE)
   birlikte, sıradan bir ev kullanıcısına yönelik somut ve uygulanabilir
   bir tavsiye listesi üretir.

İkinci agent birincinin yorumuna dayandığı için bu gerçek bir zincir,
tek bir büyük prompt değil — her agent'ın ayrı bir rolü ve ayrı bir LLM
çağrısı var.

**Tasarım kararları:**
- Maliyet/süre nedeniyle bu zincir **sadece ORTA ve YUKSEK** riskli
  IP'ler için çalıştırılır (`disa_aktar.py` içinde filtrelenir); DUSUK
  riskli onlarca IP için LLM çağırmak gereksiz olurdu.
- **Opsiyonel katman**: `GEMINI_API_KEY` ortam değişkeni tanımlı değilse,
  bu katman sessizce atlanır ve temel sistem (1-3. Katman) hiçbir
  kesintiye uğramadan çalışmaya devam eder — agent katmanı sistemin
  çalışması için bir ön koşul değil, bir zenginleştirme.
- API anahtarı koda yazılmaz / repoya commitlenmez; ortam
  değişkeninden okunur.

**Karşılaşılan ve çözülen sorun:** İlk denenen model (`gemini-3.8-flash`)
geçici sunucu yoğunluğu (`503 UNAVAILABLE`) hatası verdi; bir sonraki
denenen model (`gemini-2.5-flash`) API tarafından "yeni kullanıcılara
kapatıldı" (`404`) hatasıyla reddedildi ve hata mesajının kendisi
güncel alternatifi (`gemini-3.5-flash-lite`) önerdi. Bu modelle zincir
başarıyla çalıştı ve iki agent'ın çıktısı da web arayüzündeki ilgili
risk kartına ("🤖 Yapay Zeka Analizi") eklendi.

## Kullanıcı Testi (Mini Kullanılabilirlik Pilotu)

Teknik doğrulamanın yanında, web panelinin ve 4. Katman (agent) açıklamalarının
gerçekten anlaşılır olup olmadığını ölçmek için küçük ölçekli bir kullanılabilirlik
pilotu yapıldı: **5 kişiye** (oda arkadaşları, teknik güvenlik bilgisi olmayan
kullanıcılar) web panelindeki risk kartları ve agent'ın ürettiği açıklama/tavsiye
metinleri gösterildi.

**Sonuç:** 5 kişinin **tamamı**, ekrandaki bilgiye bakarak o an için yapılması
gereken kısa vadeli aksiyonu (örn. "modemin fişini çek", "bu cihazdan bankacılık
işlemi yapma") doğru şekilde anladığını belirtti. Bu, 4. Katman'ın tasarım amacını
(ham teknik tespiti, teknik bilgisi olmayan bir kullanıcının anlayıp aksiyona
geçebileceği bir dile çevirmek) doğrulayan ilk somut, gerçek kullanıcı bulgusudur.

**Sınır:** Bu, gerçek bir saldırı sırasında alınan bir geri bildirim değil, panelin
göründüğü haliyle (önceden üretilmiş örnek veri) bir kullanılabilirlik testidir;
katılımcı sayısı küçüktür ve rastgele seçilmemiştir. Daha büyük ölçekli, gerçek
saldırı senaryolarını da içeren bir pilot, sonraki adım olarak planlanmaktadır.

## Sonradan Tamamlanan 4 İyileştirme

Önceki sürümde "Sonraki Adımlar" olarak listelenen dört madde, VM gerçek
ağ testinden sonra ayrı bir çalışma turunda tamamlandı ve her biri hem
kendi başına hem de tam regresyon testiyle (`coklu_test.py`, `pipeline.py`)
doğrulandı.

### 1. Port çeşitliliğine bakarak tarama/brute-force ayrımı

"Sonuç 1" bölümünde belgelenen gerçek bulgu (bir `nmap` taramasının hem
port taraması hem brute-force olarak çifte tetiklenmesi) `bruteforce_watch.py`'ye
eklenen bir **port çeşitliliği oranı** kontrolüyle giderildi: bir zaman
penceresi içindeki başarısız denemeler, eğer çok sayıda **farklı** porta
dağılmışsa (oran > %30), artık brute-force olarak değil, sadece port
taraması olarak sınıflandırılıyor (tek bir hedef porta yoğunlaşan gerçek
brute-force saldırıları etkilenmedi). Regresyon sonrası doğrulanan somut
kazanım: saf port tarayıcı IP'ler (`10.0.0.50/51/52`), önceden çifte
sayım yüzünden yanlışlıkla `85/YUKSEK` alıyordu, düzeltme sonrası doğru
şekilde `30/ORTA` alıyor — Recall %100 olarak korundu.

### 2. Risk puanına zaman bazlı sönme (decay)

`risk_engine.py`'ye **isteğe bağlı** (varsayılan kapalı) bir üstel sönme
mekanizması eklendi: `risk_hesapla(..., simdi=time.time())` çağrıldığında,
her IP'nin puanı son görülme zamanından bu yana geçen süreye göre
yarı-ömür (varsayılan 30 dakika) esasıyla azalır — 30 dakika sonra puan
yarıya, 5 saat (10 yarı ömür) sonra pratik olarak sıfıra iner. "Kritik tür"
kuralı (ARP/DNS her zaman YUKSEK) da aynı süreyle sınırlandırıldı; çok
eski bir ARP tespiti artık sonsuza dek YUKSEK'te kilitli kalmıyor.
Decay'in **varsayılan olarak kapalı** olması bilinçli bir tasarım kararı:
yapay test verisi (`traffic_simulator.py`) gerçek epoch zaman damgası
değil küçük göreli sayılar kullanıyor; `simdi` parametresi verilmediği
sürece sistem eskisi gibi davranıyor, böylece tüm mevcut test paketi
(Precision/Recall/F1 sonuçları dahil) hiç bozulmadı. Decay, ileride
`canli_akis.py` sürekli/canlı modda çalıştırıldığında `simdi=time.time()`
ile devreye alınacak.

### 3. Üçüncü agent: Denetim/Güvenlik Agent

4. Katman'daki agent zinciri 2'den 3 LLM çağrısına çıkarıldı: Triyaj →
Tavsiye → **Denetim Agent**. Denetim Agent, Tavsiye Agent'ın ürettiği
metni bir LLM'e tekrar göstererek "bu tavsiye, bildirilen risk seviyesiyle
orantılı mı, yasa dışı/tehlikeli bir karşı-eylem öneriyor mu" sorusunu
sorduruyor ve onaylıyor / düzeltiyor. Önemli bir güvenlik katmanı: Denetim
Agent'ın kendisi de kör güvenilmiyor — önce **sabit, değiştirilemez bir
Python anahtar kelime filtresi** (`YASAKLI_IFADELER`: "karşı saldır",
"hackle", "intikam" vb.) çalışıyor; bu filtre bir eşleşme bulursa LLM'e
hiç sorulmadan tavsiye reddedilip sabit, güvenli bir yedek metinle
değiştiriliyor. Böylece zincirin en az bir halkası kural tabanlı ve
LLM'in olası halüsinasyonundan tamamen bağımsız kalıyor — projenin baştan
beri sürdürdüğü "nihai karar her zaman kural tabanlı motordan gelir"
felsefesiyle tutarlı. Web panelinde her risk kartına, denetim sonucunu
gösteren küçük bir rozet eklendi (✓ Denetimden geçti / ✎ Düzeltildi /
⚠ Güvenlik filtresi devrede).

### 4. Gerçek engelleme mekanizması (izole test ağında)

`tepki_motoru.py`'ye, YUKSEK seviyeli IP'ler için artık sadece simüle
değil, **gerçekten** `iptables` ile bir DROP kuralı ekleyebilen
(`gercek_engelleme_etkin=True` ile isteğe bağlı olarak açılan) bir
fonksiyon eklendi. Varsayılan davranış (`gercek_engelleme_etkin=False`)
tamamen değişmeden kalıyor — tüm mevcut sistem, bu bayrak açıkça
etkinleştirilmeden eskisi gibi simüle modda çalışmaya devam ediyor.
İki güvenlik sınırı bilinçli olarak eklendi:
- **ARP istisnası:** ARP tespitlerinde "ip" alanı saldırganın kendisi
  değil, **taklit edilen kimliktir** (genelde ağ geçidi) — bu yüzden
  ARP kaynaklı tespitler gerçek engellemeye hiçbir zaman dahil edilmez
  (yoksa sistem kendi ağ geçidini bloke edip kendi kendine DoS
  uygulayabilirdi); bu IP'ler için her zaman simüle mesajı üretilir.
- **Sessiz geri düşüş (graceful fallback):** `iptables`/`sudo` komutu
  bulunamazsa veya başarısız olursa (ör. yetkisiz bir ortamda), fonksiyon
  hata fırlatmadan `False` döner ve sistem otomatik olarak simülasyon
  moduna geri düşer.
- Bu özellik yalnızca **kendi izole VM test ağında**, kullanıcının kendi
  kararıyla açılmak üzere tasarlanmıştır; gerçek/üretim bir ağda
  kullanılmamalıdır.

Sandbox'ta `iptables -I/-C/-D INPUT -s <test-ip> -j DROP` döngüsü
(ekleme → doğrulama → kaldırma) uçtan uca test edildi ve temiz çalıştığı
doğrulandı; ayrıca aynı senaryoda bir ARP tespitli IP'nin gerçek
engellemeye hiç girmediği, sadece bilinçli simüle mesajı ürettiği
doğrulandı.

### Dördü birlikte: son regresyon sonucu

Dört değişiklik birlikte, tüm test paketi üzerinden tekrar koşturuldu:
`coklu_test.py` (20 tekrar) Recall %100.00 (std sapma %0.00) olarak
sabit kaldı, Precision ortalaması %77-81 bandında (önceki sürümle
tutarlı doğal varyans içinde) kaldı; `pipeline.py`'nin doğrulama adımında
**11 gerçek saldırgan IP'nin tamamı** hâlâ "YAKALANDI" olarak işaretlendi,
hiçbiri kaçırılmadı.

## Sonraki Adımlar

1., 2., 3. ve 4. Katman (agent, artık 3 alt-agent'lı) tamamlandı; web
arayüzü tamamlandı; 5 tespit modülünün tamamı hem yapay veri hem gerçek
ağda doğrulandı; yukarıdaki 4 iyileştirme de tamamlanıp doğrulandı.
Kalan, bilinçli olarak bu sürümün kapsamı dışında bırakılan konular:
- ARP ve DNS modüllerinin **sürekli/canlı** modda (tek seferlik test
  betikleri değil, `canli_akis.py` ile 7/24 çalışan bir servis olarak)
  çalıştırılması.
- Gerçek bir modem/router firmware'ine entegrasyon (şu an sadece bir
  Linux test makinesinde `iptables` ile çalışıyor).
- Daha büyük ölçekli, rastgele seçilmiş bir kullanılabilirlik pilotu
  (şu anki pilot 5 kişilik ve kolaylık örneklemesi).

Bu belge, yarışma başvurusu öncesindeki son teknik durumu yansıtmaktadır.
