# Doğruluk Sonuçları (1. ve 2. Katman)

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

## Sonraki Adımlar (3. Katman)

1. ve 2. Katman tamamlandı. Kalan kısım:
- **3. Katman (Tepki):** Kullanıcıya bildirim, yüksek riskte otomatik
  izolasyon, olay kaydı (loglama).
- Gerçek sanal makine/izole test ağı üzerinde uçtan uca doğrulama.
- Basit web arayüzü (HTML/CSS/JS).

Bu adımlar tamamlandığında, uçtan uca sistemin doğruluğu yeniden
test edilip bu belge güncellenecektir.