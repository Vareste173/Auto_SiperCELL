# Doğruluk Sonuçları (1. Katman — Algılama)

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

## Sonraki Adımlar (2. ve 3. Katman)

Bu sonuçlar yalnızca **1. Katman (Algılama)** için geçerlidir. Projenin
geri kalan kısmı:
- **2. Katman (Bağlamlandırma):** Birden fazla ham sinyali birleştirip
  risk puanı çıkarma.
- **3. Katman (Tepki):** Kullanıcıya bildirim, yüksek riskte otomatik
  izolasyon, olay kaydı.

Bu katmanlar tamamlandığında, uçtan uca sistemin doğruluğu yeniden
test edilip bu belge güncellenecektir.
