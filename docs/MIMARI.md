# Mimari Notları

## Genel Bakış

Auto_SiperCELL üç katmandan oluşur. Her katman bağımsız test edilebilir
olacak şekilde tasarlanmıştır.

### 1. Algılama Katmanı (`src/`)

Ham ağ trafiğini dinler, bilinen şüpheli örüntüleri (imza tabanlı) yakalar.

- `arp_watch.py` — ARP tablosu anomali tespiti (MITM belirtisi)
- `port_scan_watch.py` — kısa sürede çok sayıda porta bağlantı denemesi (planlanan)
- `bruteforce_watch.py` — tekrarlanan başarısız kimlik doğrulama denemesi (planlanan)

Her modül, ham bir "olay" (event) üretir: `{zaman, kaynak_ip, tür, detay}`.

### 2. Bağlamlandırma Katmanı (planlanan)

Algılama katmanından gelen ham olayları toplar:

- Aynı kaynaktan gelen birden fazla olayı zaman çizelgesinde birleştirir.
- Ağın "normal" trafiğine göre bir taban çizgisi (baseline) oluşturur
  (örnek: günün hangi saatinde ne kadar trafik normal).
- Olaylara risk puanı atar (düşük / orta / yüksek).

### 3. Tepki Katmanı (planlanan)

- Düşük risk: sadece logla.
- Orta risk: kullanıcıya sade Türkçe bildirim gönder.
- Yüksek risk: şüpheli cihazı geçici karantina listesine al (test ortamında
  ARP tablosu manipülasyonu veya basit bir iptables kuralı ile simüle edilir).

## Test Ortamı Önerisi

- 2 sanal makine (saldırgan + hedef) + izleyici makine, hepsi aynı NAT ağında.
- VEYA: ayrı bir eski router + birkaç eski cihaz ile fiziksel izole test ağı.
- Gerçek bir eve/işyerine ait üretim ağında ASLA test yapılmaz.

## Turkcell Modemine Entegrasyon (Vizyon — MVP Kapsamı Dışı)

Üretim senaryosunda bu mantığın OpenWrt tabanlı bir modem firmware'ine veya
modemin yanında çalışan hafif bir servise taşınması hedeflenir. Bu, yarışma
süresi içinde hedeflenmez; başvuru dokümanında büyüme/yol haritası olarak
sunulur.
