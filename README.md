# Auto_SiperCELL

**Ev ve küçük işletme ağları için otomatik tehdit tespit, bağlamlandırma, tepki ve
yapay zekâ destekli açıklama sistemi.**

> Turkcell "Yarının Teknoloji Liderleri" Proje Yarışması — Siber Güvenlik ve
> Dijital Güven teması için geliştirilmiştir.

## Problem

Türkiye'deki ev/küçük işletme modemlerinin (TP-Link, Zyxel, Türk Telekom, vb.) çoğu
temel bir firewall ve bağlı cihaz listesi sunar, ama:

- Tehdit tespiti **manuel**dir — kullanıcı modem paneline girip kendisi bakmalı.
- Şüpheli davranış (port taraması, tekrarlanan başarısız giriş denemesi, ARP/DNS
  sahteciliği belirtisi) **otomatik olarak işaretlenmez.**
- Piyasadaki otomatik çözümler (Firewalla, Fing vb.) **ayrı bir donanım** gerektirir,
  Türkçe değildir ve Türkiye kullanıcısına göre tasarlanmamıştır.

## Çözüm: 4 Katmanlı Mimari

```
┌───────────────────────────────────────────────────────┐
│ 1. ALGILA (Detection)                                  │
│    Ağ trafiğini pasif izler: port taraması, ARP/DNS    │
│    sahteciliği, brute-force, trafik hacmi anomalisi.   │
├───────────────────────────────────────────────────────┤
│ 2. BAĞLAMLA (Correlation)                              │
│    Dağınık ham sinyalleri IP bazında birleştirip       │
│    0-100 arası bir risk puanı ve seviyesi üretir.      │
├───────────────────────────────────────────────────────┤
│ 3. TEPKİ VER (Response)                                │
│    Risk seviyesine göre otomatik aksiyon (izle/uyar/   │
│    engelle-simülasyonu) ve kanıta dayalı bildirim.     │
├───────────────────────────────────────────────────────┤
│ 4. AÇIKLA ( Gemini Agent Zinciri)              │
│    Triyaj Agent + Tavsiye Agent: ham teknik veriyi      │
│    sade Türkçe açıklama ve somut tavsiyeye çevirir.     │
└───────────────────────────────────────────────────────┘
```

Hedef: bu mantığın ayrı bir kutuya değil, **ISP'nin sağladığı modeme gömülü**
bir hizmet olarak sunulabilmesi — kullanıcının ek bir cihaz almasına gerek kalmadan.

## Web Paneli

`src/disa_aktar.py`, 4 katmanı çalıştırıp sonucu `web/results.json` dosyasına yazar;
`web/` klasöründeki sayfa bunu koyu temalı bir risk panelinde gösterir.

<img width="1873" height="941" alt="image" src="https://github.com/user-attachments/assets/22b05cad-b083-4c4c-b1c2-5e4404d2c227" />

DNS sahteciliği tespiti ve orta risk kartı, agent'ın ürettiği somut tavsiyelerle:

<img width="1492" height="892" alt="image" src="https://github.com/user-attachments/assets/2e7fc5b8-43fb-454f-9b1c-88cc83b09153" />

Düşük riskli (sadece logla) kartlar, agent katmanı maliyet/süre nedeniyle burada
devreye girmez:

<img width="1395" height="850" alt="image" src="https://github.com/user-attachments/assets/3f5baa59-ed2e-4e94-8cf7-5e7e7d748c09" />

## Doğrulama

Sistem iki aşamada test edilmiştir:

1. **Etiketli yapay trafik** üzerinde 20 tekrarlı istatistiksel test — ortalama
   %100 Recall, %80.9 Precision, %89.1 F1 skoru.
2. **İzole bir VirtualBox sanal ağında gerçek saldırı araçlarıyla** (nmap port
   taraması, hydra SSH brute-force, elle hazırlanmış sahte ARP/DNS paketleri)
   canlı doğrulama — 4 saldırı türünün tamamı doğru risk seviyesinde yakalandı.

Detaylı sonuçlar, bulunan/düzeltilen gerçek hatalar ve tasarım kararları için bkz.
[docs/SONUCLAR.md](docs/SONUCLAR.md).

## Kapsam dışı (şimdilik)

- Gerçek bir Turkcell modemine gömülü üretim entegrasyonu (vizyon aşaması)
- Gerçek engelleme/izolasyon mekanizması (şu an simüle ediliyor)
- Mobil uygulama (ilk sürüm: terminal + web paneli)

## Test ortamı

Yalnızca kendi kurduğunuz izole test ağında (sanal makineler veya ayrı bir
Wi-Fi ağı) çalıştırın. Başkasına ait bir ağda tarama veya izleme yapmayın.

## Kurulum

```
pip install -r requirements.txt
cd src
python3 disa_aktar.py          # (opsiyonel) GEMINI_API_KEY ortam değişkeni varsa 4. Katman da çalışır
cd ../web
python3 -m http.server 8000    # tarayıcıda http://localhost:8000
```

## Geliştirici

Medine Gül Enser — Yazılım Mühendisliği, 3. sınıf

## Lisans

MIT — bkz. [LICENSE](LICENSE)



