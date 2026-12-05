# Auto_SiperCELL

**Ev ve küçük işletme ağları için otomatik tehdit tespit ve engelleme sistemi.**

> Turkcell "Yarının Teknoloji Liderleri" Proje Yarışması — Sağlık, Eğitim ve Erişilebilir Yaşam Teknolojileri / Siber Güvenlik ve Dijital Güven teması için geliştirilmektedir.

## Problem

Türkiye'deki ev/küçük işletme modemlerinin (TP-Link, Zyxel, Türk Telekom, vb.) çoğu
temel bir firewall ve bağlı cihaz listesi sunar, ama:

- Tehdit tespiti **manuel**dir — kullanıcı modem paneline girip kendisi bakmalı.
- Şüpheli davranış (port taraması, tekrarlanan başarısız giriş denemesi, ARP
  sahteciliği belirtisi) **otomatik olarak işaretlenmez.**
- Piyasadaki otomatik çözümler (Firewalla, Fing vb.) **ayrı bir donanım** gerektirir,
  Türkçe değildir ve Türkiye kullanıcısına göre tasarlanmamıştır.

## Çözüm

Auto_SiperCELL, bir ağdaki trafiği pasif olarak izleyen, bilinen şüpheli örüntüleri
(port taraması, ARP anomali, tekrarlanan başarısız bağlantı denemesi gibi) tespit
eden, bunları bağlamla birleştirip risk puanı çıkaran ve otomatik/yarı otomatik
tepki (uyarı, geçici izolasyon) veren bir yazılım katmanıdır.

Hedef: bu mantığın ayrı bir kutuya değil, **ISP'nin sağladığı modeme gömülü**
bir hizmet olarak sunulabilmesi — kullanıcının ek bir cihaz almasına gerek kalmadan.

## Mimari (3 katman)

```
┌─────────────────────────────────────────┐
│ 1. ALGILA (Detection)                    │
│    Ağ trafiğini pasif izler, şüpheli      │
│    örüntüleri (port taraması, ARP         │
│    anomalisi, tekrarlı başarısız giriş)   │
│    ham sinyal olarak çıkarır.             │
├─────────────────────────────────────────┤
│ 2. BAĞLAMLA (Correlation)                │
│    Birden fazla ham sinyali birleştirip   │
│    zaman çizelgesi kurar, ağın normal     │
│    davranış taban çizgisiyle karşılaştırıp│
│    risk puanı üretir.                     │
├─────────────────────────────────────────┤
│ 3. TEPKİ VER (Response)                   │
│    Sade Türkçe uyarı gösterir; riski      │
│    yüksekse şüpheli cihazı geçici olarak  │
│    izole eder; olayı kayda geçirir.       │
└─────────────────────────────────────────┘
```

## Durum

🚧 Erken geliştirme aşaması — MVP hedefi: ev/test ağında çalışan 1. ve 3. katman,
temel seviyede 2. katman.

## Kapsam dışı (şimdilik)

- Gerçek bir Turkcell modemine gömülü üretim entegrasyonu (vizyon aşaması)
- Web sitesi / sunucu tarafı koruma (WAF) — ayrı bir problem alanı
- Mobil uygulama (ilk sürüm: terminal + basit web paneli)

## Test ortamı

Yalnızca kendi kurduğunuz izole test ağında (sanal makineler veya ayrı bir
Wi-Fi ağı) çalıştırın. Başkasına ait bir ağda tarama veya izleme yapmayın.

## Geliştirici

Yazılım Mühendisliği, 3. sınıf — Medine Gül Enser

## Lisans

MIT — bkz. [LICENSE](LICENSE)
