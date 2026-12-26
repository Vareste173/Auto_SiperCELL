# Auto_SiperCELL

**Ev ve küçük işletme ağları için otomatik tehdit tespit, bağlamlandırma, tepki ve
çok ajanlı yapay zekâ destekli açıklama sistemi.**

> Hedef: bu mantığın ayrı bir kutuya değil, **ISP'nin sağladığı modeme gömülü**
> bir hizmet olarak sunulabilmesi — kullanıcının ek bir cihaz satın almasına
> gerek kalmadan, tamamen Türkçe.

## Problem

Türkiye'deki ev/küçük işletme modemlerinin (TP-Link, Zyxel, Türk Telekom, vb.) çoğu
temel bir firewall ve bağlı cihaz listesi sunar, ama:

- Tehdit tespiti **manuel**dir — kullanıcı modem paneline girip kendisi bakmalı.
- Şüpheli davranış (port taraması, tekrarlanan başarısız giriş denemesi, ARP/DNS
  sahteciliği belirtisi) **otomatik olarak işaretlenmez.**
- Piyasadaki otomatik çözümler (Firewalla, Fing vb.) ağdaki tüm cihazları
  korur, ama **ayrı bir donanım satın almayı gerektirir**, çoğu zaman pahalıdır,
  Türkçe değildir ve Türkiye kullanıcısının alışkanlıklarına göre tasarlanmamıştır.

Küresel bir tüketici araştırmasına göre kullanıcıların %10'u ev ağını güvene almak
için hiçbir zaman proaktif bir önlem almamış, %30'u ise ev ağlarına yönelik siber
saldırıların yaygın olduğuna katılmıyor (NETGEAR, 2024) — yani bu farkındalık
boşluğu gerçek ve yaygın.

## Neden farklı?

| | Auto_SiperCELL | Firewalla / Fing |
|---|---|---|
| Ek donanım gerekli mi? | ❌ Hayır — ISP'nin modemine gömülü | ✅ Evet — ayrı bir kutu |
| Dil / arayüz | Türkçe, teknik olmayan kullanıcıya göre | İngilizce ağırlıklı |
| Teknik çıktıyı yorumlar mı? | ✅ 3 ajanlı LLM zinciri sade açıklama üretir | ❌ Ham teknik uyarı |
| Güvenlik kararı LLM'e mi bağlı? | ❌ Hayır — nihai karar kural tabanlı risk motorundan gelir | — |

## Çözüm: 4 Katmanlı Mimari

```
┌───────────────────────────────────────────────────────┐
│ 1. ALGILA (Detection)                                  │
│    Ağ trafiğini pasif izler: port taraması, ARP/DNS    │
│    sahteciliği, brute-force, trafik hacmi anomalisi.   │
│    (Port çeşitliliği oranıyla tarama/brute-force ayrımı)│
├───────────────────────────────────────────────────────┤
│ 2. BAĞLAMLA (Correlation)                              │
│    Dağınık ham sinyalleri IP bazında birleştirip       │
│    0-100 arası bir risk puanı ve seviyesi üretir.      │
│    Zaman bazlı sönme (decay): eski tespitlerin etkisi  │
│    yarı-ömür esasıyla azalır.                          │
├───────────────────────────────────────────────────────┤
│ 3. TEPKİ VER (Response)                                │
│    Risk seviyesine göre otomatik aksiyon ve kanıta     │
│    dayalı bildirim. İzole test ağında iptables ile     │
│    gerçek (opsiyonel) engelleme de desteklenir.        │
├───────────────────────────────────────────────────────┤
│ 4. AÇIKLA (Gemini — 3 Ajanlı Zincir)                   │
│    Triyaj → Tavsiye → Denetim: ham teknik veriyi sade  │
│    Türkçe açıklama ve somut tavsiyeye çevirir; Denetim │
│    Agent, tavsiyenin güvenli/orantılı olduğunu hem     │
│    sabit bir kural filtresiyle hem ikinci bir LLM       │
│    çağrısıyla denetler.                                │
└───────────────────────────────────────────────────────┘
```

Önemli tasarım ilkesi: **LLM hiçbir zaman güvenlik kararı vermez.** Nihai aksiyon
(izle/uyar/engelle) her zaman kural tabanlı risk motorundan gelir; agent katmanı
yalnızca açıklama ve tavsiye üretir, ve bu tavsiye de ayrıca denetlenir. Bu sayede
halüsinasyonlu/hatalı bir LLM çıktısı sistemin güvenlik kararını hiçbir zaman
etkileyemez.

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
   %100 Recall, ~%78-81 Precision, ~%87-89 F1 skoru.
2. **İzole bir VirtualBox sanal ağında gerçek saldırı araçlarıyla** (nmap port
   taraması, hydra SSH brute-force, elle hazırlanmış sahte ARP/DNS paketleri)
   canlı doğrulama — 4 saldırı türünün tamamı doğru risk seviyesinde yakalandı.

Ayrıca küçük ölçekli bir kullanılabilirlik pilotu yapılmıştır: 5 kişiye web
panelindeki risk kartları ve agent tavsiyeleri gösterilmiş, tamamı o an için
yapılması gereken kısa vadeli aksiyonu doğru şekilde anladığını belirtmiştir.

Detaylı sonuçlar, tasarım kararları ve dört ek iyileştirmenin (decay, port
çeşitliliği ayrımı, Denetim Agent, gerçek engelleme) doğrulama süreci için bkz.
[docs/SONUCLAR.md](docs/SONUCLAR.md).

## Kapsam dışı (şimdilik)

- Gerçek bir Turkcell modemine gömülü üretim entegrasyonu (vizyon aşaması)
- ARP/DNS modüllerinin sürekli/canlı bir servis olarak (7/24) çalıştırılması —
  şu an test betikleri ile çalıştırılıyor
- Mobil uygulama (ilk sürüm: terminal + web paneli)

> Not: gerçek engelleme mekanizması artık **opsiyonel** olarak mevcut (bkz. 3.
> Katman) — varsayılan olarak kapalıdır ve yalnızca kendi izole test ağınızda,
> bilinçli olarak açılmak üzere tasarlanmıştır; gerçek/üretim bir ağda kullanmayın.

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

Bu proje, geliştiricinin siber güvenlik alanındaki ilk projesidir; süreç boyunca
ağ güvenliği üzerine çevrimiçi eğitimler alınarak ve kendi kendine araştırılarak
öğrenilmiş, scapy ile paket analizi, ARP/DNS/TCP protokolleri ve LLM tabanlı
multi-agent sistem kurma konularında uygulamalı deneyim kazanılmıştır.

## Lisans

MIT — bkz. [LICENSE](LICENSE)

## Lisans

MIT — bkz. [LICENSE](LICENSE)
