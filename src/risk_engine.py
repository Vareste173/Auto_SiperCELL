"""
Auto_SiperCELL - 2. Katman: Bağlamlandırma (Risk Puanlama Motoru)

ÖĞRENME NOTU:
1. katmandaki 5 modül (port_scan_watch, bruteforce_watch, volume_anomaly_watch,
arp_watch, dns_spoof_watch) birbirinden BAĞIMSIZ çalışıyordu. Bu dosya onları
BİRLEŞTİRİP tek bir "risk puanı" çıkarır.

Mantık:
1. Her tespit türüne bir CİDDİYET AĞIRLIĞI verilir (ne kadar tehlikeli).
2. Bir IP için gelen tüm tespitlerin ağırlıkları toplanır.
3. Bir IP BİRDEN FAZLA FARKLI TÜRDE şüpheli davranış gösterirse (örn. hem
   tarama hem brute-force), bu tesadüf olma ihtimali düşüktür -> bonus puan.
4. Toplam puan 0-100 aralığına sıkıştırılır (cap edilir) ve bir SEVİYEYE
   (düşük/orta/yüksek) çevrilir.

Girdi formatı: tespit_et() fonksiyonlarının döndürdüğü sözlüklerin birleşik
listesi. Her sözlükte en az "src_ip" (ARP için "ip") ve "tur" alanı olmalı.
"""

from collections import defaultdict

# Her tespit türünün ciddiyet ağırlığı (0-100 arası)
#
# ÖĞRENME NOTU (bulunan hata): arp_watch.py dosyasının bazı sürümleri
# "ARP_MITM_SUPHESI", bazıları "ARP_SPOOF_SUPHESI" ismini kullanıyor.
# İkisi de aynı şeyi ifade ediyor (ARP sahteciliği), bu yüzden İKİSİNİ DE
# buraya ekliyoruz -- böylece hangi isim kullanılırsa kullanılsın sistem
# doğru ağırlığı verir. Gerçek projelerde bu tür "sihirli string" (magic
# string) uyuşmazlıkları sessiz hatalara yol açabilir, bu yüzden ileride
# tüm modüllerde TEK bir ortak isim kullanmak daha sağlıklı olur.
CIDDIYET_AGIRLIKLARI: dict[str, int] = {
    "ARP_MITM_SUPHESI": 50,
    "ARP_SPOOF_SUPHESI": 50,
    "DNS_SAHTECILIGI_SUPHESI": 50,
    "BRUTEFORCE_SUPHESI": 40,
    "HIZLI_PORT_TARAMASI_SUPHESI": 30,
    "YAVAS_PORT_TARAMASI_SUPHESI": 25,
    "TRAFIK_HACMI_ANOMALISI": 20,
}

# Birden fazla FARKLI türde tespit varsa, her ek tür için bonus puan
COKLU_SINYAL_BONUSU = 15

# KRİTİK türler: bunlardan biri görülürse, puan ne olursa olsun seviye
# otomatik olarak YUKSEK sayılır. Çünkü bu türler (trafiği ele geçirme,
# sahte yönlendirme) tek başına bile çok ciddi sonuçlar doğurabilir.
KRITIK_TURLER = {"ARP_MITM_SUPHESI", "ARP_SPOOF_SUPHESI", "DNS_SAHTECILIGI_SUPHESI"}


def _ip_al(tespit: dict) -> str:
    """ARP tespitlerinde 'ip', diğerlerinde 'src_ip' alanı kullanılıyor."""
    return tespit.get("src_ip") or tespit.get("ip")


def _zaman_al(tespit: dict) -> float | None:
    """
    ÖĞRENME NOTU: Tespit sözlüklerinde zaman bilgisi her modülde AYNI isimle
    tutulmuyor -- çoğu modül 'pencere_baslangic' kullanıyor, ama
    dns_spoof_watch doğrudan 'zaman' kullanıyor. Bu da aslında bir önceki
    "sihirli string" hatasıyla aynı aile: farklı yazılmış modüller arasında
    isimlendirme tutarsızlığı. Burada ikisini de deniyoruz, hiçbiri yoksa
    None dönüyoruz.
    """
    return tespit.get("pencere_baslangic", tespit.get("zaman"))


def risk_hesapla(
    tum_tespitler: list[dict],
    guvenilir_ipler: set[str] | None = None,
) -> dict[str, dict]:
    """
    tum_tespitler: farklı modüllerden gelen tüm tespit sözlüklerinin
    birleştirilmiş listesi.

    guvenilir_ipler: (ÖĞRENME NOTU -- whitelist) Bilinen/güvenilir cihazların
    (örn. kendi modeminiz, kendi DNS sunucunuz) IP'leri. Bu kümede olan bir
    IP'den gelen tespitler TAMAMEN göz ardı edilir -- yani bu cihazlar risk
    motoruna hiç girmez. Gerçek üründe bu liste, kullanıcının web arayüzünden
    "bu cihaza güveniyorum" diyerek işaretlediği cihazlardan oluşur.

    Döndürür: {
        ip: {
            "puan": int,
            "seviye": str,
            "tetiklenen_turler": set,
            "kanitlar": list[dict],       # bu puanı oluşturan ham tespitler
            "son_gorulme_zamani": float | None,  # en son ne zaman tetiklendi
        }
    }
    """
    guvenilir_ipler = guvenilir_ipler or set()

    ip_bazli_turler: dict[str, set[str]] = defaultdict(set)
    ip_bazli_kanitlar: dict[str, list[dict]] = defaultdict(list)
    ip_bazli_son_gorulme: dict[str, float] = {}

    for tespit in tum_tespitler:
        ip = _ip_al(tespit)
        tur = tespit.get("tur")
        if ip is None or tur is None:
            continue
        if ip in guvenilir_ipler:
            continue  # güvenilir cihaz -- risk motoruna dahil edilmiyor

        ip_bazli_turler[ip].add(tur)
        ip_bazli_kanitlar[ip].append(tespit)

        zaman = _zaman_al(tespit)
        if zaman is not None:
            onceki = ip_bazli_son_gorulme.get(ip)
            if onceki is None or zaman > onceki:
                ip_bazli_son_gorulme[ip] = zaman

    sonuc: dict[str, dict] = {}

    for ip, turler in ip_bazli_turler.items():
        # Temel puan: tetiklenen türlerin ağırlıklarının toplamı
        temel_puan = sum(CIDDIYET_AGIRLIKLARI.get(tur, 10) for tur in turler)

        # Çoklu sinyal bonusu: 2. ve sonraki her farklı tür için ekstra puan
        coklu_sinyal_bonus = max(0, len(turler) - 1) * COKLU_SINYAL_BONUSU

        toplam_puan = min(100, temel_puan + coklu_sinyal_bonus)

        # Kritik tür kontrolü: puan eşiğinden bağımsız olarak YUKSEK yap
        kritik_tetiklendi = bool(turler & KRITIK_TURLER)

        if kritik_tetiklendi or toplam_puan >= 60:
            seviye = "YUKSEK"
        elif toplam_puan >= 30:
            seviye = "ORTA"
        else:
            seviye = "DUSUK"

        sonuc[ip] = {
            "puan": toplam_puan,
            "seviye": seviye,
            "tetiklenen_turler": turler,
            "kanitlar": ip_bazli_kanitlar[ip],
            "son_gorulme_zamani": ip_bazli_son_gorulme.get(ip),
        }

    return sonuc


def rapor_yazdir(risk_sonuclari: dict[str, dict]) -> None:
    # Yüksek riskten düşüğe doğru sırala, okuması daha kolay olsun
    siralanmis = sorted(risk_sonuclari.items(), key=lambda x: x[1]["puan"], reverse=True)

    print("=" * 60)
    print("RİSK PUANLAMA RAPORU")
    print("=" * 60)
    for ip, bilgi in siralanmis:
        turler_str = ", ".join(sorted(bilgi["tetiklenen_turler"]))
        print(f"{ip:<18} | Puan: {bilgi['puan']:>3} | Seviye: {bilgi['seviye']:<6} | Türler: {turler_str}")
    print("=" * 60)


if __name__ == "__main__":
    # Öğrenme amaçlı örnek: bir IP hem tarama hem brute-force yapmış,
    # başka bir IP sadece hafif bir hacim anomalisi vermiş.
    ornek_tespitler = [
        {"src_ip": "10.0.0.5", "tur": "HIZLI_PORT_TARAMASI_SUPHESI"},
        {"src_ip": "10.0.0.5", "tur": "BRUTEFORCE_SUPHESI"},
        {"src_ip": "10.0.3.9", "tur": "TRAFIK_HACMI_ANOMALISI"},
        {"ip": "192.168.1.1", "tur": "ARP_MITM_SUPHESI"},
    ]

    risk_sonuclari = risk_hesapla(ornek_tespitler)
    rapor_yazdir(risk_sonuclari)