"""
Auto_SiperCELL - Uçtan Uca Akış (Pipeline)

ÖĞRENME NOTU:
Bu dosya, projenin "1. Katman + 2. Katman" birleşimini gösterir:

  AĞ OLAYLARI (yapay trafik)
        |
        v
  1. KATMAN: port_scan_watch, bruteforce_watch, volume_anomaly_watch
     (her biri kendi tespitlerini üretir)
        |
        v
  2. KATMAN: risk_engine.risk_hesapla()
     (tüm tespitleri birleştirip tek bir risk puanı/seviyesi çıkarır)
        |
        v
  SONUÇ: Her IP için "bu ne kadar tehlikeli?" cevabı

ARP ve DNS senaryoları, farklı veri formatları kullandığı için ayrı
üretiliyor ama onların tespitleri de aynı risk_engine'e besleniyor --
çünkü risk_engine sadece "src_ip veya ip" ve "tur" alanlarına bakıyor,
hangi modülden geldiği onun için önemli değil.
"""

import port_scan_watch
import bruteforce_watch
import volume_anomaly_watch
import arp_watch
import dns_spoof_watch
import risk_engine
import tepki_motoru

from traffic_simulator import (
    etiketli_veri_seti_uret,
    arp_senaryosu_uret,
    arp_normal_senaryosu_uret,
    dns_senaryosu_uret,
    dns_normal_senaryosu_uret,
)


def tum_tespitleri_topla(
    ag_olaylari: list[dict],
    arp_olaylari: list[dict],
    dns_olaylari: list[dict],
    guvenilir_dns_kayitlari: dict[str, str],
) -> list[dict]:
    """
    1. katmandaki TÜM modülleri çalıştırır, hepsinin tespitlerini TEK BİR
    listede birleştirir. Bu liste, risk_engine'in girdisi olacak.
    """
    tum_tespitler: list[dict] = []

    tum_tespitler.extend(port_scan_watch.tespit_et(ag_olaylari))
    tum_tespitler.extend(bruteforce_watch.tespit_et(ag_olaylari))
    tum_tespitler.extend(volume_anomaly_watch.tespit_et(ag_olaylari))
    tum_tespitler.extend(arp_watch.tespit_et(arp_olaylari))
    tum_tespitler.extend(dns_spoof_watch.tespit_et(dns_olaylari, guvenilir_dns_kayitlari))

    return tum_tespitler


if __name__ == "__main__":
    # --- 1. Adım: Yapay veri üret (ağ + ARP + DNS senaryoları) ---
    ag_olaylari, gercek_saldirganlar, kategoriler = etiketli_veri_seti_uret(
        normal_ip_sayisi=10,
        hizli_saldirgan_sayisi=3,
        yavas_saldirgan_sayisi=2,
        bruteforce_saldirgan_sayisi=2,
        hacim_saldirgan_sayisi=2,
    )

    arp_saldiri, spoof_edilen_ip = arp_senaryosu_uret()
    arp_normal = arp_normal_senaryosu_uret("192.168.1.50")
    arp_olaylari = arp_saldiri + arp_normal

    dns_saldiri, dns_saldirgan_ip, guvenilir_kayitlar = dns_senaryosu_uret()
    dns_normal = dns_normal_senaryosu_uret()
    dns_olaylari = dns_saldiri + dns_normal

    # --- 2. Adım: 1. katman -- tüm modülleri çalıştır ---
    tum_tespitler = tum_tespitleri_topla(ag_olaylari, arp_olaylari, dns_olaylari, guvenilir_kayitlar)

    print(f"Toplam ham tespit sayısı (1. katman çıktısı): {len(tum_tespitler)}\n")

    # --- 3. Adım: 2. katman -- risk puanlama ---
    #
    # ÖĞRENME NOTU (whitelist örneği): "192.168.1.50", arp_normal_senaryosu_uret
    # ile üretilen, MAC'i hiç değişmeyen sabit bir cihaz. Burada onu "biz
    # zaten güveniyoruz" diye işaretliyoruz -- gerçek üründe bu, kullanıcının
    # web arayüzünden "bu cihaza güveniyorum" diyerek işaretlediği bir liste
    # olurdu. Zaten masum olduğu için sonucu değiştirmeyecek, ama mekanizmanın
    # çalıştığını göstermek için burada tutuyoruz.
    guvenilir_ipler = {"192.168.1.50"}

    risk_sonuclari = risk_engine.risk_hesapla(tum_tespitler, guvenilir_ipler=guvenilir_ipler)

    risk_engine.rapor_yazdir(risk_sonuclari)

    # --- 4. Adım: Kısa bir doğrulama -- gerçek saldırganlarla karşılaştır ---
    print("\n--- Doğrulama: gerçek saldırganlar risk motorunda görünüyor mu? ---")
    tum_gercek_saldirganlar = gercek_saldirganlar | {spoof_edilen_ip, dns_saldirgan_ip}

    for ip in sorted(tum_gercek_saldirganlar):
        if ip in risk_sonuclari:
            bilgi = risk_sonuclari[ip]
            print(f"  {ip}: YAKALANDI -> Puan {bilgi['puan']}, Seviye {bilgi['seviye']}")
        else:
            print(f"  {ip}: KAÇIRILDI (risk motorunda hiç görünmüyor!)")

    # --- 5. Adım: 3. katman -- tepki (bildirim + loglama + simüle aksiyon) ---
    tepki_motoru.tepki_ver(risk_sonuclari)