"""
Auto_SiperCELL - Doğruluk Değerlendirmesi

ÖĞRENME NOTU:
Beş tespit modülümüz var, iki grupta:

  GRUP 1 (hepsi "kaynak IP = saldırgan" diyor, birleştirip tek bir
          precision/recall tablosunda gösterebiliriz):
    - port_scan_watch   (hızlı + yavaş tarama)
    - bruteforce_watch
    - volume_anomaly_watch

  GRUP 2 (farklı "kim suçlu" semantiği olduğu için AYRI raporlanır):
    - arp_watch         -> "hangi KİMLİK taklit ediliyor" (saldırganın
                           kendi IP'si değil)
    - dns_spoof_watch   -> kaynak IP döndürüyor ama farklı bir girdi
                           formatı (domain/cevap_ip) gerektirdiği için
                           ayrı senaryo olarak gösteriyoruz
"""

import port_scan_watch
import bruteforce_watch
import volume_anomaly_watch
import arp_watch
import dns_spoof_watch
from traffic_simulator import (
    etiketli_veri_seti_uret,
    arp_senaryosu_uret,
    arp_normal_senaryosu_uret,
    dns_senaryosu_uret,
    dns_normal_senaryosu_uret,
)


# ---------- GRUP 1: Birleştirilmiş IP-bazlı değerlendirme ----------

def tum_modulleri_calistir(tum_olaylar: list[dict]) -> set[str]:
    tahmin_edilenler = set()
    tahmin_edilenler |= {t["src_ip"] for t in port_scan_watch.tespit_et(tum_olaylar)}
    tahmin_edilenler |= {t["src_ip"] for t in bruteforce_watch.tespit_et(tum_olaylar)}
    tahmin_edilenler |= {t["src_ip"] for t in volume_anomaly_watch.tespit_et(tum_olaylar)}
    return tahmin_edilenler


def degerlendir(tum_olaylar: list[dict], gercek_saldirganlar: set[str]) -> dict:
    tahmin_edilenler = tum_modulleri_calistir(tum_olaylar)

    tum_ipler = {olay["src_ip"] for olay in tum_olaylar}
    gercek_normaller = tum_ipler - gercek_saldirganlar

    tp = len(tahmin_edilenler & gercek_saldirganlar)
    fp = len(tahmin_edilenler & gercek_normaller)
    fn = len(gercek_saldirganlar - tahmin_edilenler)
    tn = len(gercek_normaller - tahmin_edilenler)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )

    return {
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "tahmin_edilenler": tahmin_edilenler,
        "gercek_saldirganlar": gercek_saldirganlar,
    }


def rapor_yazdir(sonuc: dict, baslik: str) -> None:
    print("=" * 50)
    print(baslik)
    print("=" * 50)
    print(f"Gerçek saldırganlar   : {sonuc['gercek_saldirganlar']}")
    print(f"Sistemin tahmini      : {sonuc['tahmin_edilenler']}")
    print("-" * 50)
    print(f"True Positive  (TP)   : {sonuc['TP']}")
    print(f"False Positive (FP)   : {sonuc['FP']}")
    print(f"False Negative (FN)   : {sonuc['FN']}")
    print(f"True Negative  (TN)   : {sonuc['TN']}")
    print("-" * 50)
    print(f"Precision (kesinlik)  : {sonuc['precision']:.2%}")
    print(f"Recall (yakalama oranı): {sonuc['recall']:.2%}")
    print(f"F1 Skoru              : {sonuc['f1']:.2%}")
    print("=" * 50)


# ---------- GRUP 2: ARP ve DNS -- ayrı, basit kabul/kaçırma raporu ----------

def arp_senaryosunu_degerlendir() -> None:
    print("\n" + "#" * 50)
    print("# ARP / MITM SENARYOSU (ayrı değerlendirme)")
    print("#" * 50)

    saldiri_olaylari, spoof_edilen_ip = arp_senaryosu_uret()
    normal_olaylari = arp_normal_senaryosu_uret("192.168.1.50")

    tum_arp_olaylari = saldiri_olaylari + normal_olaylari
    tespitler = arp_watch.tespit_et(tum_arp_olaylari)
    tespit_edilen_ipler = {t["ip"] for t in tespitler}

    print(f"Saldırı altındaki (spoof edilen) kimlik : {spoof_edilen_ip}")
    print(f"Sistemin tespit ettiği şüpheli kimlikler : {tespit_edilen_ipler}")

    if spoof_edilen_ip in tespit_edilen_ipler:
        print("SONUÇ: BAŞARILI — ARP sahteciliği doğru tespit edildi.")
    else:
        print("SONUÇ: BAŞARISIZ — ARP sahteciliği kaçırıldı.")

    if "192.168.1.50" not in tespit_edilen_ipler:
        print("SONUÇ: BAŞARILI — normal/sabit cihaz yanlış alarma yol açmadı.")
    else:
        print("SONUÇ: BAŞARISIZ — normal cihaz için yanlış alarm üretildi.")


def dns_senaryosunu_degerlendir() -> None:
    print("\n" + "#" * 50)
    print("# DNS SAHTECİLİĞİ SENARYOSU (ayrı değerlendirme)")
    print("#" * 50)

    saldiri_olaylari, saldirgan_ip, guvenilir_kayitlar = dns_senaryosu_uret()
    normal_olaylari = dns_normal_senaryosu_uret()

    tum_dns_olaylari = saldiri_olaylari + normal_olaylari
    tespitler = dns_spoof_watch.tespit_et(tum_dns_olaylari, guvenilir_kayitlar)
    tespit_edilen_ipler = {t["src_ip"] for t in tespitler}

    print(f"Gerçek saldırgan IP   : {saldirgan_ip}")
    print(f"Sistemin tahmini      : {tespit_edilen_ipler}")

    if saldirgan_ip in tespit_edilen_ipler:
        print("SONUÇ: BAŞARILI — DNS sahteciliği doğru tespit edildi.")
    else:
        print("SONUÇ: BAŞARISIZ — DNS sahteciliği kaçırıldı.")


if __name__ == "__main__":
    print("\n### GRUP 1: normal + hızlı tarama + yavaş tarama + brute-force + hacim ###\n")
    olaylar, gercek_saldirganlar, kategoriler = etiketli_veri_seti_uret(
        normal_ip_sayisi=10,
        hizli_saldirgan_sayisi=3,
        yavas_saldirgan_sayisi=2,
        bruteforce_saldirgan_sayisi=2,
        hacim_saldirgan_sayisi=2,
    )
    sonuc = degerlendir(olaylar, gercek_saldirganlar)
    rapor_yazdir(sonuc, "GRUP 1: BİRLEŞTİRİLMİŞ IP-BAZLI SONUÇ")

    tahmin = sonuc["tahmin_edilenler"]
    print("\n--- Kategori bazlı detay ---")
    for kategori_adi, ip_kumesi in kategoriler.items():
        yakalanan = ip_kumesi & tahmin
        kacirilan = ip_kumesi - tahmin
        print(f"{kategori_adi.upper()}: yakalanan={yakalanan or '(yok)'}  kaçırılan={kacirilan or '(yok)'}")

    arp_senaryosunu_degerlendir()
    dns_senaryosunu_degerlendir()