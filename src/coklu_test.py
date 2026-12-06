"""
Auto_SiperCELL - Çoklu Test Ortalaması

ÖĞRENME NOTU:
evaluate.py'yi tek seferde çalıştırdığımızda, veri rastgele (random)
üretildiği için her çalıştırmada biraz farklı Precision/Recall çıkabiliyor.
Tek bir çalıştırmanın sonucunu rapor etmek yanıltıcı olabilir.

Bunun yerine: aynı testi N kere (örn. 20) tekrarlayıp ORTALAMASINI alıyoruz.
Bu, istatistikte "birden fazla deney yapıp ortalamasını raporlamak" olarak
bilinen, çok daha güvenilir bir yöntemdir.
"""

import statistics

from evaluate import degerlendir
from traffic_simulator import etiketli_veri_seti_uret


def coklu_test_calistir(tekrar_sayisi: int = 20) -> dict:
    precision_listesi = []
    recall_listesi = []
    f1_listesi = []

    for _ in range(tekrar_sayisi):
        olaylar, gercek_saldirganlar, _ = etiketli_veri_seti_uret(
            normal_ip_sayisi=10,
            hizli_saldirgan_sayisi=3,
            yavas_saldirgan_sayisi=2,
            bruteforce_saldirgan_sayisi=2,
            hacim_saldirgan_sayisi=2,
        )
        sonuc = degerlendir(olaylar, gercek_saldirganlar)
        precision_listesi.append(sonuc["precision"])
        recall_listesi.append(sonuc["recall"])
        f1_listesi.append(sonuc["f1"])

    return {
        "tekrar_sayisi": tekrar_sayisi,
        "precision_ortalama": statistics.mean(precision_listesi),
        "precision_std": statistics.stdev(precision_listesi) if tekrar_sayisi > 1 else 0.0,
        "recall_ortalama": statistics.mean(recall_listesi),
        "recall_std": statistics.stdev(recall_listesi) if tekrar_sayisi > 1 else 0.0,
        "f1_ortalama": statistics.mean(f1_listesi),
        "f1_std": statistics.stdev(f1_listesi) if tekrar_sayisi > 1 else 0.0,
        "precision_min": min(precision_listesi),
        "precision_max": max(precision_listesi),
    }


def rapor_yazdir(sonuc: dict) -> None:
    print("=" * 55)
    print(f"ÇOKLU TEST SONUCU ({sonuc['tekrar_sayisi']} tekrar)")
    print("=" * 55)
    print(f"Precision : ortalama {sonuc['precision_ortalama']:.2%}  "
          f"(min {sonuc['precision_min']:.2%}, max {sonuc['precision_max']:.2%}, "
          f"std sapma {sonuc['precision_std']:.2%})")
    print(f"Recall    : ortalama {sonuc['recall_ortalama']:.2%}  "
          f"(std sapma {sonuc['recall_std']:.2%})")
    print(f"F1 Skoru  : ortalama {sonuc['f1_ortalama']:.2%}  "
          f"(std sapma {sonuc['f1_std']:.2%})")
    print("=" * 55)


if __name__ == "__main__":
    sonuc = coklu_test_calistir(tekrar_sayisi=20)
    rapor_yazdir(sonuc)