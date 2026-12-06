"""
Auto_SiperCELL - Trafik Hacmi Anomalisi Tespiti (Basit DDoS Belirtisi)

ÖĞRENME NOTU:
Üçüncü farklı mantık türümüz:
  - port_scan_watch : "kaç FARKLI porta gitti?" (çeşitlilik)
  - bruteforce_watch: "kaç kez BAŞARISIZ oldu?" (tekrarlanan hata)
  - volume_anomaly  : "basitçe kaç paket geldi?" (saf hacim/yoğunluk)

Bir DDoS (Distributed Denial of Service) saldırısının belirtilerinden biri:
bir hedefe (veya bir kaynaktan) normalde beklenenden ÇOK DAHA FAZLA paket
gelmesi -- port çeşitliliği önemli değil, hatta hep AYNI porta da olabilir.

Bu basitleştirilmiş modül, iki yönü de kontrol eder:
  1. Bir kaynak IP'den (src_ip) anormal derecede çok paket çıkışı
     (örn. bir cihaz ele geçirilmiş, saldırı için kullanılıyor olabilir)
  2. Bir hedef porta (dst_port) anormal derecede çok paket girişi
     (örn. bir sunucu hedef alınıyor olabilir)
"""

from collections import defaultdict


def _hacim_kontrolu(
    olaylar: list[dict],
    anahtar: str,
    esik_paket_sayisi: int,
    zaman_penceresi_sn: float,
) -> list[dict]:
    """
    Genel amaçlı hacim sayacı. `anahtar` parametresi "src_ip" veya "dst_port"
    olabilir -- böylece aynı fonksiyonu hem "kimden çok geliyor" hem de
    "nereye çok gidiyor" sorusu için kullanabiliyoruz (kod tekrarından kaçınma).
    """
    gruplar: dict = defaultdict(list)
    for olay in olaylar:
        gruplar[olay[anahtar]].append(olay["zaman"])

    sonuclar = []

    for deger, zamanlar in gruplar.items():
        zamanlar.sort()

        for baslangic in zamanlar:
            bitis = baslangic + zaman_penceresi_sn
            pencere_icindekiler = [t for t in zamanlar if baslangic <= t <= bitis]

            if len(pencere_icindekiler) >= esik_paket_sayisi:
                sonuclar.append({
                    anahtar: deger,
                    "tur": "TRAFIK_HACMI_ANOMALISI",
                    "paket_sayisi": len(pencere_icindekiler),
                    "pencere_baslangic": baslangic,
                    "yon": "kaynak" if anahtar == "src_ip" else "hedef",
                })
                break  # bu değer için bir kez tespit etmemiz yeterli

    return sonuclar


def tespit_et(
    olaylar: list[dict],
    esik_paket_sayisi: int = 50,
    zaman_penceresi_sn: float = 5.0,
) -> list[dict]:
    """
    olaylar: [{"src_ip": "...", "dst_port": ..., "zaman": ...}, ...]

    İki ayrı kontrol yapar ve ikisini birleştirir:
      1. Bir kaynak IP'den kısa sürede çok fazla paket çıkışı
      2. Bir hedef porta kısa sürede çok fazla paket girişi

    Döndürür: tespit edilen anomalilerin listesi.
    """
    kaynak_bazli = _hacim_kontrolu(olaylar, "src_ip", esik_paket_sayisi, zaman_penceresi_sn)
    hedef_bazli = _hacim_kontrolu(olaylar, "dst_port", esik_paket_sayisi, zaman_penceresi_sn)

    # evaluate.py'nin anlayacağı ortak formata çevir: her ikisinde de
    # "src_ip" alanı bulunmalı. Hedef bazlı tespitlerde gerçek saldırgan
    # IP'si belli olmayabilir (birden fazla kaynaktan geliyor olabilir),
    # o yüzden bu olayı üreten kaynakları ekliyoruz.
    #
    # DÜZELTME (bug fix): İlk sürümde burada TÜM test boyunca o porta giden
    # her IP ekleniyordu (zaman sınırı yoktu). Bu, masum kullanıcıların da
    # -- sadece aynı portu farklı bir zamanda kullandıkları için -- yanlış
    # alarma dahil olmasına sebep oluyordu (false positive). Düzeltilmiş
    # haliyle SADECE şüpheli PENCERE içindeki IP'ler suçlanıyor.
    normallestirilmis = list(kaynak_bazli)  # src_ip zaten var

    for tespit in hedef_bazli:
        port = tespit["dst_port"]
        pencere_baslangic = tespit["pencere_baslangic"]
        pencere_bitis = pencere_baslangic + zaman_penceresi_sn

        o_porta_giden_ipler = {
            o["src_ip"] for o in olaylar
            if o["dst_port"] == port
            and pencere_baslangic <= o["zaman"] <= pencere_bitis
        }
        for ip in o_porta_giden_ipler:
            normallestirilmis.append({**tespit, "src_ip": ip})

    return normallestirilmis


if __name__ == "__main__":
    # Senaryo 1: Tek bir IP'den aşırı hızlı, aynı porta paket yağmuru (flood)
    flood_olaylari = [
        {"src_ip": "10.0.5.5", "dst_port": 80, "zaman": 1000.0 + i * 0.01}
        for i in range(60)  # 60 paket, çok hızlı, HEP aynı porta (80)
    ]
    print("Senaryo 1 (kaynak bazlı flood):", tespit_et(flood_olaylari))

    print()

    # Senaryo 2: Normal trafik, az sayıda paket -> tetiklenmemeli
    normal_olaylar = [
        {"src_ip": "192.168.1.10", "dst_port": 443, "zaman": 1000.0 + i}
        for i in range(5)
    ]
    print("Senaryo 2 (normal, boş olmalı):", tespit_et(normal_olaylar))