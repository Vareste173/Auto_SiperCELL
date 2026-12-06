"""
Auto_SiperCELL - DNS Sahteciliği (DNS Spoofing) Tespiti

Amaç: Bilinen güvenilir DNS kayıtlarıyla (domain -> doğru IP) çelişen
DNS yanıtlarını tespit edip sahte yanıtı üreten kaynak IP'yi bulmak.
"""


def tespit_et(
    olaylar: list[dict],
    guvenilir_kayitlar: dict[str, str],
) -> list[dict]:
    """
    olaylar: [{"domain": "...", "cevap_ip": "...", "zaman": 1000.0, "src_ip": "..."}, ...]
    guvenilir_kayitlar: {"bankam.com.tr": "10.10.10.10", ...}

    Mantık:
    1. Her DNS olayında `domain` güvenilir kayıt tablosunda var mı bak.
    2. Gelen `cevap_ip`, güvenilir kayıttaki IP'den farklıysa bu yanıt
       sahte/şüpheli kabul edilir ve olayın `src_ip` adresi raporlanır.
    """
    sonuclar: list[dict] = []
    gorulen_kaynaklar: set[tuple[str, str]] = set()

    for olay in olaylar:
        domain = olay.get("domain")
        cevap_ip = olay.get("cevap_ip")
        src_ip = olay.get("src_ip")

        if not domain or domain not in guvenilir_kayitlar:
            continue

        beklenen_ip = guvenilir_kayitlar[domain]
        if cevap_ip != beklenen_ip:
            anahtar = (src_ip or "", domain)
            if anahtar in gorulen_kaynaklar:
                continue
            gorulen_kaynaklar.add(anahtar)

            sonuclar.append({
                "src_ip": src_ip,
                "tur": "DNS_SAHTECILIGI_SUPHESI",
                "domain": domain,
                "beklenen_ip": beklenen_ip,
                "gelen_ip": cevap_ip,
                "zaman": olay.get("zaman"),
            })

    return sonuclar


if __name__ == "__main__":
    guvenilir = {"bankam.com.tr": "10.10.10.10"}
    test_olaylari = [
        {"domain": "bankam.com.tr", "cevap_ip": "10.10.10.10", "zaman": 1000.0, "src_ip": "192.168.1.1"},
        {"domain": "bankam.com.tr", "cevap_ip": "66.66.66.66", "zaman": 1001.0, "src_ip": "10.0.4.130"},
    ]
    print("DNS spoof testi:", tespit_et(test_olaylari, guvenilir))