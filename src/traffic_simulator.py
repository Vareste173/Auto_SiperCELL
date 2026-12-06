"""
Auto_SiperCELL - Yapay Trafik Üreticisi

ÖĞRENME NOTU:
Bu dosya, gerçek ağ trafiğine benzeyen ama bizim kontrolümüzde olan
SAHTE veri üretir. Her senaryonun "etiketi" (gerçek/doğru cevabı) bellidir,
çünkü biz onu üretirken biliyoruz.

Bu sayede tespit fonksiyonlarımızı "kör" bir şekilde test edebiliriz:
sistem doğru tahmin ediyor mu, yoksa kaçırıyor mu / yanlış alarm mı veriyor?

ÖNEMLİ: İki ayrı "olay ailesi" var, çünkü farklı modüller farklı veri
formatı bekliyor:

  A) AĞ OLAYLARI (src_ip, dst_port, zaman, basarili) -> şu modüller kullanır:
     - port_scan_watch (hızlı + yavaş tarama)
     - bruteforce_watch
     - volume_anomaly_watch

  B) ARP OLAYLARI (ip, mac, zaman) -> arp_watch kullanır

  C) DNS OLAYLARI (domain, cevap_ip, zaman, src_ip) -> dns_spoof_watch kullanır

B ve C, A'dan farklı "kim suçlu" sorusuna cevap verdiği için (bkz. proje
dokümanları) ayrı üretiliyor ve ayrı değerlendiriliyor.
"""

import random

# ============================================================
# A) AĞ OLAYLARI (src_ip / dst_port / zaman / basarili)
# ============================================================


def normal_trafik_uret(ip: str, baslangic_zaman: float, sure_sn: float = 30.0) -> list[dict]:
    """Gerçekçi 'normal' kullanım: birkaç web sitesine rastgele zamanlarda bağlanma."""
    olaylar = []
    olasi_portlar = [80, 443, 443, 443, 22]
    zaman = baslangic_zaman

    for _ in range(random.randint(3, 8)):
        zaman += random.uniform(1.0, 6.0)
        port = random.choice(olasi_portlar)
        olaylar.append({"src_ip": ip, "dst_port": port, "zaman": zaman, "basarili": True})

    return olaylar


def port_taramasi_uret(ip: str, baslangic_zaman: float, port_sayisi: int = 30) -> list[dict]:
    """HIZLI port taraması: kısa sürede, art arda, çok sayıda FARKLI porta istek."""
    olaylar = []
    zaman = baslangic_zaman

    for i in range(port_sayisi):
        zaman += random.uniform(0.01, 0.1)
        port = 1000 + i
        olaylar.append({"src_ip": ip, "dst_port": port, "zaman": zaman, "basarili": False})

    return olaylar


def yavas_port_taramasi_uret(ip: str, baslangic_zaman: float, port_sayisi: int = 30, aralik_sn: float = 12.0) -> list[dict]:
    """YAVAŞ port taraması: tespit sistemini atlatmaya çalışan uzun aralıklı tarama."""
    olaylar = []
    zaman = baslangic_zaman

    for i in range(port_sayisi):
        zaman += aralik_sn + random.uniform(-2.0, 2.0)
        port = 2000 + i
        olaylar.append({"src_ip": ip, "dst_port": port, "zaman": zaman, "basarili": False})

    return olaylar


def bruteforce_uret(ip: str, baslangic_zaman: float, deneme_sayisi: int = 12, hedef_port: int = 22) -> list[dict]:
    """Brute-force: AYNI porta, kısa sürede, art arda, çoğunlukla BAŞARISIZ denemeler."""
    olaylar = []
    zaman = baslangic_zaman

    for i in range(deneme_sayisi):
        zaman += random.uniform(0.5, 2.5)
        son_deneme_mi = i == deneme_sayisi - 1
        basarili = son_deneme_mi and random.random() < 0.5
        olaylar.append({"src_ip": ip, "dst_port": hedef_port, "zaman": zaman, "basarili": basarili})

    return olaylar


def normal_giris_uret(ip: str, baslangic_zaman: float, hedef_port: int = 22) -> list[dict]:
    """Normal kullanıcı: ilk denemede doğru giriş (brute-force'un yanlış alarm vermemesi için test)."""
    return [{"src_ip": ip, "dst_port": hedef_port, "zaman": baslangic_zaman, "basarili": True}]


def volume_flood_uret(ip: str, baslangic_zaman: float, paket_sayisi: int = 80, hedef_port: int = 80) -> list[dict]:
    """
    Trafik hacmi saldırısı (basit DDoS belirtisi): tek bir IP'den, HEP AYNI
    porta (port çeşitliliği yok, bu yüzden port_scan_watch bunu yakalamaz!),
    ama çok kısa sürede ÇOK SAYIDA paket. Sadece volume_anomaly_watch bunu yakalar.
    """
    olaylar = []
    zaman = baslangic_zaman

    for _ in range(paket_sayisi):
        zaman += random.uniform(0.001, 0.02)  # çok çok hızlı
        olaylar.append({"src_ip": ip, "dst_port": hedef_port, "zaman": zaman, "basarili": True})

    return olaylar


def etiketli_veri_seti_uret(
    normal_ip_sayisi: int = 10,
    hizli_saldirgan_sayisi: int = 3,
    yavas_saldirgan_sayisi: int = 0,
    bruteforce_saldirgan_sayisi: int = 0,
    hacim_saldirgan_sayisi: int = 0,
) -> tuple[list[dict], set[str], dict[str, set[str]]]:
    """
    Karışık bir AĞ OLAYLARI test seti üretir (port tarama, brute-force, hacim
    saldırısı türleri + normal trafik). ARP ve DNS senaryoları AYRI
    fonksiyonlarla üretilir (bkz. arp_senaryosu_uret, dns_senaryosu_uret).

    Döndürür:
      - tum_olaylar: ağ olayları listesi
      - gercek_saldirganlar: TÜM gerçek saldırgan IP'lerin kümesi
      - kategoriler: her saldırgan türünü ayrı raporlamak için
    """
    tum_olaylar: list[dict] = []
    gercek_saldirganlar: set[str] = set()
    kategoriler: dict[str, set[str]] = {"yavas": set(), "bruteforce": set(), "hacim": set()}
    zaman = 1000.0

    for i in range(normal_ip_sayisi):
        ip = f"192.168.1.{10 + i}"
        tum_olaylar.extend(normal_trafik_uret(ip, zaman))
        if random.random() < 0.5:
            tum_olaylar.extend(normal_giris_uret(ip, zaman + random.uniform(1.0, 5.0)))
        zaman += random.uniform(0.5, 2.0)

    for i in range(hizli_saldirgan_sayisi):
        ip = f"10.0.0.{50 + i}"
        tum_olaylar.extend(port_taramasi_uret(ip, zaman))
        gercek_saldirganlar.add(ip)
        zaman += random.uniform(0.5, 2.0)

    for i in range(yavas_saldirgan_sayisi):
        ip = f"10.0.1.{70 + i}"
        tum_olaylar.extend(yavas_port_taramasi_uret(ip, zaman))
        gercek_saldirganlar.add(ip)
        kategoriler["yavas"].add(ip)
        zaman += random.uniform(0.5, 2.0)

    for i in range(bruteforce_saldirgan_sayisi):
        ip = f"10.0.2.{90 + i}"
        tum_olaylar.extend(bruteforce_uret(ip, zaman))
        gercek_saldirganlar.add(ip)
        kategoriler["bruteforce"].add(ip)
        zaman += random.uniform(0.5, 2.0)

    for i in range(hacim_saldirgan_sayisi):
        ip = f"10.0.3.{110 + i}"
        tum_olaylar.extend(volume_flood_uret(ip, zaman))
        gercek_saldirganlar.add(ip)
        kategoriler["hacim"].add(ip)
        zaman += random.uniform(0.5, 2.0)

    tum_olaylar.sort(key=lambda o: o["zaman"])

    return tum_olaylar, gercek_saldirganlar, kategoriler


# ============================================================
# B) ARP OLAYLARI (ip / mac / zaman)
# ============================================================


def arp_senaryosu_uret(spoof_edilen_ip: str = "192.168.1.1", baslangic_zaman: float = 1000.0) -> tuple[list[dict], str]:
    """
    Bir ARP sahteciliği (MITM) senaryosu üretir: ağ geçidinin (gateway)
    IP'si, kısa sürede birkaç kez farklı MAC adresleriyle "ben buyum"
    diye cevap verir -- biri gerçek gateway, biri saldırganın MAC'i.

    Döndürür: (olaylar, spoof_edilen_ip) -- yani "hangi kimliğin taklit
    edildiği" bilgisini de veriyoruz, çünkü ARP seviyesinde tespit edilen
    şey budur (saldırganın kendi IP'si değil).
    """
    gercek_mac = "AA:AA:AA:AA:AA:AA"
    saldirgan_mac = "EE:EE:EE:EE:EE:EE"

    olaylar = [
        {"ip": spoof_edilen_ip, "mac": gercek_mac, "zaman": baslangic_zaman},
        {"ip": spoof_edilen_ip, "mac": saldirgan_mac, "zaman": baslangic_zaman + 5.0},
        {"ip": spoof_edilen_ip, "mac": gercek_mac, "zaman": baslangic_zaman + 10.0},
        {"ip": spoof_edilen_ip, "mac": saldirgan_mac, "zaman": baslangic_zaman + 15.0},
    ]
    return olaylar, spoof_edilen_ip


def arp_normal_senaryosu_uret(ip: str, baslangic_zaman: float = 1000.0) -> list[dict]:
    """Normal durum: bir IP'nin MAC'i hiç değişmiyor (sabit cihaz)."""
    sabit_mac = "CC:CC:CC:CC:CC:CC"
    return [
        {"ip": ip, "mac": sabit_mac, "zaman": baslangic_zaman + i * 20.0}
        for i in range(4)
    ]


# ============================================================
# C) DNS OLAYLARI (domain / cevap_ip / zaman / src_ip)
# ============================================================


def dns_senaryosu_uret(
    saldirgan_ip: str = "10.0.4.130",
    hedef_domain: str = "bankam.com.tr",
    dogru_ip: str = "10.10.10.10",
    baslangic_zaman: float = 1000.0,
) -> tuple[list[dict], str, dict[str, str]]:
    """
    Bir DNS sahteciliği senaryosu üretir: saldırgan, hedef_domain için
    YANLIŞ bir IP döndürüyor.

    Döndürür: (olaylar, saldirgan_ip, guvenilir_kayitlar)
    """
    sahte_ip = "66.66.66.66"
    olaylar = [
        {"domain": hedef_domain, "cevap_ip": sahte_ip, "zaman": baslangic_zaman, "src_ip": saldirgan_ip},
    ]
    guvenilir_kayitlar = {hedef_domain: dogru_ip}
    return olaylar, saldirgan_ip, guvenilir_kayitlar


def dns_normal_senaryosu_uret(
    normal_ip: str = "192.168.1.1",
    hedef_domain: str = "bankam.com.tr",
    dogru_ip: str = "10.10.10.10",
    baslangic_zaman: float = 1000.0,
) -> list[dict]:
    """Normal durum: doğru DNS sunucusu, doğru cevabı veriyor."""
    return [
        {"domain": hedef_domain, "cevap_ip": dogru_ip, "zaman": baslangic_zaman, "src_ip": normal_ip},
    ]


if __name__ == "__main__":
    olaylar, saldirganlar, kategoriler = etiketli_veri_seti_uret(
        normal_ip_sayisi=10,
        hizli_saldirgan_sayisi=3,
        yavas_saldirgan_sayisi=2,
        bruteforce_saldirgan_sayisi=2,
        hacim_saldirgan_sayisi=2,
    )
    print(f"Toplam üretilen AĞ olayı sayısı: {len(olaylar)}")
    print(f"Tüm gerçek saldırgan IP'ler: {saldirganlar}")
    for kategori, ipler in kategoriler.items():
        print(f"  {kategori}: {ipler}")