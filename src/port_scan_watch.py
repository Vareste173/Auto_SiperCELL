"""
Auto_SiperCELL - Port Tarama Tespiti

ÖĞRENME NOTU:
Bu dosyada henüz gerçek ağa bağlanmıyoruz. Önce "mantığı" doğru kuralım,
sonra gerçek paketlerden bu formatı üretmeyi öğreneceğiz.

Bir port taraması (nmap gibi) şöyle görünür: kısa bir sürede, AYNI
kaynak IP'den, FARKLI birçok porta bağlantı denemesi gelir.

Bizim işimiz: bir "olaylar listesi" alıp, hangi IP'nin tarama yaptığını
bulan bir fonksiyon yazmak.

GÜNCELLEME (öğrenme notu):
İlk sürümümüz sadece KISA bir zaman penceresi (5 sn) kullanıyordu. Testte
gördük ki bu, "yavaş/sinsi" taramaları (nmap -T0/-T1 gibi, her istek
arasında uzun bekleme) kaçırıyor. Çözüm: AYRICA uzun bir pencere de
kontrol ediyoruz. Yani artık iki ayrı "göz" var:
  - Kısa pencere + düşük eşik  -> hızlı/gürültülü taramayı yakalar
  - Uzun pencere + (genelde biraz daha yüksek) eşik -> yavaş taramayı yakalar
İkisinden biri tetiklenirse, IP şüpheli sayılır.
"""

from collections import defaultdict


def _pencere_ile_tara(ip_olaylari: list[dict], esik_port_sayisi: int, pencere_sn: float) -> dict | None:
    """
    Tek bir IP'nin olaylarını, verilen pencere genişliği ve eşikle tarar.
    İlk tetiklenen pencereyi bulursa bilgi döndürür, bulamazsa None döner.

    Bu fonksiyonu ayrı yazmamızın sebebi: aynı mantığı hem kısa hem uzun
    pencere için TEKRAR TEKRAR YAZMAMAK (kod tekrarından kaçınmak, "DRY" ilkesi).
    """
    for olay in ip_olaylari:
        pencere_baslangic = olay["zaman"]
        pencere_bitis = pencere_baslangic + pencere_sn

        pencere_icindekiler = [
            o for o in ip_olaylari
            if pencere_baslangic <= o["zaman"] <= pencere_bitis
        ]

        farkli_portlar = {o["dst_port"] for o in pencere_icindekiler}

        if len(farkli_portlar) >= esik_port_sayisi:
            return {
                "farkli_port_sayisi": len(farkli_portlar),
                "pencere_baslangic": pencere_baslangic,
                "pencere_genisligi_sn": pencere_sn,
            }

    return None


def tespit_et(
    olaylar: list[dict],
    esik_port_sayisi: int = 10,
    zaman_penceresi_sn: float = 5.0,
    yavas_esik_port_sayisi: int = 8,
    yavas_pencere_sn: float = 180.0,
) -> list[dict]:
    """
    olaylar: [{"src_ip": "...", "dst_port": 22, "zaman": 1701800000.0}, ...]

    İki ayrı kontrol yapar:
      1. HIZLI tarama kontrolü: `zaman_penceresi_sn` (varsayılan 5 sn) içinde
         `esik_port_sayisi` (varsayılan 10) farklı porta istek var mı?
      2. YAVAŞ tarama kontrolü: `yavas_pencere_sn` (varsayılan 180 sn = 3 dk)
         içinde `yavas_esik_port_sayisi` (varsayılan 8) farklı porta istek var mı?

    İkisinden biri tetiklenirse IP şüpheli sayılır.

    Döndürür: tespit edilen şüpheli olayların listesi.
    """
    # Adım 1: IP'ye göre grupla
    ip_bazli_olaylar: dict[str, list[dict]] = defaultdict(list)
    for olay in olaylar:
        ip_bazli_olaylar[olay["src_ip"]].append(olay)

    sonuclar = []

    for ip, ip_olaylari in ip_bazli_olaylar.items():
        # Zamana göre sırala (en eski en başta)
        ip_olaylari.sort(key=lambda o: o["zaman"])

        # Önce hızlı tarama kontrolü dene
        hizli_sonuc = _pencere_ile_tara(ip_olaylari, esik_port_sayisi, zaman_penceresi_sn)
        if hizli_sonuc is not None:
            sonuclar.append({
                "src_ip": ip,
                "tur": "HIZLI_PORT_TARAMASI_SUPHESI",
                **hizli_sonuc,
            })
            continue  # bu IP için zaten tespit ettik, yavaş kontrolüne gerek yok

        # Hızlı kontrol tetiklenmediyse, yavaş tarama kontrolünü dene
        yavas_sonuc = _pencere_ile_tara(ip_olaylari, yavas_esik_port_sayisi, yavas_pencere_sn)
        if yavas_sonuc is not None:
            sonuclar.append({
                "src_ip": ip,
                "tur": "YAVAS_PORT_TARAMASI_SUPHESI",
                **yavas_sonuc,
            })

    return sonuclar


if __name__ == "__main__":
    # Küçük bir örnekle kendi kendine test (öğrenme amaçlı)
    print("--- Hızlı tarama testi ---")
    hizli_olaylar = [
        {"src_ip": "10.0.0.5", "dst_port": p, "zaman": 1000.0 + i * 0.1}
        for i, p in enumerate(range(20, 45))  # 25 farklı porta hızlı istek
    ]
    print("Tespit sonucu:", tespit_et(hizli_olaylar))

    print("\n--- Yavaş tarama testi ---")
    yavas_olaylar = [
        {"src_ip": "10.0.1.5", "dst_port": 2000 + i, "zaman": 1000.0 + i * 12.0}
        for i in range(15)  # her 12 saniyede bir farklı porta istek
    ]
    print("Tespit sonucu:", tespit_et(yavas_olaylar))