"""
Auto_SiperCELL - Brute-Force (Kaba Kuvvet) Giriş Denemesi Tespiti

ÖĞRENME NOTU:
Bu modül, port_scan_watch.py'deki ile BENZER bir mantık kullanır, ama
soru farklıdır:
  - port_scan_watch.py sorar: "Bu IP kısa sürede kaç FARKLI porta gitti?"
  - bruteforce_watch.py sorar: "Bu IP kısa sürede AYNI hedefe kaç kez
    BAŞARISIZ giriş denemesi yaptı?"

Veri modeli artık bir alan daha içeriyor: "basarili" (True/False).
Örnek olay:
  {"src_ip": "10.0.0.5", "dst_port": 22, "zaman": 1000.0, "basarili": False}

Gerçek hayatta bu, bir SSH/FTP/router paneli giriş denemesi gibi düşünülebilir:
Biri şifreni bilmeden art arda 50 farklı şifre deniyorsa, bunların çoğu
"basarili: False" olarak loglanır.
"""

from collections import defaultdict


def tespit_et(
    olaylar: list[dict],
    esik_basarisiz_sayisi: int = 5,
    zaman_penceresi_sn: float = 30.0,
) -> list[dict]:
    """
    olaylar: [{"src_ip": "...", "dst_port": 22, "zaman": ..., "basarili": False}, ...]

    Mantık:
    1. Olayları kaynak IP'ye göre grupla (port_scan_watch.py'deki gibi).
    2. Sadece BAŞARISIZ denemeleri filtrele (başarılı girişler bizi ilgilendirmiyor).
    3. Kayan pencere ile: belirli bir zaman aralığında (örn. 30 sn) kaç
       başarısız deneme olmuş, say.
    4. Bu sayı eşiği (örn. 5 başarısız deneme) geçerse -> brute-force şüphesi.

    NOT: Burada "farklı port" değil, "toplam başarısız deneme sayısı"nı
    sayıyoruz. Çünkü saldırgan genelde AYNI porta (örn. 22) tekrar tekrar
    denemeler yapar, farklı farklı portlara değil.

    Döndürür: tespit edilen şüpheli olayların listesi.
    """
    # Adım 1: IP'ye göre grupla
    ip_bazli_olaylar: dict[str, list[dict]] = defaultdict(list)
    for olay in olaylar:
        ip_bazli_olaylar[olay["src_ip"]].append(olay)

    sonuclar = []

    for ip, ip_olaylari in ip_bazli_olaylar.items():
        # Adım 2: sadece başarısız denemeleri al
        basarisiz_denemeler = [o for o in ip_olaylari if not o.get("basarili", True)]

        if not basarisiz_denemeler:
            continue  # bu IP hiç başarısız deneme yapmamış, geç

        # Zamana göre sırala
        basarisiz_denemeler.sort(key=lambda o: o["zaman"])

        # Adım 3: kayan pencere ile kontrol et
        for olay in basarisiz_denemeler:
            pencere_baslangic = olay["zaman"]
            pencere_bitis = pencere_baslangic + zaman_penceresi_sn

            pencere_icindekiler = [
                o for o in basarisiz_denemeler
                if pencere_baslangic <= o["zaman"] <= pencere_bitis
            ]

            # Adım 4: eşik kontrolü (burada "farklı" sayma yok, direkt adet sayıyoruz)
            if len(pencere_icindekiler) >= esik_basarisiz_sayisi:
                sonuclar.append({
                    "src_ip": ip,
                    "tur": "BRUTEFORCE_SUPHESI",
                    "basarisiz_deneme_sayisi": len(pencere_icindekiler),
                    "pencere_baslangic": pencere_baslangic,
                    "hedef_port": olay["dst_port"],
                })
                break  # bu IP için bir kez tespit ettik, yeter

    return sonuclar


if __name__ == "__main__":
    # Öğrenme amaçlı küçük bir test: biri SSH'a (port 22) 8 kere
    # başarısız giriş deniyor, hızlı art arda.
    ornek_olaylar = [
        {"src_ip": "10.0.0.9", "dst_port": 22, "zaman": 1000.0 + i * 2.0, "basarili": False}
        for i in range(8)
    ]
    sonuc = tespit_et(ornek_olaylar)
    print("Tespit sonucu:", sonuc)

    print()

    # Karşılaştırma: biri ilk denemede doğru şifreyi giriyor (normal kullanıcı)
    normal_olaylar = [
        {"src_ip": "10.0.0.15", "dst_port": 22, "zaman": 1000.0, "basarili": True},
    ]
    sonuc2 = tespit_et(normal_olaylar)
    print("Normal kullanıcı tespiti (boş olmalı):", sonuc2)
