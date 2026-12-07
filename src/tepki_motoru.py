"""
Auto_SiperCELL - 3. Katman: Tepki (Bildirim, Loglama, Simüle Aksiyon)

ÖĞRENME NOTU:
1. Katman tespit etti ("şüpheli bir şey oluyor").
2. Katman bunları birleştirip tek bir risk puanı/seviyesi çıkardı
   ("bu IP ne kadar tehlikeli").
3. Katman'ın işi ise şu soruya cevap vermek: BU BİLGİYLE NE YAPACAĞIZ?

Gerçek bir üründe (örn. modeme entegre bir sistem) bu katman şunları yapar:
  - Kullanıcıya bildirim gönderir (push notification, e-posta, panel uyarısı)
  - Olayı kalıcı bir kayda (log) yazar -- sonradan incelenebilsin diye
  - Yüksek riskte otomatik bir aksiyon alır (örn. o cihazı ağdan izole etmek)

Bizim ortamımızda gerçek bir ağa, bildirim sistemine veya modem donanımına
bağlı değiliz. Bu yüzden bu katmanı BİLİNÇLİ OLARAK SİMÜLE EDİYORUZ:
  - "bildirim"          = konsola yazdırma + log dosyasına yazma
  - "otomatik izolasyon" = sadece LOGLANAN bir karar

Gerçek bir cihazı ağdan izole etmek (örn. router'da bir kural eklemek)
MVP'nin kapsamı dışındadır ve bunu açıkça böyle dokümante ediyoruz --
rastgele bir ağda gerçek engelleme denemek hem bu projenin kapsamı dışında
hem de SADECE kendi kontrolünüzdeki bir test ağında/cihazda yapılması
gereken bir şeydir.
"""

import time


# Her risk seviyesi için önerilen aksiyon.
SEVIYE_AKSIYONU = {
    "DUSUK": "IZLE",       # sadece logla, kullanıcıyı gereksiz yere rahatsız etme
    "ORTA": "UYAR",        # kullanıcıya bildirim gönder
    "YUKSEK": "ENGELLE",   # kullanıcıya bildir + otomatik izolasyon (simüle)
}


def aksiyon_belirle(seviye: str) -> str:
    return SEVIYE_AKSIYONU.get(seviye, "IZLE")


# ÖĞRENME NOTU: Her tespit türünün kanıt alanları farklı isimlerle geliyor
# (bkz. risk_engine.py'deki _zaman_al ile ilgili not -- bu da aynı ailenin
# bir parçası). Bunu TEK bir yerde, tür bazlı şablonlarla topluyoruz; böylece
# yarın yeni bir tespit türü eklenirse sadece buraya bir satır eklemek yeterli.
def _kanit_cumlesi(tespit: dict) -> str:
    tur = tespit.get("tur")

    if tur in ("HIZLI_PORT_TARAMASI_SUPHESI", "YAVAS_PORT_TARAMASI_SUPHESI"):
        return (f"{tespit.get('farkli_port_sayisi', '?')} farklı porta "
                f"{tespit.get('pencere_genisligi_sn', '?')} sn içinde istek")
    if tur == "BRUTEFORCE_SUPHESI":
        return (f"port {tespit.get('hedef_port', '?')} üzerinde "
                f"{tespit.get('basarisiz_deneme_sayisi', '?')} başarısız giriş denemesi")
    if tur == "TRAFIK_HACMI_ANOMALISI":
        yon = tespit.get("yon", "?")
        yon_aciklama = "çıkış" if yon == "kaynak" else "giriş"
        return f"{tespit.get('paket_sayisi', '?')} paket ({yon_aciklama} yönünde anormal hacim)"
    if tur in ("ARP_MITM_SUPHESI", "ARP_SPOOF_SUPHESI"):
        return f"{tespit.get('degisim_sayisi', '?')} kez ani MAC adresi değişimi"
    if tur == "DNS_SAHTECILIGI_SUPHESI":
        return (f"'{tespit.get('domain', '?')}' için beklenen "
                f"{tespit.get('beklenen_ip', '?')} yerine "
                f"{tespit.get('gelen_ip', '?')} döndü")
    return "detay yok"


def bildirim_metni_olustur(ip: str, bilgi: dict) -> str:
    """
    risk_engine.risk_hesapla()'nın bir IP için döndürdüğü bilgi sözlüğünden,
    kullanıcıya gösterilecek okunabilir bir bildirim metni üretir.
    """
    seviye = bilgi["seviye"]
    puan = bilgi["puan"]
    aksiyon = aksiyon_belirle(seviye)

    kanit_cumleleri = [_kanit_cumlesi(t) for t in bilgi.get("kanitlar", [])]
    # Aynı cümle birden fazla tespitten tekrar tekrar gelebilir, tekilleştir
    benzersiz_kanitlar = list(dict.fromkeys(kanit_cumleleri))

    satirlar = [
        f"[{seviye}] {ip} — Risk Puanı: {puan}/100 — Önerilen Aksiyon: {aksiyon}",
        f"  Tespit edilen davranış(lar): {', '.join(sorted(bilgi['tetiklenen_turler']))}",
    ]
    for kanit in benzersiz_kanitlar:
        satirlar.append(f"  - {kanit}")

    return "\n".join(satirlar)


def olay_kaydet(mesaj: str, dosya_yolu: str = "olay_kayitlari.log") -> None:
    """
    Olayı kalıcı bir log dosyasına EKLER (append, üzerine yazmaz). Gerçek
    bir sistemde bu dosya, sonradan incelenebilecek bir "olay kaydı" /
    audit log görevi görür.
    """
    zaman_damgasi = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(dosya_yolu, "a", encoding="utf-8") as f:
        f.write(f"[{zaman_damgasi}] {mesaj}\n")


def tepki_ver(
    risk_sonuclari: dict[str, dict],
    dosya_yolu: str = "olay_kayitlari.log",
) -> None:
    """
    Her IP için: bildirim metni üretir, konsola yazdırır ve log dosyasına
    kaydeder. YUKSEK seviyede ayrıca "otomatik izolasyon" kararını simüle
    edip onu da loglar.
    """
    siralanmis = sorted(risk_sonuclari.items(), key=lambda x: x[1]["puan"], reverse=True)

    print("=" * 60)
    print("3. KATMAN — TEPKİ RAPORU")
    print("=" * 60)

    for ip, bilgi in siralanmis:
        metin = bildirim_metni_olustur(ip, bilgi)
        print(metin)
        olay_kaydet(metin.replace("\n", " | "), dosya_yolu)

        if aksiyon_belirle(bilgi["seviye"]) == "ENGELLE":
            izolasyon_mesaji = (
                f"[SİMÜLASYON] {ip} otomatik izolasyona alındı "
                f"(gerçek ağda uygulanmadı -- bu MVP'nin kapsamı dışında)."
            )
            print(izolasyon_mesaji)
            olay_kaydet(izolasyon_mesaji, dosya_yolu)

        print("-" * 60)

    print("=" * 60)


if __name__ == "__main__":
    # Öğrenme amaçlı örnek: risk_engine.py'deki örnekle aynı mantık,
    # ama artık kanıt alanlarını da dolduruyoruz ki bildirim metni dolu çıksın.
    import risk_engine

    ornek_tespitler = [
        {"src_ip": "10.0.0.5", "tur": "HIZLI_PORT_TARAMASI_SUPHESI",
         "farkli_port_sayisi": 25, "pencere_genisligi_sn": 5.0, "pencere_baslangic": 1000.0},
        {"src_ip": "10.0.0.5", "tur": "BRUTEFORCE_SUPHESI",
         "basarisiz_deneme_sayisi": 8, "hedef_port": 22, "pencere_baslangic": 1002.0},
        {"src_ip": "10.0.3.9", "tur": "TRAFIK_HACMI_ANOMALISI",
         "paket_sayisi": 60, "yon": "kaynak", "pencere_baslangic": 1001.0},
        {"ip": "192.168.1.1", "src_ip": "192.168.1.1", "tur": "ARP_MITM_SUPHESI",
         "degisim_sayisi": 3, "pencere_baslangic": 1000.0},
    ]

    risk_sonuclari = risk_engine.risk_hesapla(ornek_tespitler)
    tepki_ver(risk_sonuclari)
