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

import subprocess
import time


# Her risk seviyesi için önerilen aksiyon.
SEVIYE_AKSIYONU = {
    "DUSUK": "IZLE",       # sadece logla, kullanıcıyı gereksiz yere rahatsız etme
    "ORTA": "UYAR",        # kullanıcıya bildirim gönder
    "YUKSEK": "ENGELLE",   # kullanıcıya bildir + otomatik izolasyon (simüle VEYA gerçek)
}

# ARP tespitlerinde "ip" alanı, saldırganın kendi adresi DEĞİL, TAKLİT
# EDİLEN kimliktir (genelde ağ geçidi, bkz. docs/SONUCLAR.md "ARP
# sahteciliği — kim suçlu sorusunun farklı cevabı"). Bu yüzden gerçek
# engelleme bu türler için ASLA uygulanmaz -- yoksa kendi ağ geçidinizi
# bloke edersiniz. Sadece simülasyon mesajı üretilir.
_ARP_TURLERI = {"ARP_MITM_SUPHESI", "ARP_SPOOF_SUPHESI"}


def gercek_engelle(ip: str) -> bool:
    """
    GERÇEK ENGELLEME (opsiyonel -- bkz. tepki_ver'deki gercek_engelleme_etkin).

    Verilen IP'den gelen trafiği GERÇEKTEN engeller: Linux'ta `iptables`
    kullanarak bir DROP kuralı ekler. Artık sadece bir log satırı değil,
    gerçekten çalışan bir güvenlik duvarı kuralıdır.

    BİLİNÇLİ GÜVENLİK SINIRLARI:
    - Bu fonksiyon hata FIRLATMAZ; iptables yoksa, sudo yetkisi yoksa veya
      ortam Linux değilse sessizce False döner. Çağıran taraf (tepki_ver),
      False dönerse eskisi gibi SİMÜLASYONA geri döner -- yani bu özellik
      hiçbir ortamda sistemi kilitlemez veya çökertmez, sadece mevcut
      ortam destekliyorsa devreye girer.
    - SADECE kendi kontrolünüzdeki izole bir test ağında/VM'de kullanın.
      Yetkiniz olmayan bir ağda veya üretim ağında gerçek trafik engelleme
      ciddi sonuçlara yol açabilir.

    Döndürür: kural başarıyla eklendiyse (veya zaten varsa) True, aksi
    halde False.
    """
    try:
        # Önce kural zaten var mı diye kontrol et (tekrar tekrar eklememek için)
        zaten_var = subprocess.run(
            ["sudo", "iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True, timeout=5,
        )
        if zaten_var.returncode == 0:
            return True

        ekleme = subprocess.run(
            ["sudo", "iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True, timeout=5,
        )
        return ekleme.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def engeli_kaldir(ip: str) -> bool:
    """
    gercek_engelle() ile eklenen DROP kuralını kaldırır (geri alma / unblock).
    Aynı şekilde hata fırlatmaz, başarısızlıkta sessizce False döner.
    """
    try:
        kaldirma = subprocess.run(
            ["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True, timeout=5,
        )
        return kaldirma.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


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
    gercek_engelleme_etkin: bool = False,
) -> None:
    """
    Her IP için: bildirim metni üretir, konsola yazdırır ve log dosyasına
    kaydeder. YUKSEK seviyede ayrıca otomatik izolasyon kararı üretir.

    `gercek_engelleme_etkin` (varsayılan False -- GERİYE UYUMLU): kapalıyken
    izolasyon eskisi gibi sadece SİMÜLE edilir (yalnızca loglanır). True
    verilirse, ARP KAYNAKLI OLMAYAN YUKSEK riskli IP'ler için `gercek_engelle()`
    ile GERÇEK bir iptables DROP kuralı eklenmeye çalışılır; bu başarısız
    olursa (ortam desteklemiyorsa) otomatik olarak simülasyona geri döner,
    hiçbir zaman hata fırlatıp programı durdurmaz. ARP tespitlerinde gerçek
    engelleme BİLİNÇLİ OLARAK hiç denenmez (bkz. _ARP_TURLERI notu).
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
            arp_kaynakli = bool(bilgi["tetiklenen_turler"] & _ARP_TURLERI)

            if gercek_engelleme_etkin and arp_kaynakli:
                izolasyon_mesaji = (
                    f"[SİMÜLASYON] {ip} için gerçek engelleme BİLİNÇLİ OLARAK "
                    f"atlandı (ARP tespitinde bu alan taklit edilen kimliktir, "
                    f"saldırganın kendisi değil -- gerçek engelleme kendi ağ "
                    f"geçidinizi bloke edebilirdi)."
                )
            elif gercek_engelleme_etkin:
                basarili = gercek_engelle(ip)
                if basarili:
                    izolasyon_mesaji = (
                        f"[GERÇEK] {ip} gerçekten engellendi "
                        f"(iptables DROP kuralı eklendi)."
                    )
                else:
                    izolasyon_mesaji = (
                        f"[SİMÜLASYON] {ip} otomatik izolasyona alındı "
                        f"(gerçek engelleme denendi ama ortam desteklemedi -- "
                        f"iptables/sudo bulunamadı veya izin verilmedi)."
                    )
            else:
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
