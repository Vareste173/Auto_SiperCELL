"""
Auto_SiperCELL - Gerçek Ağ Üzerinde Canlı Akış (1. + 2. + 3. Katman birlikte)

ÖĞRENME NOTU:
Şimdiye kadar hep YAPAY (sahte) veriyle test ettik (traffic_simulator.py).
Bu dosya, GERÇEK ağ paketlerini (scapy ile) yakalayıp bizim modüllerimizin
beklediği "olay" formatına çevirir, sonra pipeline.py ile AYNI mantıkla
(1. Katman -> 2. Katman -> 3. Katman) analiz eder.

TASARIM KARARI: "topla, sonra analiz et"
Sürekli/akan (streaming) analiz -- paket geldikçe anlık güncelleme --
çok daha karmaşık bir mühendislik problemidir (pencere kaydırma, eski
veriyi silme, eşzamanlılık). MVP için BASİT bir model seçtik: belirli bir
süre boyunca (örn. 30 sn) paket topla, süre bitince TEK SEFERDE analiz et.
Gerçek bir üründe bu, periyodik olarak (örn. her 30 saniyede bir) tekrar
eden bir döngü olurdu -- bu, dokümante edilmiş bir sonraki adım.

ÖNEMLİ SINIRLAMA (dokümante edilen bir tasarım kararı):
Gerçek paketlerden "başarılı mı başarısız mı" (örn. SSH şifre doğru muydu)
bilgisini çıkaramıyoruz -- bu bilgi şifreli SSH trafiğinin İÇİNDE, biz
sadece paket başlıklarını (IP/TCP) okuyabiliyoruz. Bu yüzden her yeni TCP
bağlantı denemesini (SYN paketi) "basarili: False" kabul ediyoruz. Bu,
bruteforce_watch'ı aslında bir "bu IP bu porta çok sık bağlanıyor" hız
sınırlayıcısına (rate limiter) çeviriyor -- tam bir kimlik doğrulama
denetleyicisi değil, ama ağ seviyesinde (şifreli trafiğe dokunmadan)
yapılabilecek makul bir yaklaşıklamadır.

Bu dosyada ARP ve DNS modülleri YOK -- onların canlı testi ayrı araçlar
(sahte DNS sunucusu vb.) gerektiriyor, ayrı bir adımda ele alınacak.

GÜVENLİK UYARISI: SADECE kendi kurduğunuz izole test ağında (VM'ler arası
Host-Only ağ) çalıştırın. Başkasına ait bir ağda asla kullanmayın.
"""

import sys
import time

import port_scan_watch
import bruteforce_watch
import volume_anomaly_watch
import risk_engine
import tepki_motoru


def _tcp_olaya_cevir(packet) -> dict | None:
    """
    Bir ağ paketini bizim 'ağ olayı' formatımıza çevirir:
    {"src_ip": ..., "dst_port": ..., "zaman": ..., "basarili": False}

    Sadece YENİ bağlantı denemelerini (SYN bayrağı var, ACK bayrağı yok)
    sayıyoruz. Böylece hedefin verdiği SYN-ACK cevaplarını yanlışlıkla
    "saldırgan" gibi saymayız -- sadece bağlantıyı BAŞLATANI sayıyoruz.
    """
    from scapy.all import IP, TCP

    if not packet.haslayer(IP) or not packet.haslayer(TCP):
        return None

    tcp = packet[TCP]
    syn_var = bool(tcp.flags & 0x02)
    ack_var = bool(tcp.flags & 0x10)

    if not syn_var or ack_var:
        return None

    return {
        "src_ip": packet[IP].src,
        "dst_port": tcp.dport,
        "zaman": time.time(),
        # Yukarıdaki dosya notuna bakın: gerçek paketten "başarılı mı"
        # bilgisini çıkaramadığımız için hepsini False kabul ediyoruz.
        "basarili": False,
    }


def canli_topla_ve_analiz_et(
    arayuz: str,
    sure_sn: float = 30.0,
    guvenilir_ipler: set[str] | None = None,
) -> None:
    try:
        from scapy.all import sniff
    except ImportError:
        print("scapy bulunamadı. Kurulum için: pip install -r requirements.txt --break-system-packages")
        sys.exit(1)

    ag_olaylari: list[dict] = []

    def handle_packet(packet):
        olay = _tcp_olaya_cevir(packet)
        if olay is not None:
            ag_olaylari.append(olay)

    print(f"Canlı yakalama başladı -- arayüz: {arayuz}, süre: {sure_sn:.0f} sn")
    print("(Ctrl+C ile erken durdurabilirsiniz)\n")

    try:
        sniff(iface=arayuz, prn=handle_packet, store=False, timeout=sure_sn, filter="tcp")
    except PermissionError:
        print("Bu script yönetici (root/sudo) yetkisi gerektirir: sudo python3 canli_akis.py ...")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nYakalama erken durduruldu, elimdeki veriyle analiz ediyorum...")

    print(f"\nToplam yakalanan TCP bağlantı denemesi: {len(ag_olaylari)}\n")

    if not ag_olaylari:
        print("Hiç olay yakalanmadı -- saldırgan VM'den trafik gönderdiğinizden emin olun.")
        return

    # --- 1. Katman: gerçek paketlerden tespit ---
    tum_tespitler: list[dict] = []
    tum_tespitler.extend(port_scan_watch.tespit_et(ag_olaylari))
    tum_tespitler.extend(bruteforce_watch.tespit_et(ag_olaylari))
    tum_tespitler.extend(volume_anomaly_watch.tespit_et(ag_olaylari))

    print(f"Toplam ham tespit sayısı (1. katman çıktısı): {len(tum_tespitler)}\n")

    # --- 2. Katman: risk puanlama ---
    risk_sonuclari = risk_engine.risk_hesapla(tum_tespitler, guvenilir_ipler=guvenilir_ipler)
    risk_engine.rapor_yazdir(risk_sonuclari)

    # --- 3. Katman: bildirim + loglama + simüle aksiyon ---
    tepki_motoru.tepki_ver(risk_sonuclari)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Kullanım: sudo python3 canli_akis.py <arayuz> [sure_sn]")
        print("Örnek:    sudo python3 canli_akis.py enp0s3 30")
        sys.exit(1)

    arayuz = sys.argv[1]
    sure_sn = float(sys.argv[2]) if len(sys.argv) > 2 else 30.0

    canli_topla_ve_analiz_et(arayuz, sure_sn)
