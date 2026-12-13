"""
Auto_SiperCELL - DNS Sahteciliği CANLI DİNLEME (Test Amaçlı)

ÖĞRENME NOTU:
dns_spoof_watch.py'nin tespit_et() fonksiyonu şimdiye kadar sadece yapay
veriyle test edildi. Bu script, gerçek DNS CEVAP paketlerini (scapy ile)
dinleyip AYNI tespit_et() fonksiyonuna besler -- arp_watch.py'deki
canli_izle() ile aynı mimari (saf mantık + canlı dinleme ayrımı).

GÜVENLİK UYARISI: SADECE kendi izole test ağınızda çalıştırın.
"""

import sys
import time

import dns_spoof_watch


def log_event(seviye: str, mesaj: str) -> None:
    zaman = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{zaman}] [{seviye}] {mesaj}")


def canli_izle(arayuz: str, guvenilir_kayitlar: dict[str, str]) -> None:
    try:
        from scapy.all import sniff, DNS, DNSRR, IP
    except ImportError:
        print("scapy bulunamadı. Kurulum için: pip install -r requirements.txt --break-system-packages")
        sys.exit(1)

    biriken_olaylar: list[dict] = []
    bildirilen_olaylar: set[tuple] = set()  # aynı uyarıyı tekrar tekrar basmamak için

    def handle_packet(packet) -> None:
        if not packet.haslayer(DNS) or not packet.haslayer(IP):
            return
        dns = packet[DNS]
        if dns.qr != 1 or dns.ancount == 0:  # qr=1 -> bu bir CEVAP, soru değil
            return

        # ÖĞRENME NOTU (bulunan hata): scapy'nin yeni sürümlerinde (2.5+)
        # dns.an artık TEK bir obje değil, bir LİSTE olarak geliyor (eski
        # sürümlerde zincirleme tek obje şeklindeydi). İkisini de destekleyelim.
        an = dns.an
        if an is None:
            return
        if isinstance(an, list):
            if not an:
                return
            ilk_cevap = an[0]
        else:
            ilk_cevap = an

        if not isinstance(ilk_cevap, DNSRR):
            return

        try:
            domain = ilk_cevap.rrname.decode().rstrip(".")
            cevap_ip = ilk_cevap.rdata
        except Exception:
            return

        olay = {
            "domain": domain,
            "cevap_ip": cevap_ip,
            "zaman": time.time(),
            "src_ip": packet[IP].src,
        }
        biriken_olaylar.append(olay)

        for tespit in dns_spoof_watch.tespit_et(biriken_olaylar, guvenilir_kayitlar):
            anahtar = (tespit["src_ip"], tespit["domain"], tespit["gelen_ip"])
            if anahtar not in bildirilen_olaylar:
                bildirilen_olaylar.add(anahtar)
                log_event("KRİTİK", f"DNS sahteciliği şüphesi: {tespit}")

    log_event("BILGI", f"DNS izleme başladı -- arayüz: {arayuz}")
    log_event("BILGI", "Durdurmak için Ctrl+C")

    try:
        sniff(iface=arayuz, filter="udp port 53", prn=handle_packet, store=False)
    except PermissionError:
        print("Bu script yönetici (root/sudo) yetkisi gerektirir.")
        sys.exit(1)
    except KeyboardInterrupt:
        log_event("BILGI", "İzleme durduruldu.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Kullanım: sudo python3 dns_izle_test.py <arayuz>")
        print("Örnek:    sudo python3 dns_izle_test.py enp0s3")
        sys.exit(1)

    arayuz = sys.argv[1]

    # ÖĞRENME NOTU: Test için kendi "doğru" eşleşmemizi tanımlıyoruz --
    # gerçek üründe bu liste, ağın gerçek/bilinen doğru DNS kayıtlarından
    # oluşurdu.
    guvenilir_kayitlar = {
        "test.local": "192.168.56.102",
    }

    canli_izle(arayuz, guvenilir_kayitlar)
