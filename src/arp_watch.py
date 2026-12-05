"""
Auto_SiperCELL - 1. Katman (Algılama): ARP izleyici

Amaç: Yerel ağdaki ARP paketlerini pasif olarak dinleyip, bir IP adresine
bağlı MAC adresinin beklenmedik şekilde değişmesini (olası ARP sahteciliği /
MITM belirtisi) tespit etmek.

ÖNEMLİ: Bu script SADECE kendi kontrolünüzdeki bir test ağında çalıştırılmalıdır.
Başkasına ait bir ağda izleme yapmak hem etik hem de yasal olarak sorunludur.

Kullanım:
    sudo python3 arp_watch.py <ağ_arayüzü>

Örnek:
    sudo python3 arp_watch.py eth0
"""

import sys
import time
from collections import defaultdict

try:
    from scapy.all import sniff, ARP
except ImportError:
    print("scapy bulunamadı. Kurulum için: pip install -r requirements.txt")
    sys.exit(1)

# IP -> bilinen MAC adresi eşleşmesi
ip_mac_table: dict[str, str] = {}

# IP -> son görülen değişiklik zamanları (tekrarlanan sahtecilik tespiti için)
change_log: dict[str, list[float]] = defaultdict(list)


def log_event(seviye: str, mesaj: str) -> None:
    zaman = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{zaman}] [{seviye}] {mesaj}")


def handle_packet(packet) -> None:
    if not packet.haslayer(ARP):
        return

    arp = packet[ARP]

    # Yalnızca "is-at" (ARP reply / gratuitous ARP) paketleriyle ilgileniyoruz.
    # op=2 -> is-at (cevap)
    if arp.op != 2:
        return

    ip = arp.psrc
    mac = arp.hwsrc

    bilinen_mac = ip_mac_table.get(ip)

    if bilinen_mac is None:
        ip_mac_table[ip] = mac
        log_event("BILGI", f"Yeni cihaz öğrenildi: {ip} -> {mac}")
        return

    if bilinen_mac != mac:
        simdi = time.time()
        change_log[ip].append(simdi)

        # Son 60 saniye içindeki değişim sayısını say
        yakin_degisimler = [t for t in change_log[ip] if simdi - t <= 60]
        change_log[ip] = yakin_degisimler

        log_event(
            "UYARI",
            f"{ip} adresinin MAC'i değişti: {bilinen_mac} -> {mac} "
            f"(son 60 sn içinde {len(yakin_degisimler)}. değişim)",
        )

        if len(yakin_degisimler) >= 3:
            log_event(
                "KRITIK",
                f"{ip} için tekrarlanan MAC değişimi — olası ARP sahteciliği "
                f"(MITM) saldırısı şüphesi!",
            )

        ip_mac_table[ip] = mac


def main() -> None:
    if len(sys.argv) != 2:
        print(f"Kullanım: sudo python3 {sys.argv[0]} <ağ_arayüzü>")
        print("Örnek: sudo python3 arp_watch.py eth0")
        sys.exit(1)

    arayuz = sys.argv[1]
    log_event("BILGI", f"ARP izleme başladı — arayüz: {arayuz}")
    log_event("BILGI", "Durdurmak için Ctrl+C")

    try:
        sniff(iface=arayuz, filter="arp", prn=handle_packet, store=False)
    except PermissionError:
        print("Bu script yönetici (root/sudo) yetkisi gerektirir.")
        sys.exit(1)
    except KeyboardInterrupt:
        log_event("BILGI", "İzleme durduruldu.")


if __name__ == "__main__":
    main()
