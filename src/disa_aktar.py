"""
Auto_SiperCELL - Web Arayüzü İçin JSON Dışa Aktarım

ÖĞRENME NOTU:
Web arayüzü (düz HTML/CSS/JS) Python kodunu doğrudan çalıştıramaz, sadece
dosya okuyabilir. Bu dosya, pipeline.py ile AYNI akışı (1→2→3 Katman)
çalıştırır ve sonucu `web/results.json` dosyasına, web sayfasının
okuyabileceği bir JSON formatında yazar.

Kullanım:
    python3 disa_aktar.py

Bu komut, src/ klasöründen bir üst dizindeki web/results.json dosyasını
günceller. Web sayfasını (web/index.html) bir tarayıcıda açtığınızda bu
dosyayı okuyup gösterir.
"""

import json
import os
import time
from pathlib import Path

import port_scan_watch
import bruteforce_watch
import volume_anomaly_watch
import arp_watch
import dns_spoof_watch
import risk_engine
import tepki_motoru
import agent_analiz

from traffic_simulator import (
    etiketli_veri_seti_uret,
    arp_senaryosu_uret,
    arp_normal_senaryosu_uret,
    dns_senaryosu_uret,
    dns_normal_senaryosu_uret,
)


def _tespitleri_topla(
    ag_olaylari: list[dict],
    arp_olaylari: list[dict],
    dns_olaylari: list[dict],
    guvenilir_dns_kayitlari: dict[str, str],
) -> list[dict]:
    """pipeline.py'deki tum_tespitleri_topla() ile aynı mantık."""
    tum_tespitler: list[dict] = []
    tum_tespitler.extend(port_scan_watch.tespit_et(ag_olaylari))
    tum_tespitler.extend(bruteforce_watch.tespit_et(ag_olaylari))
    tum_tespitler.extend(volume_anomaly_watch.tespit_et(ag_olaylari))
    tum_tespitler.extend(arp_watch.tespit_et(arp_olaylari))
    tum_tespitler.extend(dns_spoof_watch.tespit_et(dns_olaylari, guvenilir_dns_kayitlari))
    return tum_tespitler


def _risk_sonuclarini_json_icin_hazirla(risk_sonuclari: dict[str, dict]) -> list[dict]:
    """
    risk_engine.risk_hesapla()'nın döndürdüğü sözlükte `set` ve ham tespit
    sözlükleri var -- bunlar doğrudan JSON'a çevrilemez (set desteklenmez).
    Bu fonksiyon, web sayfasının ihtiyaç duyduğu düz/okunabilir bir forma
    çevirir.
    """
    sonuc: list[dict] = []

    for ip, bilgi in risk_sonuclari.items():
        kanit_cumleleri = [tepki_motoru._kanit_cumlesi(t) for t in bilgi.get("kanitlar", [])]
        benzersiz_kanitlar = list(dict.fromkeys(kanit_cumleleri))

        sonuc.append({
            "ip": ip,
            "puan": bilgi["puan"],
            "seviye": bilgi["seviye"],
            "aksiyon": tepki_motoru.aksiyon_belirle(bilgi["seviye"]),
            "turler": sorted(bilgi["tetiklenen_turler"]),
            "kanitlar": benzersiz_kanitlar,
        })

    # Risk puanına göre büyükten küçüğe sırala -- en tehlikeli en üstte
    sonuc.sort(key=lambda x: x["puan"], reverse=True)
    return sonuc


def _agent_analizlerini_ekle(ip_sonuclari: list[dict]) -> None:
    """
    4. KATMAN (Yenilik): ORTA ve YUKSEK riskli her IP için Triyaj + Tavsiye +
    Denetim Agent zincirini çalıştırır, sonucu ilgili sözlüğe ekler.

    TASARIM KARARI: Sadece ORTA/YUKSEK seviyesi için çalışır -- DUSUK
    riskli onlarca IP için LLM çağırmak hem gereksiz hem yavaş olurdu.

    GEMINI_API_KEY ortam değişkeni yoksa bu katım tamamen atlanır --
    temel sistem (1-3. Katman) agent katmanı olmadan da eksiksiz çalışır.
    """
    if not os.environ.get("GEMINI_API_KEY"):
        print("GEMINI_API_KEY ortam değişkeni bulunamadı -- agent analizi "
              "atlanıyor (bu katman opsiyoneldir, temel sistem etkilenmez).")
        return

    client = agent_analiz.istemci_olustur()
    hedef_ipler = [s for s in ip_sonuclari if s["seviye"] in ("ORTA", "YUKSEK")]
    print(f"GEMINI_API_KEY bulundu -- {len(hedef_ipler)} IP için agent analizi çalıştırılıyor...")

    for satir in hedef_ipler:
        try:
            ek_bilgi = agent_analiz.ip_icin_agent_zinciri_calistir(client, satir["ip"], satir)
            satir.update(ek_bilgi)
            print(f"  [OK] {satir['ip']} için agent analizi tamamlandı.")
        except Exception as hata:
            print(f"  [UYARI] {satir['ip']} için agent analizi başarısız: {hata}")


def disa_aktar(hedef_dosya: str = "../web/results.json") -> None:
    # --- 1. Adım: Yapay veri üret (gerçek pipeline.py ile aynı senaryo) ---
    ag_olaylari, gercek_saldirganlar, kategoriler = etiketli_veri_seti_uret(
        normal_ip_sayisi=10,
        hizli_saldirgan_sayisi=3,
        yavas_saldirgan_sayisi=2,
        bruteforce_saldirgan_sayisi=2,
        hacim_saldirgan_sayisi=2,
    )

    arp_saldiri, spoof_edilen_ip = arp_senaryosu_uret()
    arp_normal = arp_normal_senaryosu_uret("192.168.1.50")
    arp_olaylari = arp_saldiri + arp_normal

    dns_saldiri, dns_saldirgan_ip, guvenilir_kayitlar = dns_senaryosu_uret()
    dns_normal = dns_normal_senaryosu_uret()
    dns_olaylari = dns_saldiri + dns_normal

    # --- 2. Adım: 1. Katman ---
    tum_tespitler = _tespitleri_topla(ag_olaylari, arp_olaylari, dns_olaylari, guvenilir_kayitlar)

    # --- 3. Adım: 2. Katman (whitelist örneği aynı şekilde korunuyor) ---
    guvenilir_ipler = {"192.168.1.50"}
    risk_sonuclari = risk_engine.risk_hesapla(tum_tespitler, guvenilir_ipler=guvenilir_ipler)

    # --- 4. Adım: JSON'a uygun forma çevir ---
    ip_sonuclari = _risk_sonuclarini_json_icin_hazirla(risk_sonuclari)

    # --- 5. Adım: 4. Katman (Yenilik) -- agent analizi (opsiyonel) ---
    _agent_analizlerini_ekle(ip_sonuclari)

    veri = {
        "olusturma_zamani": time.strftime("%Y-%m-%d %H:%M:%S"),
        "toplam_ham_tespit": len(tum_tespitler),
        "ip_sonuclari": ip_sonuclari,
    }

    hedef_yol = Path(__file__).parent / hedef_dosya
    hedef_yol.parent.mkdir(parents=True, exist_ok=True)

    with open(hedef_yol, "w", encoding="utf-8") as f:
        json.dump(veri, f, ensure_ascii=False, indent=2)

    print(f"Dışa aktarım tamamlandı: {hedef_yol.resolve()}")
    print(f"Toplam IP: {len(veri['ip_sonuclari'])}")


if __name__ == "__main__":
    disa_aktar()
