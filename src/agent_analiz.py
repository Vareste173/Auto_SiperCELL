"""
Auto_SiperCELL - Agent Tabanli Akilli Analiz (4. Katman / Yenilik)

OGRENME NOTU:
Bu dosya, 2. Katman'in (risk_engine) ve 3. Katman'in (tepki_motoru) uzerine
KUCUK ama GERCEK bir "agent zinciri" ekler. Amac: ham risk verisini
(puan, turler, kanitlar) dogrudan kullaniciya gostermek yerine, bir LLM'in
(Google Gemini) bunu YORUMLAYIP acikladigi ve somut bir tavsiyeye cevirdigi
iki asamali bir surec kurmak.

ZINCIR (2 AYRI AGENT, 2 AYRI LLM CAGRISI):
  1. TRIYAJ AGENT  -> ham veriyi alir, olayi Turkce ve anlasilir sekilde
                       ACIKLAR ("bu IP neden tehlikeli").
  2. TAVSIYE AGENT -> Triyaj Agent'in CIKTISINI girdi olarak alir (kendi
                       ham veriyi tekrar okumuyor), sIRADAN BIR KULLANICIYA
                       yonelik somut bir tavsiye URETIR.

Bu yuzden gercek bir ZINCIR (pipeline): ikinci agent, birinci agent'in
yorumu uzerinden calisiyor, tek bir dev prompt'u degil.

TASARIM KARARI: Maliyet ve sure acisindan, bu agent zincirini SADECE ORTA
ve YUKSEK riskli IP'ler icin calistiriyoruz (disa_aktar.py'de filtrelenir).
Dusuk riskli onlarca IP icin LLM cagirmak hem gereksiz hem yavas olurdu.

GUVENLIK NOTU: API anahtari KESINLIKLE koda yazilmaz, repoya commitlenmez.
Ortam degiskeninden (GEMINI_API_KEY) okunur.

KURULUM (bir kere, Windows PowerShell):
    pip install google-genai
    $env:GEMINI_API_KEY = "senin-anahtarin"
Kalici yapmak icin (her terminalde tekrar yazmamak icin):
    [Environment]::SetEnvironmentVariable("GEMINI_API_KEY", "senin-anahtarin", "User")
(Bunu yazdiktan sonra yeni bir terminal acman gerekir.)
"""

import os
import sys

from google import genai

# Bu model hata verirse (orn. "model not found"), aistudio.google.com'da
# hesabinizda gorunen baska bir "flash" modeliyle degistirin
# (orn. "gemini-2.5-flash" veya "gemini-3.5-flash").
MODEL_ADI = "gemini-3.5-flash-lite"


def istemci_olustur() -> genai.Client:
    """
    GEMINI_API_KEY ortam degiskeninden okuyup bir Gemini istemcisi
    (client) olusturur. Anahtar yoksa programi acik bir hata mesajiyla
    durdurur (sessizce calismaya devam edip anlasilmaz hatalar vermez).
    """
    api_anahtari = os.environ.get("GEMINI_API_KEY")
    if not api_anahtari:
        print("HATA: GEMINI_API_KEY ortam degiskeni bulunamadi.")
        print('PowerShell icin: $env:GEMINI_API_KEY = "anahtariniz"')
        sys.exit(1)
    return genai.Client(api_key=api_anahtari)


def triyaj_analiz_et(client: genai.Client, ip: str, bilgi: dict) -> str:
    """
    1. AGENT (Triyaj): Ham risk verisini alir, olayi Turkce ve teknik
    bilgisi olmayan bir kullaniciya anlatacak sekilde 2-3 cumleyle aciklar.
    """
    turler = ", ".join(bilgi.get("turler", []))
    kanitlar = "; ".join(bilgi.get("kanitlar", []))

    istek = f"""Sen bir ag guvenligi analistisin. Asagidaki otomatik tespit
verisini, teknik bilgisi olmayan bir ev kullanicisina 2-3 cumleyle, sade
Turkce ile acikla. Panik yaratma ama ciddiyetini dogru yansit. Sadece
aciklamayi yaz, baslik veya liste kullanma.

IP adresi: {ip}
Risk puani: {bilgi.get('puan')}/100
Risk seviyesi: {bilgi.get('seviye')}
Tespit edilen davranis(lar): {turler}
Kanitlar: {kanitlar}
"""
    cevap = client.models.generate_content(model=MODEL_ADI, contents=istek)
    return (cevap.text or "").strip()


def tavsiye_uret(client: genai.Client, bilgi: dict, triyaj_metni: str) -> str:
    """
    2. AGENT (Tavsiye): Triyaj Agent'in ciktisini (aciklama) ve sistemin
    onerdigi otomatik aksiyonu girdi olarak alir; sIRADAN BIR KULLANICIYA
    yonelik 2-3 maddelik, somut ve uygulanabilir bir tavsiye listesi uretir.
    """
    istek = f"""Sen bir ev ag guvenligi asistanisin. Asagida bir guvenlik
analistinin yazdigi aciklama ve sistemin onerdigi otomatik aksiyon var.
Buna dayanarak, siradan bir kullaniciya 2-3 maddelik, SOMUT ve
UYGULANABILIR bir tavsiye listesi yaz (Turkce). Teknik jargon kullanma.
Sadece maddeleri yaz, "-" ile basla.

Analist aciklamasi: {triyaj_metni}
Sistemin onerdigi otomatik aksiyon: {bilgi.get('aksiyon', bilgi.get('seviye'))}
"""
    cevap = client.models.generate_content(model=MODEL_ADI, contents=istek)
    return (cevap.text or "").strip()


def ip_icin_agent_zinciri_calistir(client: genai.Client, ip: str, bilgi: dict) -> dict:
    """
    Iki agent'i sirayla calistirir (zincir): once triyaj, sonra onun
    ciktisina dayanarak tavsiye. Donus: disa_aktar.py'nin JSON'a
    ekleyecegi iki yeni alan.
    """
    triyaj = triyaj_analiz_et(client, ip, bilgi)
    tavsiye = tavsiye_uret(client, bilgi, triyaj)
    return {"agent_aciklama": triyaj, "agent_tavsiye": tavsiye}


if __name__ == "__main__":
    # Ogrenme / dogrulama amacli kucuk bir ornek calistirma.
    ornek_bilgi = {
        "puan": 85,
        "seviye": "YUKSEK",
        "aksiyon": "ENGELLE",
        "turler": ["BRUTEFORCE_SUPHESI", "HIZLI_PORT_TARAMASI_SUPHESI"],
        "kanitlar": [
            "30 farkli porta 5.0 sn icinde istek",
            "port 1000 uzerinde 30 basarisiz giris denemesi",
        ],
    }

    client = istemci_olustur()
    sonuc = ip_icin_agent_zinciri_calistir(client, "10.0.0.50", ornek_bilgi)

    print("--- TRIYAJ AGENT ---")
    print(sonuc["agent_aciklama"])
    print("\n--- TAVSIYE AGENT ---")
    print(sonuc["agent_tavsiye"])
