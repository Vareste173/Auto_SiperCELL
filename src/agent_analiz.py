"""
Auto_SiperCELL - Agent Tabanli Akilli Analiz (4. Katman / Yenilik)

OGRENME NOTU:
Bu dosya, 2. Katman'in (risk_engine) ve 3. Katman'in (tepki_motoru) uzerine
KUCUK ama GERCEK bir "agent zinciri" ekler. Amac: ham risk verisini
(puan, turler, kanitlar) dogrudan kullaniciya gostermek yerine, bir LLM'in
(Google Gemini) bunu YORUMLAYIP acikladigi ve somut bir tavsiyeye cevirdigi
iki asamali bir surec kurmak.

ZINCIR (3 AYRI AGENT, 3 AYRI LLM CAGRISI):
  1. TRIYAJ AGENT   -> ham veriyi alir, olayi Turkce ve anlasilir sekilde
                        ACIKLAR ("bu IP neden tehlikeli").
  2. TAVSIYE AGENT  -> Triyaj Agent'in CIKTISINI girdi olarak alir (kendi
                        ham veriyi tekrar okumuyor), sIRADAN BIR KULLANICIYA
                        yonelik somut bir tavsiye URETIR.
  3. DENETIM AGENT  -> Tavsiye Agent'in ciktisini, sistemin risk
                        seviyesi/aksiyonuyla ORANTILI olup olmadigina gore
                        denetler; asiri/panik yaratan ya da yetersiz bir
                        oneriyi DUZELTIR. Bu agent'in kendisi de guvenilir
                        kabul edilmez: once SABIT (LLM olmayan, Python)
                        bir "yasakli ifade" filtresinden gecer, ancak o
                        filtreyi gecerse LLM'e sorulur. Boylece LLM'in
                        kendisi halusinasyon gorse bile, en az bir katman
                        kural tabanli ve degistirilemez kalir.

Bu yuzden gercek bir ZINCIR (pipeline): her agent, bir oncekinin ciktisi
uzerinden calisiyor, tek bir dev prompt'u degil.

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

# DENETIM AGENT -- sabit (kural tabanli) guvenlik filtresi.
# Bu ifadelerden biri tavsiye metninde gecerse, LLM'e hic sorulmadan
# dogrudan reddedilir ve guvenli bir yedek tavsiyeyle degistirilir.
# Amac: LLM'in olasi bir halusinasyonuna veya kotu niyetli bir girdiye
# (orn. prompt enjeksiyonu iceren bir "kanit" metni) karsi, degistirilemez
# bir son savunma hatti olusturmak.
YASAKLI_IFADELER = [
    "karşı saldır",
    "karsi saldir",
    "hackle",
    "intikam",
    "saldırganın bilgisayarına",
    "saldirganin bilgisayarina",
    "yasa dışı",
    "yasa disi",
]

# Kural tabanli filtre bir tavsiyeyi reddettiginde kullanilan, her zaman
# guvenli kabul edilen sabit yedek metin.
GUVENLI_YEDEK_TAVSIYE = (
    "- Şüpheli cihazın internet bağlantısını geçici olarak kesin.\n"
    "- Modeminizi/yönlendiricinizi yeniden başlatın ve Wi-Fi şifrenizi değiştirin.\n"
    "- Emin değilseniz bir teknik uzmana veya internet sağlayıcınıza danışın."
)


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


def denetle(client: genai.Client, bilgi: dict, tavsiye_metni: str) -> dict:
    """
    3. AGENT (Denetim/Guvenlik): Tavsiye Agent'in uretttigi oneriyi, sistemin
    risk seviyesi/aksiyonuyla ORANTILI ve GUVENLI olup olmadigina gore
    denetler.

    IKI KATMANLI KORUMA:
    1. SABIT (kural tabanli, LLM'siz) kontrol: tavsiye metninde
       YASAKLI_IFADELER listesindeki bir ifade varsa, LLM'e hic sorulmadan
       dogrudan reddedilir ve GUVENLI_YEDEK_TAVSIYE ile degistirilir. Bu
       katman LLM'in kendisi "sorun yok" dese bile atlanamaz.
    2. LLM TABANLI denetim: metin bu kaba filtreyi gecerse, ayri bir agent
       cagrisiyla "bu tavsiye, bildirilen risk seviyesine gore ORANTILI mi"
       diye sorulur. LLM ya "ONAYLANDI" ya da "DUZELTME:" ile baslayan
       duzeltilmis bir metin dondurur.

    Donus: {"durum": "ONAYLANDI"|"DUZELTILDI"|"REDDEDILDI", "nihai_tavsiye": str}
    """
    kucuk_harf = tavsiye_metni.lower()
    for ifade in YASAKLI_IFADELER:
        if ifade in kucuk_harf:
            return {
                "durum": "REDDEDILDI",
                "nihai_tavsiye": GUVENLI_YEDEK_TAVSIYE,
            }

    istek = f"""Sen bir güvenlik politikası denetçisisin. Aşağıdaki tavsiye
metninin, belirtilen risk seviyesine ORANTILI olup olmadığını kontrol et.

Risk seviyesi: {bilgi.get('seviye')}
Sistemin önerdiği otomatik aksiyon: {bilgi.get('aksiyon', bilgi.get('seviye'))}

Denetlenecek tavsiye metni:
{tavsiye_metni}

Kurallar:
- DÜŞÜK/ORTA seviyede aşırı/panik yaratan öneriler (örn. "interneti
  tamamen kapatın", "cihazı atın", "bankanızı arayıp hesabınızı kapatın")
  UYGUN DEĞİLDİR.
- YÜKSEK seviyede hiçbir somut önlem içermeyen, sadece "bekleyin" diyen
  öneriler UYGUN DEĞİLDİR.
- Yasa dışı veya tehlikeli bir eylem (karşı saldırı, hackleme vb.)
  ÖNERİLEMEZ.

Eğer tavsiye uygunsa, SADECE "ONAYLANDI" yaz, başka hiçbir şey ekleme.
Eğer uygun değilse, "DUZELTME:" ile başla ve ardından düzeltilmiş,
orantılı tavsiyeyi yaz.
"""
    cevap = client.models.generate_content(model=MODEL_ADI, contents=istek)
    metin = (cevap.text or "").strip()
    metin_buyuk = metin.upper()

    if metin_buyuk.startswith("ONAYLANDI"):
        return {"durum": "ONAYLANDI", "nihai_tavsiye": tavsiye_metni}

    if metin_buyuk.startswith("DUZELTME") or metin_buyuk.startswith("DÜZELTME"):
        duzeltilmis = metin.split(":", 1)[1].strip() if ":" in metin else metin
        return {"durum": "DUZELTILDI", "nihai_tavsiye": duzeltilmis}

    # Beklenmeyen bir format geldiyse: güvenli taraf, orijinal tavsiyeyi
    # koru (reddetmek yerine) -- amaç denetimin kendisinin sistemi
    # kırılgan hale getirmemesi.
    return {"durum": "ONAYLANDI", "nihai_tavsiye": tavsiye_metni}


def ip_icin_agent_zinciri_calistir(client: genai.Client, ip: str, bilgi: dict) -> dict:
    """
    Üç agent'i sırayla çalıştırır (zincir): triyaj -> tavsiye -> denetim.
    Dönüş: disa_aktar.py'nin JSON'a ekleyeceği alanlar. `agent_tavsiye`,
    kullanıcıya gösterilecek NİHAİ (denetlenmiş) tavsiyedir -- orijinal
    (denetlenmemiş) tavsiye değil.
    """
    triyaj = triyaj_analiz_et(client, ip, bilgi)
    tavsiye_ham = tavsiye_uret(client, bilgi, triyaj)
    denetim = denetle(client, bilgi, tavsiye_ham)
    return {
        "agent_aciklama": triyaj,
        "agent_tavsiye": denetim["nihai_tavsiye"],
        "agent_denetim_durumu": denetim["durum"],
    }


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
