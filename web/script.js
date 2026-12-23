// Auto_SiperCELL - Risk Paneli
//
// ÖĞRENME NOTU:
// Bu dosya, src/disa_aktar.py'nin ürettiği results.json dosyasını okuyup
// sayfaya basar. Python tarafı "ne kadar riskli" hesabını yapar, bu dosya
// sadece o sonucu GÖSTERİR -- mantığın kendisi burada tekrar edilmiyor.

let TUM_SONUCLAR = [];
let AKTIF_FILTRE = "HEPSI";

async function veriyiYukle() {
  try {
    const cevap = await fetch("results.json", { cache: "no-store" });
    if (!cevap.ok) throw new Error("results.json okunamadı");
    const veri = await cevap.json();

    TUM_SONUCLAR = veri.ip_sonuclari || [];
    document.getElementById("olusturma-zamani").textContent =
      "Son güncelleme: " + (veri.olusturma_zamani || "bilinmiyor");
    document.getElementById("sayi-tespit").textContent = veri.toplam_ham_tespit ?? 0;

    ozetSayilariGuncelle();
    listeyiCiz();
  } catch (hata) {
    console.error(hata);
    document.getElementById("hata-mesaj").hidden = false;
  }
}

function ozetSayilariGuncelle() {
  const sayac = { YUKSEK: 0, ORTA: 0, DUSUK: 0 };
  for (const satir of TUM_SONUCLAR) {
    if (sayac[satir.seviye] !== undefined) sayac[satir.seviye]++;
  }
  document.getElementById("sayi-yuksek").textContent = sayac.YUKSEK;
  document.getElementById("sayi-orta").textContent = sayac.ORTA;
  document.getElementById("sayi-dusuk").textContent = sayac.DUSUK;
}

function aksiyonEtiketi(aksiyon) {
  const haritasi = { IZLE: "İzle", UYAR: "Uyar", ENGELLE: "Engelle (simüle)" };
  return haritasi[aksiyon] || aksiyon;
}

// LLM'den (agent) gelen serbest metni HTML'e basarken, metnin içinde
// yanlışlıkla < veya > gibi karakterler olsa bile sayfanın bozulmaması
// için basit bir kaçış (escape) fonksiyonu.
function metniKacisla(metin) {
  const d = document.createElement("div");
  d.textContent = metin;
  return d.innerHTML;
}

// Tavsiye Agent'ın "- madde" şeklindeki çıktısını küçük bir liste olarak
// basmak için satırlara böler.
function tavsiyeMaddeleriOlustur(tavsiyeMetni) {
  return tavsiyeMetni
    .split("\n")
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
    .map((s) => s.replace(/^-+\s*/, ""))
    .map((s) => `<li>${metniKacisla(s)}</li>`)
    .join("");
}

function listeyiCiz() {
  const kapsayici = document.getElementById("ip-listesi");
  const bosMesaj = document.getElementById("bos-mesaj");
  kapsayici.innerHTML = "";

  const gosterilecekler = TUM_SONUCLAR.filter(
    (s) => AKTIF_FILTRE === "HEPSI" || s.seviye === AKTIF_FILTRE
  );

  bosMesaj.hidden = gosterilecekler.length !== 0;

  for (const satir of gosterilecekler) {
    const kart = document.createElement("article");
    kart.className = `ip-card seviye-${satir.seviye}`;

    const turEtiketleri = (satir.turler || [])
      .map((t) => `<span class="tur-etiket">${t}</span>`)
      .join("");

    const kanitMaddeleri = (satir.kanitlar || [])
      .map((k) => `<li>${k}</li>`)
      .join("");

    // 4. Katman (Yenilik): agent analizi varsa göster -- yoksa (GEMINI_API_KEY
    // ayarlanmamışsa veya o IP için agent çağrısı atlanmışsa) hiçbir şey
    // basılmaz, kart normal şekilde görünmeye devam eder.
    //
    // agent_denetim_durumu, 3. (Denetim/Güvenlik) Agent'ın verdiği karardır:
    // ONAYLANDI (Tavsiye Agent'ın önerisi orantılı bulundu), DUZELTILDI
    // (öneri uygun değildi, Denetim Agent tarafından düzeltildi) veya
    // REDDEDILDI (sabit kural filtresi yasaklı bir ifade buldu, öneri
    // tamamen güvenli bir yedekle değiştirildi). Küçük bir rozetle gösterilir.
    const denetimRozetleri = {
      ONAYLANDI: { etiket: "✓ Denetimden geçti", sinif: "denetim-onaylandi" },
      DUZELTILDI: { etiket: "✎ Denetim tarafından düzeltildi", sinif: "denetim-duzeltildi" },
      REDDEDILDI: { etiket: "⚠ Güvenlik filtresi devrede", sinif: "denetim-reddedildi" },
    };
    const denetimBilgisi = denetimRozetleri[satir.agent_denetim_durumu];

    const agentBolumu = satir.agent_aciklama
      ? `
      <div class="agent-analiz">
        <div class="agent-baslik-satiri">
          <span class="agent-baslik">🤖 Yapay Zeka Analizi (Gemini)</span>
          ${denetimBilgisi
            ? `<span class="denetim-rozeti ${denetimBilgisi.sinif}">${denetimBilgisi.etiket}</span>`
            : ""}
        </div>
        <p class="agent-aciklama">${metniKacisla(satir.agent_aciklama)}</p>
        ${satir.agent_tavsiye
          ? `<ul class="agent-tavsiye">${tavsiyeMaddeleriOlustur(satir.agent_tavsiye)}</ul>`
          : ""}
      </div>`
      : "";

    kart.innerHTML = `
      <div class="ip-card-top">
        <span class="ip-adres">${satir.ip}</span>
        <div class="badge-grubu">
          <span class="puan">Risk: <strong>${satir.puan}</strong>/100</span>
          <span class="badge badge-${satir.seviye}">${satir.seviye}</span>
          <span class="aksiyon">${aksiyonEtiketi(satir.aksiyon)}</span>
        </div>
      </div>
      <div class="score-bar-track">
        <div class="score-bar-fill seviye-${satir.seviye}" style="width:${satir.puan}%"></div>
      </div>
      <div class="turler-listesi">${turEtiketleri}</div>
      ${kanitMaddeleri ? `<ul class="kanitlar">${kanitMaddeleri}</ul>` : ""}
      ${agentBolumu}
    `;

    kapsayici.appendChild(kart);
  }
}

function filtreButonlariniBagla() {
  const butonlar = document.querySelectorAll(".filter-btn");
  butonlar.forEach((buton) => {
    buton.addEventListener("click", () => {
      butonlar.forEach((b) => b.classList.remove("active"));
      buton.classList.add("active");
      AKTIF_FILTRE = buton.dataset.filter;
      listeyiCiz();
    });
  });
}

filtreButonlariniBagla();
veriyiYukle();
