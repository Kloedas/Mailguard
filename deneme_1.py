
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime
from getpass import getpass
from pathlib import Path
from urllib.parse import urlparse

import dns.resolver
import requests
from imap_tools import MailBox

if sys.stdout:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# When running as an EXE, resources are stored in a temporary folder, and the report is saved alongside the EXE.
if getattr(sys, "frozen", False):
    KOK = Path(sys.executable).resolve().parent
    KAYNAK = Path(getattr(sys, "_MEIPASS", KOK))
else:
    KOK = Path(__file__).resolve().parent
    KAYNAK = KOK

# Wordlist search
WORDLIST = KOK / "MailGuard" / "wordlist" / "risk_kelimeleri.txt"
if not WORDLIST.exists():
    WORDLIST = KOK / "wordlist" / "risk_kelimeleri.txt"
if not WORDLIST.exists():
    WORDLIST = KAYNAK / "wordlist" / "risk_kelimeleri.txt"
# 
RAPOR = None
THREAT_RAPOR = None
VT_ANAHTAR_DOSYASI = KOK / "virustotal_api.txt"
ONAYLI_ADI = "onayli_hesaplar.txt"
EPOSTA_DESENI = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

MESAJ_LIMITI = 100
VARSAYILAN_PUAN = 5
TEHDIT_ETIKETI = "THREAT ALERT"
TEHDIT_SAYISI = 10

# Common DKIM selectors tested for the domain name.
DKIM_SECICILERI = (
    "default", "google", "selector1", "selector2", "k1", "s1", "s2",
    "dkim", "mail", "mandrill", "sg", "sendgrid", "zoho",
)
KISA_LINK_ALANLARI = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "cutt.ly", "rb.gy", "shorturl.at", "buff.ly",
}
LINK_LIMITI = 5
LINK_PUAN_LIMITI = 20
VT_PUAN_LIMITI = 60
VT_URL = "https://www.virustotal.com/api/v3/files/{}"

URL_DESENI = re.compile(r"https?://[^\s<>\"'()\[\]{}]+", re.IGNORECASE)


# Reads the wordlist file.
def wordlist_oku(yol):
    kelimeler = {}
    if not yol.exists():
        print("Wordlist bulunamadi:", yol)
        return kelimeler

    for satir in yol.read_text(encoding="utf-8").splitlines():
        satir = satir.strip()
        if not satir or satir.startswith("#"):
            continue
        if "|" in satir:
            kelime, puan = satir.split("|", 1)
            kelimeler[kelime.strip().lower()] = int(puan)
        else:
            kelimeler[satir.lower()] = VARSAYILAN_PUAN
    return kelimeler


# Finds the allowed accounts file: first the MailGuard folder, then the app folder.
def onayli_dosyasi():
    for yol in (KOK / "MailGuard" / ONAYLI_ADI, KOK / ONAYLI_ADI):
        if yol.exists():
            return yol
    if not getattr(sys, "frozen", False):
        return KOK / "MailGuard" / ONAYLI_ADI
    return KOK / ONAYLI_ADI


# Reads the email addresses from the allowed accounts file.
# One address per line; comments and empty lines are skipped.
# A domain can also be written: "@school.edu.tr" or "school.edu.tr".
def onayli_hesaplari_oku(yol=None):
    if yol is None:
        yol = onayli_dosyasi()
    hesaplar = set()
    yol = Path(yol)
    if not yol.exists():
        return hesaplar
    for satir in yol.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        satir = satir.strip()
        if not satir or satir.startswith("#"):
            continue
        adresler = EPOSTA_DESENI.findall(satir)
        if adresler:
            for adres in adresler:
                hesaplar.add(adres.lower())
        else:
            deger = satir.lower()
            if deger.startswith("*@"):
                deger = deger[1:]
            hesaplar.add(deger)
    return hesaplar


# Checks whether an address is in the allowed list.
# A full address, "@domain" or "domain" match is accepted.
def hesap_onayli_mi(adres, onayli):
    adres = (adres or "").strip().lower()
    if not adres or not onayli:
        return False
    if adres in onayli:
        return True
    if "@" not in adres:
        return False
    alan = adres.rsplit("@", 1)[-1]
    return f"@{alan}" in onayli or alan in onayli


# Returns the sender address of the email in lowercase.
def gonderen_adresi(msg):
    ham = getattr(msg, "from_", "") or ""
    bulunan = EPOSTA_DESENI.findall(ham)
    if bulunan:
        return bulunan[0].lower()
    return ham.strip().lower()


# Also correctly converts Turkish uppercase letters to lowercase.
def kucult(metin):
    return metin.replace("İ", "i").replace("I", "ı").lower()


# Returns the risk level based on the score.
def seviye_belirle(puan):
    if puan >= 60:
        return "Kritik"
    if puan >= 35:
        return "Yüksek"
    if puan >= 15:
        return "Orta"
    return "Düşük"


# Searches the email's subject and body for wordlist keywords and accumulates points.
def risk_analizi(metin, kelimeler):
    metin = kucult(metin)
    bulunanlar = []
    puan = 0

    for kelime, agirlik in kelimeler.items():
        if kucult(kelime) in metin:
            bulunanlar.append(kelime)
            puan += agirlik

    return puan, seviye_belirle(puan), bulunanlar


# Extracts HTTP/HTTPS links and domain names from the text.
def linkleri_cikar(metin):
    linkler = []
    gorulen = set()
    for ham in URL_DESENI.findall(metin or ""):
        url = ham.rstrip(".,;:!?)]}\"'")
        try:
            parca = urlparse(url)
        except ValueError:
            continue
        alan = (parca.hostname or "").lower().strip(".")
        if not alan or "." not in alan:
            continue
        if alan.startswith("www."):
            alan = alan[4:]
        if (url, alan) in gorulen:
            continue
        gorulen.add((url, alan))
        linkler.append({"url": url, "alan_adi": alan})
    return linkler


# Reads the TXT records of a DNS name. Returns `[]` if no records are found, or `None` if a DNS error occurs.
def txt_sorgula(ad):
    try:
        cevaplar = dns.resolver.resolve(ad, "TXT", lifetime=3)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception:
        return None

    sonuc = []
    for cevap in cevaplar:
        try:
            sonuc.append(b"".join(cevap.strings).decode("utf-8", "replace"))
        except Exception:
            sonuc.append(str(cevap))
    return sonuc


# Queries the DKIM (using common selectors) and DMARC records for the link's domain.
def dkim_sorgula(alan):
    sonuc = {
        "alan_adi": alan,
        "dkim_var": False,
        "dkim_secici": None,
        "dmarc_var": False,
        "durum": "kayit_yok",
    }
    hata = False
    ust_uste_hata = 0

    for secici in DKIM_SECICILERI:
        cevaplar = txt_sorgula(f"{secici}._domainkey.{alan}")
        if cevaplar is None:
            hata = True
            ust_uste_hata += 1
            if ust_uste_hata >= 2:
                break
            continue
        ust_uste_hata = 0
        for cevap in cevaplar:
            kucuk = cevap.lower()
            if "v=dkim1" in kucuk and "p=" in kucuk:
                sonuc["dkim_var"] = True
                sonuc["dkim_secici"] = secici
                break
        if sonuc["dkim_var"]:
            break

    dmarc = txt_sorgula(f"_dmarc.{alan}")
    if dmarc is None:
        hata = True
    else:
        sonuc["dmarc_var"] = any("v=dmarc1" in c.lower() for c in dmarc)

    if sonuc["dkim_var"]:
        sonuc["durum"] = "dkim_bulundu"
    elif hata:
        sonuc["durum"] = "sorgulanamadi"
    elif sonuc["dmarc_var"]:
        sonuc["durum"] = "dkim_yok_dmarc_var"
    else:
        sonuc["durum"] = "kayit_yok"
    return sonuc


# Sends the links in the email for DKIM/DMARC checks and calculates the link risk score.
# Domains with a DKIM record receive no points.
# If DKIM is missing but DMARC exists: +5; if both are missing: +15; if it's a shortened URL: +10.
def link_dkim_analizi(metin):
    linkler = linkleri_cikar(metin)
    onbellek = {}

    for link in linkler:
        alan = link["alan_adi"]
        if alan in onbellek:
            continue
        if len(onbellek) >= LINK_LIMITI:
            onbellek[alan] = {
                "alan_adi": alan,
                "dkim_var": None,
                "dkim_secici": None,
                "dmarc_var": None,
                "durum": "limit_disi",
            }
            continue
        kayit = dkim_sorgula(alan)
        kayit["kisa_link"] = alan in KISA_LINK_ALANLARI
        onbellek[alan] = kayit

    puan = 0
    for kayit in onbellek.values():
        if kayit["durum"] in ("sorgulanamadi", "limit_disi"):
            continue
        if kayit.get("kisa_link"):
            puan += 10
        if kayit["dkim_var"]:
            continue
        if kayit["dmarc_var"]:
            puan += 5
        else:
            puan += 15
    puan = min(puan, LINK_PUAN_LIMITI)

    detaylar = []
    for link in linkler:
        kayit = dict(onbellek[link["alan_adi"]])
        kayit.pop("kisa_link", None)
        kayit["url"] = link["url"]
        detaylar.append(kayit)
    return puan, detaylar


# Reads the VirusTotal API key from an environment variable or a file.
# File: virustotal_api.txt located next to the application (first non-empty line).
def vt_anahtari():
    anahtar = (os.environ.get("VIRUSTOTAL_API_KEY") or os.environ.get("VT_API_KEY") or "").strip()
    if anahtar:
        return anahtar
    if VT_ANAHTAR_DOSYASI.exists():
        for satir in VT_ANAHTAR_DOSYASI.read_text(encoding="utf-8", errors="replace").splitlines():
            satir = satir.strip()
            if satir and not satir.startswith("#"):
                return satir
    return None


# Searches VirusTotal for a SHA-256 hash and calculates its score.
# Previous results for the same hash are retrieved from the cache.
def vt_hash_sorgula(sha256, anahtar, onbellek):
    if sha256 in onbellek:
        return onbellek[sha256]

    if not anahtar:
        sonuc = {
            "bulundu": None,
            "zararli": 0,
            "supheli": 0,
            "temiz": 0,
            "puan": 0,
            "durum": "anahtar_yok",
        }
        onbellek[sha256] = sonuc
        return sonuc

    sonuc = {
        "bulundu": None,
        "zararli": 0,
        "supheli": 0,
        "temiz": 0,
        "puan": 0,
        "durum": "hata",
    }
    cevap = None
    try:
        for deneme in range(2):
            cevap = requests.get(
                VT_URL.format(sha256),
                headers={"x-apikey": anahtar},
                timeout=15,
            )
            if cevap.status_code != 429:
                break
            if deneme == 0:
                time.sleep(20)

        if cevap is not None and cevap.status_code == 200:
            veri = cevap.json().get("data", {})
            istatistik = veri.get("attributes", {}).get("last_analysis_stats", {}) or {}
            zararli = int(istatistik.get("malicious", 0) or 0)
            supheli = int(istatistik.get("suspicious", 0) or 0)
            temiz = int(istatistik.get("harmless", 0) or 0)
            sonuc.update({
                "bulundu": True,
                "zararli": zararli,
                "supheli": supheli,
                "temiz": temiz,
                "durum": "bulundu",
            })
            if zararli >= 5:
                sonuc["puan"] = 60
            elif zararli >= 1:
                sonuc["puan"] = 40
            elif supheli >= 1:
                sonuc["puan"] = 20
            else:
                sonuc["puan"] = 0
        elif cevap is not None and cevap.status_code == 404:
            sonuc.update({"bulundu": False, "puan": 5, "durum": "bilinmiyor"})
        elif cevap is not None and cevap.status_code == 429:
            sonuc["durum"] = "limit_asildi"
        elif cevap is not None:
            sonuc["durum"] = f"http_{cevap.status_code}"
    except requests.RequestException:
        sonuc["durum"] = "baglanti_hatasi"
    except ValueError:
        sonuc["durum"] = "gecersiz_yanit"

    onbellek[sha256] = sonuc
    return sonuc


# Queries VirusTotal using the SHA-256 hashes of the email attachments.
def ek_virustotal_analizi(msg, anahtar, onbellek):
    sonuclar = []
    puan = 0
    for ek in msg.attachments:
        veri = ek.payload or b""
        if isinstance(veri, str):
            veri = veri.encode("utf-8", "replace")
        ozet = hashlib.sha256(veri).hexdigest()
        vt = vt_hash_sorgula(ozet, anahtar, onbellek)
        kayit = {
            "dosya": ek.filename or "(adsiz)",
            "boyut_bayt": len(veri),
            "sha256": ozet,
        }
        kayit.update(vt)
        sonuclar.append(kayit)
        puan += vt["puan"]
    return min(puan, VT_PUAN_LIMITI), sonuclar


# Extracts metadata from the email.
def metadata_cikar(msg):
    ekler = [f"{ek.filename} ({ek.content_type}, {ek.size} bayt)" for ek in msg.attachments]
    return {
        "uid": msg.uid,
        "konu": msg.subject,
        "gonderen": msg.from_,
        "alici": msg.to,
        "tarih": msg.date.isoformat() if msg.date else None,
        "boyut_bayt": msg.size,
        "okundu": "\\Seen" in msg.flags,
        "ek_sayisi": len(ekler),
        "ekler": ekler,
    }


# Finds the highest report number in the folder and returns the next number..
def rapor_numarasi():
    en_buyuk = 0
    yollar = list(KOK.glob("rapor_deneme_*.json")) + list(KOK.glob("rapor_threat_alert_*.json"))
    for yol in yollar:
        son = yol.stem.rsplit("_", 1)[-1]
        if son.isdigit():
            en_buyuk = max(en_buyuk, int(son))
    return en_buyuk + 1


# Generates the file paths for the two report files in the current run.
def rapor_yollari():
    no = rapor_numarasi()
    return KOK / f"rapor_deneme_{no}.json", KOK / f"rapor_threat_alert_{no}.json"


# Analyzes the latest 100 emails using the provided Gmail address and access token.
# Once completed, writes the report to rapor_deneme_<n>.json and returns the list.
def analiz_yap(mail, mailcode, ilerleme=None):
    global RAPOR, THREAT_RAPOR
    kelimeler = wordlist_oku(WORDLIST)
    if not kelimeler:
        raise RuntimeError("Wordlist bos. Analiz yapilamaz.")

    RAPOR, THREAT_RAPOR = rapor_yollari()

    vt_anahtar = vt_anahtari()
    vt_onbellek = {}
    rapor = []
    onayli = onayli_hesaplari_oku()

    with MailBox("imap.gmail.com").login(mail, mailcode, "INBOX") as mb:
        for msg in mb.fetch(limit=MESAJ_LIMITI, reverse=True, mark_seen=False):
            meta = metadata_cikar(msg)

            # Mail from allowed accounts is listed, but it is not scored and not moved.
            if hesap_onayli_mi(gonderen_adresi(msg), onayli):
                meta["onayli_hesap"] = True
                meta["kelime_puani"] = 0
                meta["dkim_puani"] = 0
                meta["virus_total_puani"] = 0
                meta["risk_puani"] = 0
                meta["risk_seviyesi"] = seviye_belirle(0)
                meta["eslesen_kelimeler"] = []
                meta["linkler"] = []
                meta["virus_total"] = []
                meta["tehdit_etiketi"] = False
                rapor.append(meta)
                if ilerleme:
                    ilerleme(len(rapor), meta)
                continue

            # The wordlist score is calculated from the subject and plain text body.
            kelime_puani, _, bulunanlar = risk_analizi(
                f"{msg.subject or ''}\n{msg.text or ''}", kelimeler
            )

            # Links are checked for DKIM/DMARC records, while attachments are scanned using VirusTotal.
            link_metni = f"{msg.text or ''}\n{msg.html or ''}"
            dkim_puani, link_detay = link_dkim_analizi(link_metni)
            vt_puani, vt_detay = ek_virustotal_analizi(msg, vt_anahtar, vt_onbellek)

            toplam = kelime_puani + dkim_puani + vt_puani
            meta["kelime_puani"] = kelime_puani
            meta["dkim_puani"] = dkim_puani
            meta["virus_total_puani"] = vt_puani
            meta["risk_puani"] = toplam
            meta["risk_seviyesi"] = seviye_belirle(toplam)
            meta["eslesen_kelimeler"] = bulunanlar
            meta["linkler"] = link_detay
            meta["virus_total"] = vt_detay
            meta["tehdit_etiketi"] = False
            rapor.append(meta)

            if ilerleme:
                ilerleme(len(rapor), meta)

        # Once the analysis is complete, move the highest-risk emails to the label and generate a separate report.
        en_riskli = tehdit_etiketle(rapor, mb)
        threat_raporu_yaz(en_riskli, THREAT_RAPOR)

    RAPOR.write_text(json.dumps(rapor, ensure_ascii=False, indent=2), encoding="utf-8")
    return rapor


# Moves the 10 emails with the highest risk scores (score > 0) to the "THREAT ALERT" label.
# Creates the label if it doesn't exist; otherwise, adds the emails to the existing label.
def tehdit_etiketle(rapor, mb):
    if not mb.folder.exists(TEHDIT_ETIKETI):
        mb.folder.create(TEHDIT_ETIKETI)
        print(f"'{TEHDIT_ETIKETI}' etiketi olusturuldu.")

    riskliler = [m for m in rapor if m["risk_puani"] > 0 and not m.get("onayli_hesap")]
    en_riskli = sorted(
        riskliler,
        key=lambda m: (m["risk_puani"], m["tarih"] or ""),
        reverse=True,
    )[:TEHDIT_SAYISI]

    for meta in en_riskli:
        mb.move(str(meta["uid"]), TEHDIT_ETIKETI)
        meta["tehdit_etiketi"] = True

    return en_riskli


#The risk score and details of each email moved to the "THREAT ALERT" label
# are saved to a separate file (rapor_threat_alert_$n.json).
def threat_raporu_yaz(tasinanlar, yol=None):
    kayitlar = []
    for meta in tasinanlar:
        kayitlar.append({
            "uid": meta["uid"],
            "konu": meta["konu"],
            "gonderen": meta["gonderen"],
            "tarih": meta["tarih"],
            "risk_puani": meta["risk_puani"],
            "risk_seviyesi": meta["risk_seviyesi"],
            "kelime_puani": meta.get("kelime_puani", meta["risk_puani"]),
            "dkim_puani": meta.get("dkim_puani", 0),
            "virus_total_puani": meta.get("virus_total_puani", 0),
            "eslesen_kelimeler": meta.get("eslesen_kelimeler", []),
            "linkler": meta.get("linkler", []),
            "virus_total": meta.get("virus_total", []),
        })

    rapor = {
        "etiket": TEHDIT_ETIKETI,
        "olusturma_tarihi": datetime.now().isoformat(timespec="seconds"),
        "tasinan_sayisi": len(kayitlar),
        "e-postalar": kayitlar,
    }
    if yol is None:
        yol = KOK / f"rapor_threat_alert_{rapor_numarasi()}.json"
    Path(yol).write_text(json.dumps(rapor, ensure_ascii=False, indent=2), encoding="utf-8")
    return rapor


def yazdir(sira, meta):
    print(f"Konu     : {meta['konu']}")
    print(f"Gönderen : {meta['gonderen']}")
    print(f"Tarih    : {meta['tarih']}")
    print(f"UID      : {meta['uid']} | Boyut: {meta['boyut_bayt']} bayt | Okundu: {meta['okundu']}")
    print(f"Ek       : {meta['ek_sayisi']} {meta['ekler'] if meta['ekler'] else ''}")
    print(f"Risk     : {meta['risk_puani']} / {meta['risk_seviyesi']}"
          f" (kelime {meta['kelime_puani']} + DKIM {meta['dkim_puani']} + VT {meta['virus_total_puani']})")
    if meta["eslesen_kelimeler"]:
        print(f"Kelimeler: {', '.join(meta['eslesen_kelimeler'])}")
    if meta["linkler"]:
        for link in meta["linkler"]:
            print(f"Link     : {link['alan_adi']} -> {link['durum']}")
    if meta["virus_total"]:
        for ek in meta["virus_total"]:
            print(f"VT       : {ek['dosya']} -> {ek['durum']} (zararli {ek['zararli']}, supheli {ek['supheli']})")
    print("-" * 60)


def main():
    mail = os.environ.get("MAILGUARD_EMAIL") or input("Gmail adresi: ").strip()
    mailcode = os.environ.get("MAILGUARD_APP_PASSWORD") or getpass("Uygulama şifresi: ")

    try:
        rapor = analiz_yap(mail, mailcode, yazdir)
    except RuntimeError as exc:
        print(exc)
        return

    tasinan = sum(1 for meta in rapor if meta["tehdit_etiketi"])
    print(f"\n{len(rapor)} e-posta analiz edildi.")
    print(f"{tasinan} e-posta '{TEHDIT_ETIKETI}' etiketine tasindi.")
    print("Rapor kaydedildi:", RAPOR)
    print("Tehdit raporu kaydedildi:", THREAT_RAPOR)
    if not vt_anahtari():
        print("Not: VirusTotal API anahtari yok. Anahtari MailGuard/virustotal_api.txt dosyasina koyun.")


if __name__ == "__main__":
    main()
