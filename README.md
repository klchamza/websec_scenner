# 🔐 WebSec Scanner

> Etik, izinli web güvenlik tarayıcısı — Grok AI destekli analiz | hamza hack team

## ⚠️ Yasal Uyarı
Bu araç **yalnızca izin aldığınız sistemlerde** kullanılabilir. İzinsiz kullanım Türkiye TCK 243-245 kapsamında suç teşkil eder.

---

## 🚀 Kurulum

```bash
git clone https://github.com/kullanici/websec-scanner
cd websec-scanner

pip install -r requirements.txt

cp .env.example .env
# .env dosyasını açıp Groq API key'inizi girin
```

## ▶️ Kullanım

```bash
python main.py
```

Ardından yasal sorumluluk onayı verip hedef URL'yi girin.

---

## 🔍 Özellikler

| Modül | Açıklama |
|-------|----------|
| **Teknoloji Tespiti** | CMS, framework, sunucu, JS kütüphaneleri |
| **Header Analizi** | CSP, HSTS, X-Frame-Options ve daha fazlası |
| **SSL/TLS Analizi** | Sertifika geçerliliği, protokol, süre |
| **Robots.txt Parser** | Gizli path'leri ve ilginç dizinleri tespit eder |
| **Dizin Tarayıcı** | 200+ yaygın path, çok-thread'li tarama |
| **CVE Lookup** | NVD veritabanı ile versiyon bazlı zafiyet tarama |
| **Grok AI Analiz** | Tüm bulgular için AI destekli güvenlik raporu |
| **Raporlama** | JSON rapor çıktısı |

---

## 🛠️ Teknik Stack

- **Python 3.8+**
- `requests` — HTTP istekleri
- `rich` — Terminal arayüzü
- `python-dotenv` — Güvenli API key yönetimi
- **Groq API** (llama-3.3-70b) — AI analiz
- **NVD API** — CVE veritabanı

---

## 📁 Proje Yapısı

```
websec-scanner/
├── main.py              # Giriş noktası
├── modules/
│   ├── tech_detect.py   # Teknoloji tespiti
│   ├── header_check.py  # Header analizi
│   ├── ssl_check.py     # SSL/TLS analizi
│   ├── robots_parser.py # Robots.txt analizi
│   ├── dir_scanner.py   # Dizin tarayıcı
│   ├── cve_lookup.py    # CVE sorgusu
│   ├── grok_analyst.py  # Grok AI entegrasyonu
│   └── reporter.py      # Rapor oluşturucu
├── requirements.txt
├── .env.example
└── README.md
```

---

## 📄 Lisans
MIT — Etik kullanım için.
