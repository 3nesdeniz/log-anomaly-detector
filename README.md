# 🛡️ Log Anomaly Detector

Apache/Nginx access log dosyalarını analiz ederek güvenlik tehditlerini tespit eden Python aracı.

## 🎯 Özellikler

- **5 Saldırı Türü Tespiti:**
  - SQL Injection (CRITICAL)
  - XSS - Cross-Site Scripting (HIGH)
  - Path Traversal (MEDIUM)
  - Command Injection (CRITICAL)
  - File Inclusion (HIGH)

- **Detaylı Raporlama:**
  - Tehdit istatistikleri
  - Saldırgan IP listesi
  - Severity (tehlike seviyesi)
  - Tarih/saat damgası

## 🚀 Kullanım

```bash
python log_analyzer.py <log_dosyasi>
```

**Örnek:**
```bash
python log_analyzer.py sample_logs/access.log
```

**Yardım:**
```bash
python log_analyzer.py --help
```

## 📊 Örnek Çıktı

```
3.Line: 192.168.1.100 - - [...] "GET /admin.php?id=1' OR '1'='1"  Attack: SQL Injection
7.Line: 172.16.0.55 - - [...] "GET /search.php?q=<script>alert(1)</script>"  Attack: XSS

Total Count: 16
Total Threat: 7
Threats by type:
  SQL Injection: 5
  XSS: 1
  Path Traversal: 1
```

## 📁 Proje Yapısı

```
log-anomaly-detector/
├── log_analyzer.py      # Ana script
├── patterns.py          # Saldırı pattern'leri
├── sample_logs/
│   └── access.log       # Test log dosyası
├── rapor.txt            # Analiz raporları
└── README.md
```

## 🔧 Gereksinimler

- Python 3.x
- Ek kütüphane gerekmez (sadece standart kütüphaneler)

## 📝 Rapor Dosyası

Her analiz sonucu `rapor.txt` dosyasına eklenir:

```
Analyzer Start: 2025-12-28 21:52:48
Total Count: 16
Total Threat: 7
Threats by type:
  SQL Injection: 5
  XSS: 1
Attacker IP:
  192.168.1.100: 1
  10.0.0.50: 1
```

## 🛠️ Teknolojiler

- **Regex (re)** - Pattern eşleştirme
- **File I/O** - Log okuma ve rapor yazma
- **CLI (sys)** - Komut satırı argümanları
- **urllib.parse** - URL decode

## ⚡ Performans İyileştirmeleri

Kod, AI desteği ile optimize edilmiştir:
- Regex pattern'leri önceden derlenir (10x daha hızlı)
- URL encoding bypass koruması

## 👨‍💻 Geliştirici

**Enes Deniz**  
SOC Analisti eğitim projesi olarak geliştirilmiştir.

---

**⚠️ Bu araç eğitim amaçlıdır. Gerçek sistemlerde kullanmadan önce test edin.**
