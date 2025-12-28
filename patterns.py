"""
Attack Pattern Definitions for Log Anomaly Detector
Contains regex patterns for detecting common web attacks
"""

# 1. SQL Injection Patterns
# SQL Injection: Veritabanına kötü amaçlı SQL sorguları gönderme
sql_injection_patterns = [
    r"(\%27)|(\')|(\-\-)|(\%23)|(#)",  # SQL özel karakterleri
    r"((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))",  # Injection denemesi
    r"\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))",  # 'OR pattern
    r"((\%27)|(\'))union",  # UNION keyword (URL encoded)
    r"UNION.*SELECT",  # UNION SELECT saldırısı
    r"SELECT.*FROM",  # SELECT FROM sorgusu
    r"INSERT.*INTO",  # INSERT INTO sorgusu
    r"DELETE.*FROM",  # DELETE FROM sorgusu
    r"DROP.*TABLE",  # DROP TABLE sorgusu
    r"DROP.*DATABASE",  # DROP DATABASE
    r"UPDATE.*SET",  # UPDATE SET sorgusu
    r"'\s*OR\s*'1'\s*=\s*'1",  # Klasik '1'='1' bypass
    r"'\s*OR\s*1\s*=\s*1",  # 1=1 bypass varyasyonu
    r"--",  # SQL yorum satırı
    r";\s*DROP",  # Noktalı virgülle komut zinciri
    r"exec(\s|\+)+(s|x)p\w+",  # Stored procedure çalıştırma
    r"CONCAT\s*\(",  # CONCAT fonksiyonu
    r"CHAR\s*\(",  # CHAR fonksiyonu
    r"0x[0-9a-fA-F]+",  # Hexadecimal encoding
]

# 2. Cross-Site Scripting (XSS) Patterns
# XSS: Kötü amaçlı JavaScript enjeksiyonu
xss_patterns = [
    r"<script[^>]*>.*?</script>",  # Script tag
    r"<script[^>]*>",  # Script tag açılışı
    r"</script>",  # Script tag kapanışı
    r"javascript:",  # JavaScript protokolü
    r"on\w+\s*=",  # Event handler (onclick, onerror, onload vb.)
    r"<iframe",  # iframe enjeksiyonu
    r"<img[^>]+src",  # img src saldırısı
    r"<img[^>]+onerror",  # img onerror XSS
    r"alert\s*\(",  # alert() fonksiyonu
    r"confirm\s*\(",  # confirm() fonksiyonu
    r"prompt\s*\(",  # prompt() fonksiyonu
    r"document\.cookie",  # Cookie çalma denemesi
    r"document\.write",  # DOM manipülasyonu
    r"eval\s*\(",  # eval() kullanımı
    r"<svg",  # SVG tabanlı XSS
    r"onerror\s*=",  # onerror event handler
    r"onload\s*=",  # onload event handler
    r"onclick\s*=",  # onclick event handler
    r"<embed",  # embed tag
    r"<object",  # object tag
    r"<link",  # link tag injection
    r"<style",  # style tag injection
]

# 3. Path Traversal (Directory Traversal) Patterns
# Path Traversal: Yetkisiz dosya/dizin erişimi
path_traversal_patterns = [
    r"\.\./",  # Klasik ../ kullanımı
    r"\.\.\%2f",  # URL encoded ../
    r"\.\.\%2F",  # URL encoded ../ (büyük)
    r"%2e%2e/",  # Fully encoded ../
    r"%2e%2e%2f",  # Fully encoded ../
    r"\.\.\\",  # Windows path traversal
    r"\.\.%5c",  # Windows \ URL encoded
    r"etc/passwd",  # Linux sistem dosyası
    r"etc/shadow",  # Linux şifre dosyası
    r"/etc/hosts",  # Linux hosts dosyası
    r"windows/system32",  # Windows sistem dizini
    r"boot\.ini",  # Windows boot dosyası
    r"win\.ini",  # Windows ini dosyası
    r"/var/log",  # Log dosyalarına erişim
    r"/proc/self",  # Linux process bilgisi
    r"\.\.;",  # IIS path traversal
]

# 4. Command Injection Patterns
# Command Injection: Sunucuda sistem komutu çalıştırma
command_injection_patterns = [
    r";\s*ls\s",  # Linux list directory
    r";\s*dir\s",  # Windows directory listing
    r";\s*cat\s",  # Linux cat komutu
    r";\s*type\s",  # Windows type komutu
    r";\s*wget\s",  # wget download
    r";\s*curl\s",  # curl download
    r";\s*nc\s",  # netcat backdoor
    r";\s*bash\s",  # bash shell
    r";\s*sh\s",  # sh shell
    r"\|\s*ls\s",  # pipe ile ls
    r"\|\s*cat\s",  # pipe ile cat
    r"`[^`]+`",  # backtick command execution
    r"\$\([^)]+\)",  # $() command substitution
    r"&&",  # command chaining (AND)
    r"\|\|",  # command chaining (OR)
    r";\s*rm\s",  # remove komutu
    r";\s*del\s",  # Windows delete
    r";\s*chmod\s",  # chmod komutu
    r";\s*chown\s",  # chown komutu
    r";\s*kill\s",  # kill process
    r";\s*pkill\s",  # pkill process
    r";\s*id\s",  # user id komutu
    r";\s*whoami\s",  # whoami komutu
    r";\s*uname\s",  # sistem bilgisi
    r"/bin/(ba)?sh",  # shell çalıştırma
]

# 5. Local/Remote File Inclusion (LFI/RFI) Patterns
# LFI/RFI: Yerel veya uzak dosya dahil etme
file_inclusion_patterns = [
    r"(include|require)(_once)?\s*\(",  # PHP include/require
    r"file://",  # file protokolü
    r"php://filter",  # PHP filter wrapper
    r"php://input",  # PHP input stream
    r"php://output",  # PHP output stream
    r"data://",  # data URL scheme
    r"expect://",  # expect wrapper
    r"zip://",  # zip wrapper
    r"phar://",  # phar wrapper
    r"glob://",  # glob wrapper
    r"http://.*\.txt",  # RFI - txt dosyası
    r"http://.*\.php",  # RFI - php dosyası
    r"https://.*\.txt",  # RFI - https txt
    r"ftp://",  # FTP protokolü
    r"\.\./.*\.php",  # LFI PHP dosyası
    r"\.\./.*\.txt",  # LFI text dosyası
    r"\.\..*\.log",  # Log dosyası okuma
]
#Get all patterns with artificial intelligence

ATTACK_PATTERNS = {
    "SQL Injection": sql_injection_patterns,
    "XSS": xss_patterns,
    "Path Traversal": path_traversal_patterns,
    "Command Injection": command_injection_patterns,
    "File Inclusion": file_inclusion_patterns,
}

ATTACK_DESCRIPTIONS = {
    "SQL Injection": "Database injection",
    "XSS": "Cross-site scripting",
    "Path Traversal": "Path traversal",
    "Command Injection": "Command injection",
    "File Inclusion": "File inclusion",
}

# Severity levels
SEVERITY_LEVELS = {
    "SQL Injection": "CRITICAL",
    "XSS": "HIGH",
    "Path Traversal": "MEDIUM",
    "Command Injection": "CRITICAL",
    "File Inclusion": "HIGH",
}
