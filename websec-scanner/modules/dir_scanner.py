# ╔══════════════════════════════════════════════════════════╗
# ║           WebSec Scanner - Etik Web Güvenlik Tarayıcısı  ║
# ║         Developed by: Hamza Hack Team                    ║
# ║         Version: 1.0.0                                   ║
# ║         All rights reserved © Hamza Hack Team            ║
# ║         Instagram : klc.hamzaa                           ║
# ║         GitHub    : https://github.com/klchamza          ║
# ║         LinkedIn  : linkedin.com/in/muhammed-hamza-kılıç ║
# ╚══════════════════════════════════════════════════════════╝

import requests
import threading
import urllib3
from queue import Queue, Empty
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

console = Console()

WORDLIST = [
    # Admin & Panel
    "admin", "admin/", "administrator", "admin/login", "admin/index",
    "panel", "cpanel", "webpanel", "controlpanel", "dashboard",
    "wp-admin", "wp-login.php", "wp-config.php",
    "phpmyadmin", "pma", "myadmin",
    "adminer.php", "adminer",

    # Login sayfaları
    "login", "login.php", "login.html", "signin", "sign-in",
    "auth", "authenticate", "user/login", "account/login",
    "members/login", "portal",

    # API
    "api", "api/v1", "api/v2", "api/v3",
    "api/users", "api/admin", "api/login",
    "swagger", "swagger-ui", "swagger-ui.html",
    "api-docs", "graphql", "graphiql",

    # Config & Backup
    ".env", ".env.local", ".env.production", ".env.backup",
    "config.php", "config.yml", "config.yaml", "config.json",
    "configuration.php", "settings.php", "settings.py",
    "database.yml", "db.php", "db.sql",
    "backup", "backup.zip", "backup.tar.gz", "backup.sql",
    "site.zip", "www.zip", "web.zip", "db_backup.sql",

    # Git & Dev
    ".git", ".git/HEAD", ".git/config",
    ".gitignore", ".htaccess", ".htpasswd",
    "Dockerfile", "docker-compose.yml",
    "package.json", "composer.json", "requirements.txt",
    ".DS_Store", "thumbs.db",

    # Upload & Files
    "upload", "uploads", "files", "file",
    "media", "images", "img", "static",
    "assets", "content", "documents", "docs",

    # Logs
    "logs", "log", "error.log", "access.log",
    "debug.log", "app.log", "error_log",
    "logs/error.log", "logs/access.log",

    # Info & Status
    "info.php", "phpinfo.php", "test.php", "info",
    "server-status", "server-info",
    "status", "health", "ping", "version",
    "robots.txt", "sitemap.xml", "security.txt", ".well-known/security.txt",
    "crossdomain.xml", "humans.txt",

    # Install & Setup
    "install", "install.php", "setup", "setup.php",
    "installer", "wizard", "migrate",

    # User & Member
    "user", "users", "profile", "account",
    "register", "signup", "sign-up",
    "forgot-password", "reset-password",

    # Dev & Test
    "dev", "development", "staging", "test", "testing",
    "demo", "beta", "old", "new", "temp", "tmp",

    # CMS spesifik
    "wp-content/uploads", "wp-content/plugins",
    "joomla", "drupal", "magento",
    "administrator/index.php",

    # Diğer
    "search", "contact", "about", "help", "faq",
    "sitemap", "feed", "rss", "atom",
    "cron", "cron.php", "task", "scheduler",
    "redirect", "proxy", "cache",
    ".svn", ".svn/entries",
    "web.config", "app.config",
    "readme.txt", "README.md", "CHANGELOG.md", "LICENSE",
    "xmlrpc.php",
]

def check_url(session, target, path, found, lock):
    url = f"{target}/{path.lstrip('/')}"
    try:
        response = session.get(url, timeout=5, verify=False, allow_redirects=False)
        status = response.status_code
        if status in [200, 301, 302, 403, 401]:
            with lock:
                found.append({
                    "url": url,
                    "path": path,
                    "status": status,
                    "size": len(response.content)
                })
    except Exception:
        pass

def scan_directories(target, threads=15):
    found = []
    queue = Queue()
    lock = threading.Lock()

    for word in WORDLIST:
        queue.put(word)

    total = len(WORDLIST)

    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; WebSecScanner/1.0)"})

    def worker():
        while True:
            try:
                path = queue.get_nowait()
            except Empty:
                break
            check_url(session, target, path, found, lock)
            queue.task_done()

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]Dizinler taranıyor...[/bold cyan]"),
        BarColumn(bar_width=40),
        TaskProgressColumn(),
        TextColumn("[dim]{task.completed}/{task.total}[/dim]"),
        console=console,
        transient=True
    ) as progress:
        task = progress.add_task("", total=total)

        thread_list = []
        for _ in range(threads):
            t = threading.Thread(target=worker, daemon=True)
            t.start()
            thread_list.append(t)

        while any(t.is_alive() for t in thread_list):
            progress.update(task, completed=total - queue.qsize())
            import time; time.sleep(0.05)

        for t in thread_list:
            t.join()

        progress.update(task, completed=total)

    # Sonuçları göster
    if found:
        status_colors = {
            200: ("green", "ACİL"),
            301: ("blue", "DÜŞÜK"),
            302: ("blue", "DÜŞÜK"),
            403: ("yellow", "ORTA"),
            401: ("yellow", "ORTA"),
        }

        table = Table(title=f"Bulunan Dizin/Dosyalar ({len(found)} adet)", border_style="cyan")
        table.add_column("URL", style="white")
        table.add_column("Status", width=8)
        table.add_column("Boyut", width=10)
        table.add_column("Risk", width=8)

        for item in sorted(found, key=lambda x: x["status"]):
            color, risk = status_colors.get(item["status"], ("white", "-"))
            table.add_row(
                item["url"],
                f"[{color}]{item['status']}[/{color}]",
                f"{item['size']:,} B",
                f"[{color}]{risk}[/{color}]"
            )

        console.print(table)
    else:
        console.print("[green]✓ Gizli dizin/dosya bulunamadı.[/green]")

    return found
