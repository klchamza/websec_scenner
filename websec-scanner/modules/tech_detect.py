import requests
from rich.console import Console
from rich.table import Table
import re

console = Console()

TECH_SIGNATURES = {
    "WordPress": {
        "headers": [],
        "body": [r"wp-content", r"wp-includes", r"WordPress"],
        "meta": [r'name="generator" content="WordPress ([0-9.]+)"'],
    },
    "Joomla": {
        "headers": [],
        "body": [r"/media/jui/", r"Joomla"],
        "meta": [r'name="generator" content="Joomla! ([0-9.]+)"'],
    },
    "Drupal": {
        "headers": ["X-Generator"],
        "body": [r"Drupal", r"/sites/default/files/"],
        "meta": [r'name="Generator" content="Drupal ([0-9.]+)"'],
    },
    "Laravel": {
        "headers": [],
        "body": [r"laravel_session", r"Laravel"],
        "meta": [],
    },
    "Django": {
        "headers": [],
        "body": [r"csrfmiddlewaretoken", r"Django"],
        "meta": [],
    },
    "React": {
        "headers": [],
        "body": [r"react\.production\.min\.js", r"__REACT"],
        "meta": [],
    },
    "Vue.js": {
        "headers": [],
        "body": [r"vue\.min\.js", r"__vue__"],
        "meta": [],
    },
    "jQuery": {
        "headers": [],
        "body": [r"jquery[.-]([0-9.]+)(\.min)?\.js"],
        "meta": [],
    },
    "Bootstrap": {
        "headers": [],
        "body": [r"bootstrap[.-]([0-9.]+)(\.min)?\.css"],
        "meta": [],
    },
    "PHP": {
        "headers": ["X-Powered-By"],
        "body": [],
        "meta": [],
    },
    "ASP.NET": {
        "headers": ["X-AspNet-Version", "X-Powered-By"],
        "body": [r"__VIEWSTATE", r"asp\.net"],
        "meta": [],
    },
    "Nginx": {
        "headers": ["Server"],
        "body": [],
        "meta": [],
    },
    "Apache": {
        "headers": ["Server"],
        "body": [],
        "meta": [],
    },
}

def detect_technologies(target):
    detected = {}
    try:
        headers_req = {
            "User-Agent": "Mozilla/5.0 (compatible; WebSecScanner/1.0)"
        }
        response = requests.get(target, headers=headers_req, timeout=10, verify=False)
        body = response.text
        resp_headers = response.headers

        for tech, sigs in TECH_SIGNATURES.items():
            version = None

            # Header kontrolü
            for h in sigs["headers"]:
                val = resp_headers.get(h, "")
                if tech.lower() in val.lower() or (h == "Server" and tech.lower() in val.lower()):
                    version = val
                    detected[tech] = version
                    break
                elif h == "X-Powered-By" and val:
                    detected[tech] = val

            # Body kontrolü
            for pattern in sigs["body"]:
                match = re.search(pattern, body, re.IGNORECASE)
                if match:
                    detected[tech] = detected.get(tech, "Tespit edildi")
                    break

            # Meta tag'den versiyon çek
            for pattern in sigs["meta"]:
                match = re.search(pattern, body, re.IGNORECASE)
                if match and match.lastindex:
                    detected[tech] = match.group(1)
                    break

        # Sonuçları göster
        table = Table(title="Tespit Edilen Teknolojiler", border_style="cyan")
        table.add_column("Teknoloji", style="bold white")
        table.add_column("Versiyon / Bilgi", style="yellow")

        if detected:
            for tech, ver in detected.items():
                table.add_row(tech, str(ver) if ver else "Versiyon bilinmiyor")
        else:
            table.add_row("Tespit edilemedi", "-")

        console.print(table)

    except Exception as e:
        console.print(f"[red]Teknoloji tespiti hatası: {e}[/red]")

    return detected
