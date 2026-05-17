import requests
from rich.console import Console
from rich.table import Table

console = Console()

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "desc": "HSTS - HTTPS zorlaması",
        "risk": "YÜKSEK"
    },
    "Content-Security-Policy": {
        "desc": "XSS ve injection saldırılarını önler",
        "risk": "YÜKSEK"
    },
    "X-Frame-Options": {
        "desc": "Clickjacking koruması",
        "risk": "ORTA"
    },
    "X-Content-Type-Options": {
        "desc": "MIME sniffing koruması",
        "risk": "ORTA"
    },
    "Referrer-Policy": {
        "desc": "Referrer bilgisi sızıntısını önler",
        "risk": "DÜŞÜK"
    },
    "Permissions-Policy": {
        "desc": "Tarayıcı API erişim kontrolü",
        "risk": "DÜŞÜK"
    },
    "X-XSS-Protection": {
        "desc": "XSS filtresi (eski tarayıcılar)",
        "risk": "DÜŞÜK"
    },
    "Cross-Origin-Embedder-Policy": {
        "desc": "Cross-origin izolasyonu",
        "risk": "ORTA"
    },
    "Cross-Origin-Opener-Policy": {
        "desc": "Cross-origin pencere erişimi",
        "risk": "ORTA"
    },
}

DANGEROUS_HEADERS = {
    "Server": "Sunucu yazılımı ve versiyonu açıkta",
    "X-Powered-By": "Teknoloji bilgisi açıkta",
    "X-AspNet-Version": "ASP.NET versiyonu açıkta",
    "X-AspNetMvc-Version": "MVC versiyonu açıkta",
}

def check_headers(target):
    results = {
        "missing": [],
        "present": [],
        "dangerous": [],
        "cookie_issues": []
    }

    try:
        response = requests.get(
            target,
            headers={"User-Agent": "Mozilla/5.0 (compatible; WebSecScanner/1.0)"},
            timeout=10,
            verify=False,
            allow_redirects=True
        )
        resp_headers = response.headers

        # Güvenlik header tablosu
        table = Table(title="HTTP Güvenlik Header Analizi", border_style="cyan")
        table.add_column("Header", style="bold white", width=35)
        table.add_column("Durum", width=10)
        table.add_column("Risk", width=8)
        table.add_column("Açıklama", style="dim")

        for header, info in SECURITY_HEADERS.items():
            if header in resp_headers:
                table.add_row(
                    header,
                    "[green]✓ Var[/green]",
                    info["risk"],
                    info["desc"]
                )
                results["present"].append({"header": header, "value": resp_headers[header]})
            else:
                risk_color = {"YÜKSEK": "red", "ORTA": "yellow", "DÜŞÜK": "dim"}.get(info["risk"], "white")
                table.add_row(
                    header,
                    f"[{risk_color}]✗ Eksik[/{risk_color}]",
                    info["risk"],
                    info["desc"]
                )
                results["missing"].append({"header": header, "risk": info["risk"], "desc": info["desc"]})

        console.print(table)

        # Tehlikeli header tablosu
        danger_table = Table(title="Bilgi Sızdıran Headerlar", border_style="red")
        danger_table.add_column("Header", style="bold white")
        danger_table.add_column("Değer", style="yellow")
        danger_table.add_column("Risk", style="red")

        found_dangerous = False
        for header, risk_desc in DANGEROUS_HEADERS.items():
            if header in resp_headers:
                danger_table.add_row(header, resp_headers[header], risk_desc)
                results["dangerous"].append({"header": header, "value": resp_headers[header], "desc": risk_desc})
                found_dangerous = True

        if found_dangerous:
            console.print(danger_table)

        # Cookie analizi
        cookies = response.cookies
        if cookies:
            cookie_table = Table(title="Cookie Güvenlik Analizi", border_style="yellow")
            cookie_table.add_column("Cookie", style="bold white")
            cookie_table.add_column("Secure", width=10)
            cookie_table.add_column("HttpOnly", width=10)
            cookie_table.add_column("SameSite", width=10)

            for cookie in cookies:
                secure = "[green]✓[/green]" if cookie.secure else "[red]✗[/red]"
                httponly = "[green]✓[/green]" if cookie.has_nonstandard_attr("HttpOnly") else "[red]✗[/red]"
                samesite = cookie.get_nonstandard_attr("SameSite") or "[red]Yok[/red]"

                if not cookie.secure or not cookie.has_nonstandard_attr("HttpOnly"):
                    results["cookie_issues"].append(cookie.name)

                cookie_table.add_row(cookie.name[:40], secure, httponly, str(samesite))

            console.print(cookie_table)

    except Exception as e:
        console.print(f"[red]Header analiz hatası: {e}[/red]")

    return results
