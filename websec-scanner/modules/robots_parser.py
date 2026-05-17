import requests
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

# Robots.txt'te gözükünce ilginç olabilecek path pattern'ları
INTERESTING_PATTERNS = [
    "admin", "login", "panel", "dashboard", "config", "backup",
    "api", "internal", "private", "secret", "dev", "test",
    "staging", "upload", "uploads", "files", "data", "db",
    "database", "logs", "log", "tmp", "temp", "cache", "install",
    "setup", "phpmyadmin", "wp-admin", "cpanel", "webmail",
    ".env", ".git", "swagger", "graphql"
]

def parse_robots(target):
    results = {
        "found": False,
        "disallowed": [],
        "allowed": [],
        "sitemaps": [],
        "interesting": []
    }

    try:
        url = f"{target}/robots.txt"
        response = requests.get(
            url,
            headers={"User-Agent": "Mozilla/5.0 (compatible; WebSecScanner/1.0)"},
            timeout=10,
            verify=False
        )

        if response.status_code != 200:
            console.print(f"[yellow]robots.txt bulunamadı (HTTP {response.status_code})[/yellow]")
            return results

        results["found"] = True
        lines = response.text.splitlines()

        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            if line.lower().startswith("disallow:"):
                path = line.split(":", 1)[1].strip()
                if path:
                    results["disallowed"].append(path)
                    # İlginç path kontrolü
                    for pattern in INTERESTING_PATTERNS:
                        if pattern.lower() in path.lower():
                            results["interesting"].append(path)
                            break

            elif line.lower().startswith("allow:"):
                path = line.split(":", 1)[1].strip()
                if path:
                    results["allowed"].append(path)

            elif line.lower().startswith("sitemap:"):
                sitemap = line.split(":", 1)[1].strip()
                results["sitemaps"].append(sitemap)

        # Ham içeriği göster
        console.print(Panel(
            response.text[:2000] + ("..." if len(response.text) > 2000 else ""),
            title="[bold]robots.txt İçeriği[/bold]",
            border_style="dim"
        ))

        # Disallowed tablosu
        if results["disallowed"]:
            table = Table(title="Disallow Edilen Pathler", border_style="cyan")
            table.add_column("Path", style="white")
            table.add_column("İlginç Mi?", width=12)

            for path in results["disallowed"]:
                is_interesting = path in results["interesting"]
                table.add_row(
                    path,
                    "[red]⚠ Evet[/red]" if is_interesting else "[dim]Hayır[/dim]"
                )
            console.print(table)

        # Sitemap
        if results["sitemaps"]:
            console.print("\n[bold cyan]Sitemap URL'leri:[/bold cyan]")
            for s in results["sitemaps"]:
                console.print(f"  [blue]→ {s}[/blue]")

        # İlginç pathler özeti
        if results["interesting"]:
            console.print(f"\n[bold yellow]⚠ {len(results['interesting'])} ilginç path tespit edildi:[/bold yellow]")
            for path in results["interesting"]:
                console.print(f"  [yellow]→ {target}{path}[/yellow]")

    except Exception as e:
        console.print(f"[red]robots.txt analiz hatası: {e}[/red]")

    return results
