import requests
from rich.console import Console
from rich.table import Table

console = Console()

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

TECH_KEYWORDS = {
    "WordPress": "wordpress",
    "Joomla": "joomla",
    "Drupal": "drupal",
    "Laravel": "laravel",
    "Django": "django",
    "Apache": "apache http server",
    "Nginx": "nginx",
    "PHP": "php",
    "jQuery": "jquery",
    "Bootstrap": "bootstrap",
    "ASP.NET": "asp.net",
}

def lookup_cves(technologies):
    results = {}

    if not technologies:
        console.print("[yellow]Teknoloji tespit edilemediğinden CVE taraması atlanıyor.[/yellow]")
        return results

    table = Table(title="CVE Güvenlik Açıkları", border_style="red")
    table.add_column("Teknoloji", style="bold white", width=15)
    table.add_column("CVE ID", style="cyan", width=18)
    table.add_column("CVSS", width=6)
    table.add_column("Şiddet", width=10)
    table.add_column("Açıklama", style="dim")

    found_any = False

    for tech in technologies:
        keyword = TECH_KEYWORDS.get(tech)
        if not keyword:
            continue

        try:
            params = {
                "keywordSearch": keyword,
                "resultsPerPage": 5,
                "startIndex": 0
            }
            response = requests.get(NVD_API, params=params, timeout=15)

            if response.status_code != 200:
                continue

            data = response.json()
            vulns = data.get("vulnerabilities", [])

            if not vulns:
                continue

            results[tech] = []

            for vuln in vulns:
                cve = vuln.get("cve", {})
                cve_id = cve.get("id", "N/A")
                descriptions = cve.get("descriptions", [])
                desc = next((d["value"] for d in descriptions if d["lang"] == "en"), "Açıklama yok")
                desc_short = desc[:80] + "..." if len(desc) > 80 else desc

                # CVSS skoru
                metrics = cve.get("metrics", {})
                cvss_score = "N/A"
                severity = "N/A"

                for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                    metric_list = metrics.get(version, [])
                    if metric_list:
                        cvss_data = metric_list[0].get("cvssData", {})
                        cvss_score = str(cvss_data.get("baseScore", "N/A"))
                        severity = metric_list[0].get("baseSeverity", cvss_data.get("baseSeverity", "N/A"))
                        break

                # Renk
                severity_color = {
                    "CRITICAL": "bold red",
                    "HIGH": "red",
                    "MEDIUM": "yellow",
                    "LOW": "green",
                }.get(severity.upper(), "white")

                table.add_row(
                    tech,
                    cve_id,
                    cvss_score,
                    f"[{severity_color}]{severity}[/{severity_color}]",
                    desc_short
                )

                results[tech].append({
                    "cve_id": cve_id,
                    "score": cvss_score,
                    "severity": severity,
                    "description": desc
                })
                found_any = True

        except Exception as e:
            console.print(f"[red]{tech} CVE sorgusu hatası: {e}[/red]")

    if found_any:
        console.print(table)
    else:
        console.print("[green]✓ Tespit edilen teknolojiler için kritik CVE bulunamadı.[/green]")

    return results
