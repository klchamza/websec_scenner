import ssl
import socket
from datetime import datetime
from rich.console import Console
from rich.table import Table

console = Console()

def check_ssl(target):
    results = {
        "valid": False,
        "expiry": None,
        "days_left": None,
        "issuer": None,
        "subject": None,
        "protocol": None,
        "issues": []
    }

    if not target.startswith("https://"):
        console.print("[yellow]⚠ Site HTTPS kullanmıyor — SSL analizi atlanıyor.[/yellow]")
        results["issues"].append("HTTPS kullanılmıyor")
        return results

    try:
        hostname = target.replace("https://", "").replace("http://", "").split("/")[0]

        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()

        # Sertifika bilgileri
        not_after = cert.get("notAfter", "")
        expiry_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        days_left = (expiry_date - datetime.utcnow()).days

        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))

        results["valid"] = True
        results["expiry"] = expiry_date.strftime("%Y-%m-%d")
        results["days_left"] = days_left
        results["issuer"] = issuer.get("organizationName", "Bilinmiyor")
        results["subject"] = subject.get("commonName", "Bilinmiyor")
        results["protocol"] = protocol

        # Sorun tespiti
        if days_left < 30:
            results["issues"].append(f"Sertifika {days_left} gün içinde sona eriyor!")
        if days_left < 0:
            results["issues"].append("Sertifika süresi dolmuş!")
        if protocol in ["TLSv1", "TLSv1.1", "SSLv2", "SSLv3"]:
            results["issues"].append(f"Zayıf protokol: {protocol}")

        # Tablo
        table = Table(title="SSL/TLS Analizi", border_style="cyan")
        table.add_column("Özellik", style="bold white")
        table.add_column("Değer", style="yellow")
        table.add_column("Durum")

        table.add_row("Protokol", protocol,
            "[green]✓[/green]" if protocol == "TLSv1.3" else "[yellow]⚠[/yellow]")
        table.add_row("Sertifika Sahibi", results["subject"], "[green]✓[/green]")
        table.add_row("Sertifika Veren", results["issuer"], "[green]✓[/green]")
        table.add_row("Son Geçerlilik", results["expiry"],
            "[green]✓[/green]" if days_left > 30 else "[red]✗[/red]")
        table.add_row("Kalan Gün", str(days_left),
            "[green]✓[/green]" if days_left > 30 else "[red]✗ Acil![/red]")

        console.print(table)

        if results["issues"]:
            for issue in results["issues"]:
                console.print(f"[red]⚠ {issue}[/red]")

    except ssl.SSLCertVerificationError as e:
        results["issues"].append(f"Sertifika doğrulama hatası: {e}")
        console.print(f"[red]✗ Geçersiz sertifika: {e}[/red]")
    except Exception as e:
        results["issues"].append(str(e))
        console.print(f"[red]SSL analiz hatası: {e}[/red]")

    return results
