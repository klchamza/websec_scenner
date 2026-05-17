import json
import os
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

def generate_report(target, results):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    domain = target.replace("https://", "").replace("http://", "").replace("/", "_")
    filename = f"websec_report_{domain}_{timestamp}.json"

    # Terminal özet
    console.print(Panel(
        f"[bold white]Hedef:[/bold white] {target}\n"
        f"[bold white]Tarih:[/bold white] {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"[bold white]Teknoloji:[/bold white] {len(results.get('technologies', {}))} adet tespit edildi\n"
        f"[bold white]Eksik Header:[/bold white] {len(results.get('headers', {}).get('missing', []))} adet\n"
        f"[bold white]Açık Dizin:[/bold white] {len(results.get('directories', []))} adet bulundu\n"
        f"[bold white]CVE Bulgusu:[/bold white] {sum(len(v) for v in results.get('cves', {}).values())} adet\n"
        f"[bold white]SSL Sorunu:[/bold white] {len(results.get('ssl', {}).get('issues', []))} adet",
        title="[bold cyan]📋 TARAMA ÖZETİ[/bold cyan]",
        border_style="cyan"
    ))

    # JSON rapor kaydet
    report_data = {
        "target": target,
        "timestamp": timestamp,
        "results": {k: v for k, v in results.items() if k != "screenshot"}
    }

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(report_data, f, ensure_ascii=False, indent=2, default=str)

    console.print(f"\n[bold green]✓ Rapor kaydedildi:[/bold green] {filename}")
