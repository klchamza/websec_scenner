#!/usr/bin/env python3
"""
WebSec Scanner - Etik Web Güvenlik Tarayıcısı
Yalnızca izin verilen sitelerde kullanın.
"""

import sys
import os
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich import print as rprint

load_dotenv()

console = Console()

def show_banner():
    banner = Text()
    banner.append("██╗    ██╗███████╗██████╗ ███████╗███████╗ ██████╗\n", style="bold cyan")
    banner.append("██║    ██║██╔════╝██╔══██╗██╔════╝██╔════╝██╔════╝\n", style="bold cyan")
    banner.append("██║ █╗ ██║█████╗  ██████╔╝███████╗█████╗  ██║\n", style="bold cyan")
    banner.append("██║███╗██║██╔══╝  ██╔══██╗╚════██║██╔══╝  ██║\n", style="bold cyan")
    banner.append("╚███╔███╔╝███████╗██████╔╝███████║███████╗╚██████╗\n", style="bold cyan")
    banner.append(" ╚══╝╚══╝ ╚══════╝╚═════╝ ╚══════╝╚══════╝ ╚═════╝\n", style="bold cyan")
    banner.append("          SCANNER  v1.0  |  Etik Güvenlik Tarayıcısı", style="dim white")
    console.print(Panel(banner, border_style="cyan"))

def disclaimer():
    console.print(Panel(
        "[bold yellow]⚠️  YASAL UYARI[/bold yellow]\n\n"
        "Bu araç yalnızca [bold]izin aldığınız sistemlerde[/bold] kullanılabilir.\n"
        "İzinsiz kullanım [bold red]Türkiye TCK 243-245[/bold red] kapsamında suç teşkil eder.\n\n"
        "Devam ederek tarama yapacağınız site üzerinde [bold]tam yetkiye[/bold] sahip\n"
        "olduğunuzu veya yazılı izin aldığınızı kabul etmiş sayılırsınız.\n"
        "Tüm yasal sorumluluk kullanıcıya aittir.",
        border_style="yellow",
        title="[bold yellow]Sorumluluk Reddi[/bold yellow]"
    ))
    
    confirm = console.input("\n[bold]Yukarıdaki koşulları okudum ve kabul ediyorum (evet/hayır): [/bold]").strip().lower()
    if confirm not in ["evet", "e", "yes", "y"]:
        console.print("[red]Tarama iptal edildi.[/red]")
        sys.exit(0)

def get_target():
    console.print("\n[bold cyan]Hedef URL[/bold cyan] (örn: https://example.com): ", end="")
    url = input().strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url.rstrip("/")

def main():
    show_banner()
    disclaimer()
    target = get_target()

    console.print(f"\n[bold green]✓ Hedef:[/bold green] {target}")
    console.print("[bold green]✓ Tarama başlatılıyor...[/bold green]\n")

    from modules.tech_detect import detect_technologies
    from modules.header_check import check_headers
    from modules.ssl_check import check_ssl
    from modules.robots_parser import parse_robots
    from modules.dir_scanner import scan_directories
    from modules.cve_lookup import lookup_cves
    from modules.grok_analyst import analyze_with_grok
    from modules.reporter import generate_report

    results = {}

    console.rule("[bold cyan]1/7 Teknoloji Tespiti[/bold cyan]")
    results["technologies"] = detect_technologies(target)

    console.rule("[bold cyan]2/7 HTTP Header Analizi[/bold cyan]")
    results["headers"] = check_headers(target)

    console.rule("[bold cyan]3/7 SSL/TLS Analizi[/bold cyan]")
    results["ssl"] = check_ssl(target)

    console.rule("[bold cyan]4/7 Robots.txt Analizi[/bold cyan]")
    results["robots"] = parse_robots(target)

    console.rule("[bold cyan]5/7 Dizin Taraması[/bold cyan]")
    results["directories"] = scan_directories(target)

    console.rule("[bold cyan]6/7 CVE Taraması[/bold cyan]")
    results["cves"] = lookup_cves(results["technologies"])

    console.rule("[bold cyan]7/7 Grok AI Analizi[/bold cyan]")
    results["ai_analysis"] = analyze_with_grok(target, results)

    console.rule("[bold cyan]RAPOR[/bold cyan]")
    generate_report(target, results)

if __name__ == "__main__":
    main()
