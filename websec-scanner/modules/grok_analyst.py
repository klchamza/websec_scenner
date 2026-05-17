import requests
import os
import json
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown

console = Console()

GROK_API_URL = "https://api.groq.com/openai/v1/chat/completions"

def analyze_with_grok(target, scan_results):
    api_key = os.getenv("GROK_API_KEY")
    if not api_key:
        console.print("[yellow]⚠ GROK_API_KEY bulunamadı. .env dosyasına ekleyin.[/yellow]")
        return "API key eksik"

    # Tarama özetini hazırla
    summary = build_summary(target, scan_results)

    prompt = f"""Sen bir uzman siber güvenlik analistsin. Aşağıda bir web sitesinin otomatik güvenlik tarama sonuçları var.

Hedef: {target}

TARAMA SONUÇLARI:
{summary}

Lütfen şunları yap:

1. **GENEL GÜVENLİK SKORU** (0-100 arası, 100 en iyi)
2. **KRİTİK BULGULAR** - En tehlikeli 3 bulguyu açıkla
3. **TEKNOLOJİ ANALİZİ** - Tespit edilen teknolojilerin güvenlik durumu
4. **ACİL ÖNERİLER** - Hemen yapılması gerekenler (öncelik sırasıyla)
5. **ÖZET** - 2-3 cümleyle genel değerlendirme

Türkçe yanıt ver. Teknik ama anlaşılır ol. Markdown kullan."""

    try:
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }

        payload = {
            "model": "llama-3.3-70b-versatile",
            "messages": [
                {
                    "role": "system",
                    "content": "Sen deneyimli bir penetrasyon testi uzmanı ve güvenlik analistisin. Bulgular hakkında detaylı, actionable analiz yapıyorsun."
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            "temperature": 0.3,
            "max_tokens": 2000
        }

        console.print("[dim]Grok AI analiz yapıyor...[/dim]")
        response = requests.post(GROK_API_URL, headers=headers, json=payload, timeout=30)

        if response.status_code == 200:
            data = response.json()
            analysis = data["choices"][0]["message"]["content"]

            console.print(Panel(
                Markdown(analysis),
                title="[bold cyan]🤖 Grok AI Güvenlik Analizi[/bold cyan]",
                border_style="cyan"
            ))
            return analysis
        else:
            error = response.json()
            console.print(f"[red]Grok API hatası: {response.status_code} - {error}[/red]")
            return f"API hatası: {response.status_code}"

    except Exception as e:
        console.print(f"[red]Grok analiz hatası: {e}[/red]")
        return str(e)


def analyze_directory(target, path, status_code, size):
    """Tek bir dizini Grok ile analiz et"""
    api_key = os.getenv("GROK_API_KEY")
    if not api_key:
        return None

    prompt = f"""Bir web sitesinde şu path bulundu:

Site: {target}
Path: {path}
HTTP Status: {status_code}
Boyut: {size} byte

Bu path'in güvenlik açısından ne anlama geldiğini 1-2 cümleyle açıkla.
Risk seviyesi: KRİTİK / YÜKSEK / ORTA / DÜŞÜK
Türkçe, kısa yanıt ver."""

    try:
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
        payload = {
            "model": "llama-3.3-70b-versatile",
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
            "max_tokens": 150
        }
        response = requests.post(GROK_API_URL, headers=headers, json=payload, timeout=15)
        if response.status_code == 200:
            return response.json()["choices"][0]["message"]["content"]
    except:
        pass
    return None


def build_summary(target, results):
    lines = []

    # Teknolojiler
    techs = results.get("technologies", {})
    if techs:
        lines.append("TESPIT EDILEN TEKNOLOJILER:")
        for t, v in techs.items():
            lines.append(f"  - {t}: {v}")

    # Eksik headerlar
    headers = results.get("headers", {})
    missing = headers.get("missing", [])
    dangerous = headers.get("dangerous", [])
    if missing:
        lines.append(f"\nEKSIK GUVENLIK HEADERLARI ({len(missing)} adet):")
        for h in missing:
            lines.append(f"  - {h['header']} [{h['risk']}]")
    if dangerous:
        lines.append(f"\nBILGI SIZDIRAN HEADERLAR:")
        for h in dangerous:
            lines.append(f"  - {h['header']}: {h['value']}")

    # SSL
    ssl = results.get("ssl", {})
    if ssl.get("issues"):
        lines.append(f"\nSSL SORUNLARI:")
        for issue in ssl["issues"]:
            lines.append(f"  - {issue}")
    elif ssl.get("valid"):
        lines.append(f"\nSSL: Geçerli ({ssl.get('days_left')} gün kaldı, protokol: {ssl.get('protocol')})")

    # Robots.txt
    robots = results.get("robots", {})
    interesting = robots.get("interesting", [])
    if interesting:
        lines.append(f"\nROBOTS.TXT ILG!NC PATHLER ({len(interesting)} adet):")
        for p in interesting[:10]:
            lines.append(f"  - {p}")

    # Dizinler
    dirs = results.get("directories", [])
    if dirs:
        lines.append(f"\nBULUNAN DIZINLER ({len(dirs)} adet):")
        for d in dirs[:20]:
            lines.append(f"  - {d['path']} [HTTP {d['status']}]")

    # CVE
    cves = results.get("cves", {})
    if cves:
        lines.append(f"\nCVE BULGULARI:")
        for tech, vuln_list in cves.items():
            for v in vuln_list[:3]:
                lines.append(f"  - [{tech}] {v['cve_id']} CVSS:{v['score']} {v['severity']}")

    return "\n".join(lines)
