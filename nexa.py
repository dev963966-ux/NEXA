#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import socket
import threading
import httpx
import urllib3
import asyncio
import ipaddress
import signal
import ssl
import subprocess
import json
import hashlib
import random
import string
from queue import Queue
from datetime import datetime, timezone
from collections import defaultdict

# Rich imports for beautiful console output
from rich.console import Console
from rich.progress import Progress, BarColumn, TimeRemainingColumn, TextColumn, MofNCompleteColumn
from rich.panel import Panel
from rich.prompt import IntPrompt, Prompt
from rich.table import Table
from rich.syntax import Syntax
from rich.tree import Tree

# Disable SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Initialize console
console = Console()
shutdown = False

# Generate unique fingerprint for the tool
TOOL_FINGERPRINT = hashlib.md5(f"nexa_v3_{datetime.now().timestamp()}".encode()).hexdigest()[:8]
SESSION_ID = ''.join(random.choices(string.ascii_uppercase + string.digits, k=12))

# ================= SIGNAL =================
def handle_exit(sig, frame):
    global shutdown
    shutdown = True
    console.print("\n[red]🛑 Stopping Nexa scan...[/red]")

signal.signal(signal.SIGINT, handle_exit)

# ================= UI =================
def clear():
    os.system("cls" if os.name == "nt" else "clear")

def banner():
    console.print("""
[bold cyan]
    ███╗   ██╗███████╗██╗  ██╗ █████╗ 
    ████╗  ██║██╔════╝╚██╗██╔╝██╔══██╗
    ██╔██╗ ██║█████╗   ╚███╔╝ ███████║
    ██║╚██╗██║██╔══╝   ██╔██╗ ██╔══██║
    ██║ ╚████║███████╗██╔╝ ██╗██║  ██║
    ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝
[/bold cyan]
[bold white]                         NEXA Multi-Scanner v4.0[/bold white]
[dim]                           Session: {}[/dim]
""".format(SESSION_ID))

def main_menu():
    console.print(Panel.fit(
        "⚡ NEXA Multi-Scanner\n[dim]Option 1: Web Port Scanner | Option 2: Advanced Network Scanner | Option 3: CDN Detector | Option 4: Subdomain Enumerator | Option 5: Analytics[/dim]",
        style="bold cyan",
        title="v4.0"
    ))
    
    console.print("\n[bold magenta]╔══════════════════════════════════╗[/bold magenta]")
    console.print("[bold magenta]║        NEXA OPTIONS              ║[/bold magenta]")
    console.print("[bold magenta]╠══════════════════════════════════╣[/bold magenta]")
    console.print("[bold magenta]║  [1] Subdomain Scanner           ║[/bold magenta]")
    console.print("[bold magenta]║  [2] Advanced Network Scanner    ║[/bold magenta]")
    console.print("[bold magenta]║  [3] CDN Detector                ║[/bold magenta]")
    console.print("[bold magenta]║  [4] Subdomain Enumerator        ║[/bold magenta]")
    console.print("[bold magenta]║  [5] Scan Analytics              ║[/bold magenta]")
    console.print("[bold magenta]║  [6] Exit                        ║[/bold magenta]")
    console.print("[bold magenta]╚══════════════════════════════════╝[/bold magenta]")
    return console.input("[bold yellow]➤ NEXA@{}:~$ [/bold yellow]".format(SESSION_ID)).strip()

# ================= TOOL 1: DOMAIN SCANNER =================
class NexaWebScanner:
    def __init__(self):
        self.THREADS = 50
        self.TIMEOUT = 3
        self.CHUNK_SIZE = 500
        self.q = Queue()
        self.lock = threading.Lock()
        self.scan_stats = defaultdict(int)

    def resolve_ip(self, host):
        try:
            return socket.gethostbyname(host)
        except:
            return "-"

    def scan(self, host, ports, outfile, client):
        ip = self.resolve_ip(host)

        for port in ports:
            if port == 443:
                url = f"https://{host}"
            else:
                url = f"http://{host}:{port}"

            try:
                r = client.get(
                    url,
                    timeout=self.TIMEOUT,
                    follow_redirects=False,
                    headers={"User-Agent": "NexaScanner/4.0"}
                )

                if r.status_code == 302:
                    self.scan_stats['redirects'] += 1
                    return

                server = r.headers.get("Server", "Unknown")
                result = f"{r.status_code} | {ip} | {server} | {host}:{port}"
                self.scan_stats['hits'] += 1

                with self.lock:
                    console.print(
                        f"[green]{r.status_code:<5}[/green] │ "
                        f"[cyan]{ip:<15}[/cyan] │ "
                        f"[magenta]{server:<22}[/magenta] │ "
                        f"[yellow]{host}:{port}[/yellow]"
                    )
                    outfile.write(result + "\n")
                    outfile.flush()
            except:
                self.scan_stats['errors'] += 1
                pass

    def worker(self, ports, outfile, progress, task):
        with httpx.Client(verify=False, timeout=self.TIMEOUT, http2=False) as client:
            while True:
                host = self.q.get()
                if host is None:
                    break
                self.scan(host, ports, outfile, client)
                progress.update(task, advance=1)
                self.q.task_done()

    def run(self):
        clear()
        console.print(Panel.fit("[bold green]NEXA WEB PORT SCANNER[/bold green]", style="bold green"))
        
        domain_file = input("\n[?] Domain file path: ").strip()

        if not os.path.isfile(domain_file):
            console.print("[red]✗ File not found![/red]")
            input("\n[?] Press Enter to continue...")
            return

        ports_input = input("[?] Ports to scan (default 443): ").strip()

        if ports_input == "":
            ports = [443]
        else:
            ports = [int(x) for x in ports_input.split(",")]

        resume_line = input("[?] Resume from line number (0=start): ").strip()

        try:
            resume_line = int(resume_line)
        except:
            resume_line = 0

        output_file = "nexa_web_scan_results.txt"
        domains = []

        with open(domain_file) as f:
            for line in f:
                d = line.strip()
                if d:
                    domains.append(d)

        total_domains = len(domains)

        if resume_line > total_domains:
            console.print("[red]✗ Resume line exceeds file length![/red]")
            input("\n[?] Press Enter to continue...")
            return

        domains = domains[resume_line:]
        total = len(domains)

        console.print("\n[bold]Status │ IP │ Server │ Host[/bold]\n")

        with open(output_file, "a") as outfile:
            with Progress(
                TextColumn("[bold cyan]NEXA SCANNING"),
                BarColumn(),
                MofNCompleteColumn(),
                TimeRemainingColumn(),
                console=console
            ) as progress:
                task = progress.add_task("scan", total=total)
                threads = []

                for _ in range(self.THREADS):
                    t = threading.Thread(
                        target=self.worker,
                        args=(ports, outfile, progress, task),
                        daemon=True
                    )
                    t.start()
                    threads.append(t)

                for i in range(0, total, self.CHUNK_SIZE):
                    chunk = domains[i:i + self.CHUNK_SIZE]
                    for domain in chunk:
                        self.q.put(domain)

                self.q.join()

                for _ in range(self.THREADS):
                    self.q.put(None)

                for t in threads:
                    t.join()

        # Save statistics
        stats_file = "nexa_scan_stats.json"
        with open(stats_file, "w") as sf:
            json.dump(dict(self.scan_stats), sf, indent=2)

        console.print(f"\n[green]✓ Results saved to {output_file}[/green]")
        console.print(f"[dim]✓ Scan statistics saved to {stats_file}[/dim]")
        input("\n[?] Press Enter to return to menu...")

# ================= TOOL 2: ADVANCED SCANNER =================
class NexaAdvancedScanner:
    def __init__(self):
        self.output = "nexa_network_scan_results.txt"

    def get_config(self):
        ports_str = console.input("[bold cyan]Ports to scan (default 80,443) > [/bold cyan]").strip()
        try:
            ports = [int(x.strip()) for x in ports_str.split(",") if x.strip()]
            if not ports:
                ports = [80, 443]
        except:
            ports = [80, 443]

        threads = IntPrompt.ask("Concurrent threads", default=500)
        timeout = IntPrompt.ask("Connection timeout (seconds)", default=2)

        return ports, threads, timeout

    async def run_async(self):
        clear()
        banner()
        console.print(Panel.fit(
            "⚡ NEXA Advanced Network Scanner\n[dim]TCP + HTTP/HTTPS Header Analysis[/dim]",
            style="bold cyan",
            title="v4.0"
        ))
        
        console.print("\n[1] CIDR Range Scan")
        console.print("[2] IP List File Scan")
        console.print("[3] Back to Main Menu")
        choice = console.input("[bold cyan]NEXA@{}:~$ [/bold cyan]".format(SESSION_ID)).strip()

        if choice == "3":
            return

        ports, threads, timeout = self.get_config()
        scanner = NexaAdvancedCore(ports, threads, timeout)

        progress = Progress(
            TextColumn("{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeRemainingColumn(),
            console=console,
        )

        if choice == "1":
            while True:
                cidr = console.input("[bold cyan]CIDR range (e.g., 192.168.1.0/24) > [/bold cyan]").strip()
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                    break
                except:
                    console.print("[red]Invalid CIDR format[/red]")

            async def run():
                task_id = progress.add_task(
                    f"[cyan]{cidr} ({net.num_addresses:,} IPs)",
                    total=net.num_addresses
                )

                batch = []
                for ip in net:
                    if shutdown:
                        break

                    batch.append(str(ip))

                    if len(batch) >= 5000:
                        await asyncio.gather(*[
                            scanner.scan_ip(i, progress, task_id) for i in batch
                        ])
                        batch.clear()

                if batch:
                    await asyncio.gather(*[
                        scanner.scan_ip(i, progress, task_id) for i in batch
                    ])

            with progress:
                await run()

        elif choice == "2":
            file = console.input("[bold cyan]IP list file path > [/bold cyan]").strip()

            with progress:
                await scanner.scan_file(file, progress)

        table = Table(title="NEXA Scan Summary")
        table.add_row("Active Services Found", str(scanner.found))
        table.add_row("Output File", scanner.output)
        console.print(table)
        
        input("\n[?] Press Enter to return to menu...")

class NexaAdvancedCore:
    def __init__(self, ports, threads, timeout):
        self.ports = ports
        self.timeout = timeout
        self.sem = asyncio.Semaphore(threads)
        self.http_sem = asyncio.Semaphore(100)
        self.output = "nexa_network_scan_results.txt"
        self.seen = set()
        self.found = 0
        open(self.output, "w").close()

    async def tcp_check(self, ip, port):
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=self.timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except:
            return False

    async def http_head(self, ip, port):
        async with self.http_sem:
            try:
                ssl_ctx = None
                if port == 443:
                    ssl_ctx = ssl.create_default_context()
                    ssl_ctx.check_hostname = False
                    ssl_ctx.verify_mode = ssl.CERT_NONE

                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port, ssl=ssl_ctx),
                    timeout=3
                )

                req = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: NexaScanner/4.0\r\nConnection: close\r\n\r\n"
                writer.write(req.encode())
                await writer.drain()

                data = await asyncio.wait_for(reader.read(2048), timeout=3)
                text = data.decode(errors="ignore")

                lines = text.splitlines()
                code = None

                if lines and "HTTP" in lines[0]:
                    parts = lines[0].split()
                    if len(parts) > 1 and parts[1].isdigit():
                        code = parts[1]

                server = "Unknown"

                for line in lines:
                    low = line.lower()
                    if low.startswith("server:"):
                        server = line.split(":", 1)[1].strip()

                low_text = text.lower()
                if server == "Unknown":
                    if "cloudfront" in low_text:
                        server = "CloudFront"
                    elif "gws" in low_text or "google" in low_text:
                        server = "Google"
                    elif "vercel" in low_text:
                        server = "Vercel"

                writer.close()
                await writer.wait_closed()
                return code, server
            except:
                return None, None

    def save(self, line):
        ts = datetime.now(timezone.utc).astimezone().strftime("%H:%M:%S")
        with open(self.output, "a") as f:
            f.write(f"[{ts}] {line}\n")

    async def scan_ip(self, ip, progress, task_id):
        if ip in self.seen:
            progress.update(task_id, advance=1)
            return

        self.seen.add(ip)

        async with self.sem:
            for port in self.ports:
                if shutdown:
                    return

                if not await self.tcp_check(ip, port):
                    continue

                code, server = await self.http_head(ip, port)

                if code is None:
                    continue

                console.print(
                    f"[green]✓[/green] [cyan]{ip}[/cyan]:[yellow]{port}[/yellow] "
                    f"[magenta][{code}][/magenta] [blue]{server}[/blue]"
                )

                self.save(f"{ip}:{port} [{code}] {server}")
                self.found += 1
                break

        progress.update(task_id, advance=1)

    async def scan_file(self, filename, progress):
        if not os.path.isfile(filename):
            console.print(f"[red]✗ File {filename} not found![/red]")
            return
            
        total = sum(1 for _ in open(filename))
        task_id = progress.add_task(f"[cyan]{filename}", total=total)

        batch = []
        with open(filename) as f:
            for line in f:
                if shutdown:
                    break

                ip = line.strip()
                if not ip:
                    progress.update(task_id, advance=1)
                    continue

                batch.append(ip)

                if len(batch) >= 5000:
                    await asyncio.gather(*[
                        self.scan_ip(i, progress, task_id) for i in batch
                    ])
                    batch.clear()

        if batch:
            await asyncio.gather(*[
                self.scan_ip(i, progress, task_id) for i in batch
            ])

# ================= TOOL 3: CDN FINDER =================
class NexaCDNDetector:
    def __init__(self):
        self.cdn_signatures = {
            "Cloudflare": ["cf-ray", "cf-cache-status", "cf-polished", "server: cloudflare"],
            "Akamai": ["x-akamai-", "x-edge-", "server: akamai"],
            "Fastly": ["x-fastly-", "x-served-by", "fastly"],
            "Amazon CloudFront": ["x-amz-cf-", "x-cache", "cloudfront"],
            "Google Cloud CDN": ["x-cloud-trace-context", "google", "gcdn"],
            "Microsoft Azure CDN": ["x-azure-", "x-ms-", "azure"],
            "Vercel": ["x-vercel-", "server: vercel"],
            "Netlify": ["x-nf-", "netlify"],
        }

    def detect_cdn(self, headers):
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
        detected = set()
        for cdn, patterns in self.cdn_signatures.items():
            for pattern in patterns:
                if pattern.startswith("server:"):
                    server_header = headers_lower.get("server", "")
                    if pattern[7:] in server_header:
                        detected.add(cdn)
                        break
                else:
                    for key, value in headers_lower.items():
                        if pattern in key or pattern in value:
                            detected.add(cdn)
                            break
        return list(detected) if detected else ["None / Unknown"]

    def run(self):
        clear()
        banner()
        console.print(Panel.fit("[bold cyan]NEXA CDN DETECTOR[/bold cyan]\n[dim]Enter a domain to identify CDN provider[/dim]", style="bold cyan"))
        domain = console.input("\n[bold yellow]NEXA@{}:~$ Target Domain > [/bold yellow]".format(SESSION_ID)).strip()
        if not domain:
            console.print("[red]No domain provided.[/red]")
            input("\nPress Enter to return...")
            return

        for scheme in ("https", "http"):
            url = f"{scheme}://{domain}"
            try:
                with httpx.Client(verify=False, timeout=10, follow_redirects=False, http2=False) as client:
                    resp = client.get(url, headers={"User-Agent": "NexaScanner/4.0"})
                    console.print(f"\n[bold green]➤ Response from {url}[/bold green]")
                    console.print(f"[bold]Status Code:[/bold] {resp.status_code}")
                    console.print("[bold]Headers:[/bold]")
                    table = Table(show_header=True, header_style="bold magenta")
                    table.add_column("Header", style="cyan")
                    table.add_column("Value", style="white")
                    for k, v in resp.headers.items():
                        table.add_row(k, v)
                    console.print(table)

                    cdn = self.detect_cdn(resp.headers)
                    console.print(f"\n[bold yellow]CDN Detection:[/bold yellow] {', '.join(cdn)}")
                    break
            except Exception as e:
                console.print(f"[red]{scheme.upper()} failed: {e}[/red]")
        else:
            console.print("[red]Could not connect to the domain.[/red]")

        input("\n[?] Press Enter to return to menu...")

# ================= TOOL 4: SUBDOMAIN FINDER =================
class NexaSubdomainEnumerator:
    def __init__(self):
        self.output_dir = "nexa_subdomain_results"
        
    def check_subfinder(self):
        """Check if subfinder is installed"""
        try:
            result = subprocess.run(["subfinder", "-version"], capture_output=True, text=True)
            return result.returncode == 0
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False
    
    def install_subfinder(self):
        """Guide user to install subfinder"""
        console.print("\n[yellow]subfinder not found. Installing...[/yellow]")
        
        try:
            # Try to install with go for Termux
            subprocess.run(["pkg", "install", "golang", "-y"], check=True, capture_output=True)
            subprocess.run(["go", "install", "-v", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"], 
                         check=True, capture_output=True)
            console.print("[green]✓ subfinder installed successfully![/green]")
            console.print("[yellow]Please restart the script.[/yellow]")
            return True
        except:
            console.print("[red]Installation failed. Please install manually:[/red]")
            console.print("[dim]pkg install golang[/dim]")
            console.print("[dim]go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest[/dim]")
            return False
    
    def run_subfinder(self, target, output_file, is_file=False):
        """Run subfinder on a single domain or domain list"""
        if is_file:
            cmd = ["subfinder", "-dL", target, "-o", output_file, "-silent", "-all"]
        else:
            cmd = ["subfinder", "-d", target, "-o", output_file, "-silent", "-all"]
        
        try:
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            
            stdout, stderr = process.communicate()
            
            if process.returncode == 0:
                return True
            else:
                if stderr and "no such file" not in stderr.lower():
                    console.print(f"[red]Error: {stderr}[/red]")
                return False
                
        except Exception as e:
            console.print(f"[red]Error running subfinder: {e}[/red]")
            return False
    
    def verify_subdomains(self, subdomains, max_check=100):
        """Verify which subdomains are alive"""
        alive = []
        total = min(len(subdomains), max_check)
        
        if total == 0:
            return alive
        
        console.print(f"\n[dim]Checking {total} subdomains for live hosts...[/dim]")
        
        with httpx.Client(verify=False, timeout=5, follow_redirects=False, http2=False) as client:
            for sub in subdomains[:max_check]:
                try:
                    # Try HTTPS first
                    for scheme in ["https", "http"]:
                        try:
                            resp = client.get(f"{scheme}://{sub}", timeout=5)
                            if resp.status_code < 400:
                                alive.append((sub, resp.status_code, scheme))
                                break
                        except:
                            continue
                except:
                    pass
        
        return alive
    
    def display_results(self, output_file):
        """Display and analyze results"""
        if not os.path.exists(output_file):
            console.print("[red]No results found![/red]")
            return False
        
        with open(output_file, "r") as f:
            subdomains = [line.strip() for line in f if line.strip()]
        
        if not subdomains:
            console.print("[yellow]No subdomains discovered![/yellow]")
            return False
        
        # Remove duplicates
        subdomains = list(dict.fromkeys(subdomains))
        
        # Verify live subdomains
        alive = self.verify_subdomains(subdomains)
        
        # Create results table
        table = Table(title=f"[bold green]NEXA Subdomain Results[/bold green]\nTotal: {len(subdomains)} found | Live: {len(alive)}", 
                     style="bold green")
        table.add_column("#", style="cyan", no_wrap=True)
        table.add_column("Subdomain", style="white")
        table.add_column("Status", style="yellow")
        
        for idx, sub in enumerate(subdomains[:100], 1):
            status = "[dim]Not responding[/dim]"
            for alive_sub, code, scheme in alive:
                if alive_sub == sub:
                    status = f"[green]✓ Alive ({scheme.upper()} {code})[/green]"
                    break
            
            table.add_row(str(idx), sub, status)
        
        if len(subdomains) > 100:
            table.add_row("...", f"[dim]{len(subdomains) - 100} more subdomains[/dim]", "")
        
        console.print(table)
        console.print(f"\n[bold green]✓ Summary:[/bold green]")
        console.print(f"   • Total unique subdomains: {len(subdomains)}")
        console.print(f"   • Live/accessible hosts: {len(alive)}")
        console.print(f"   • Results saved: {output_file}")
        
        # Save live subdomains separately
        if alive:
            live_file = output_file.replace(".txt", "_live.txt")
            with open(live_file, "w") as f:
                for sub, code, scheme in alive:
                    f.write(f"{scheme}://{sub}\n")
            console.print(f"   • Live hosts saved: {live_file}")
        
        return True
    
    def run(self):
        clear()
        banner()
        console.print(Panel.fit("[bold green]NEXA SUBDOMAIN ENUMERATOR[/bold green]\n[dim]Powered by ProjectDiscovery subfinder[/dim]", style="bold green"))
        
        # Check if subfinder is installed
        if not self.check_subfinder():
            console.print("[red]✗ subfinder not found![/red]")
            if self.install_subfinder():
                input("\n[?] Press Enter to return...")
            else:
                input("\n[?] Press Enter to return...")
            return
        
        # Create output directory
        os.makedirs(self.output_dir, exist_ok=True)
        
        # Choose scan mode
        console.print("\n[bold magenta]╔══════════════════════════════════╗[/bold magenta]")
        console.print("[bold magenta]║        NEXA SCAN MODE            ║[/bold magenta]")
        console.print("[bold magenta]╠══════════════════════════════════╣[/bold magenta]")
        console.print("[bold magenta]║  [1] Single Domain               ║[/bold magenta]")
        console.print("[bold magenta]║  [2] Domain List (Bulk Scan)     ║[/bold magenta]")
        console.print("[bold magenta]║  [3] Back to Main Menu           ║[/bold magenta]")
        console.print("[bold magenta]╚══════════════════════════════════╝[/bold magenta]")
        
        choice = console.input("[bold yellow]NEXA@{}:~$ [/bold yellow]".format(SESSION_ID)).strip()
        
        if choice == "1":
            # Single domain
            domain = Prompt.ask("[bold cyan]Target domain", default="example.com")
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = os.path.join(self.output_dir, f"nexa_{domain}_subdomains_{timestamp}.txt")
            
            console.print(f"\n[bold yellow]➤ Enumerating: {domain}[/bold yellow]")
            console.print("[dim]This may take 30-60 seconds...[/dim]\n")
            
            if self.run_subfinder(domain, output_file, is_file=False):
                self.display_results(output_file)
            else:
                console.print("[red]Enumeration failed![/red]")
                
        elif choice == "2":
            # Bulk scan from file
            domain_file = Prompt.ask("[bold cyan]Domain list file path")
            
            if not os.path.isfile(domain_file):
                console.print("[red]✗ File not found![/red]")
                input("\n[?] Press Enter to return...")
                return
            
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = os.path.join(self.output_dir, f"nexa_bulk_subdomains_{timestamp}.txt")
            
            # Count domains
            with open(domain_file) as f:
                domain_count = sum(1 for line in f if line.strip())
            
            console.print(f"\n[bold yellow]➤ Scanning {domain_count} domains from: {domain_file}[/bold yellow]")
            console.print("[dim]This may take several minutes...[/dim]\n")
            
            if self.run_subfinder(domain_file, output_file, is_file=True):
                self.display_results(output_file)
            else:
                console.print("[red]Enumeration failed![/red]")
        
        elif choice == "3":
            return
        else:
            console.print("[red]Invalid option![/red]")
        
        input("\n[?] Press Enter to return to menu...")

# ================= TOOL 5: ANALYTICS =================
class NexaAnalytics:
    def __init__(self):
        self.stats_dir = "."
    
    def display_stats(self):
        """Display scan statistics"""
        clear()
        banner()
        console.print(Panel.fit("[bold yellow]NEXA SCAN ANALYTICS[/bold yellow]", style="bold yellow"))
        
        # Check for existing stats files
        stats_files = [f for f in os.listdir('.') if f.endswith('_stats.json')]
        
        if not stats_files:
            console.print("[yellow]No statistics files found. Run a scan first![/yellow]")
            input("\n[?] Press Enter to return...")
            return
        
        tree = Tree("[bold cyan]📊 Scan Statistics[/bold cyan]")
        
        for stats_file in stats_files:
            try:
                with open(stats_file, 'r') as f:
                    stats = json.load(f)
                
                branch = tree.add(f"[bold green]{stats_file}[/bold green]")
                for key, value in stats.items():
                    branch.add(f"[yellow]{key}:[/yellow] [white]{value}[/white]")
            except:
                continue
        
        console.print(tree)
        input("\n[?] Press Enter to return to menu...")

# ================= MAIN =================
def main():
    analytics = NexaAnalytics()
    
    while True:
        clear()
        banner()
        choice = main_menu()
        
        if choice == "1":
            scanner1 = NexaWebScanner()
            scanner1.run()
        elif choice == "2":
            scanner2 = NexaAdvancedScanner()
            asyncio.run(scanner2.run_async())
        elif choice == "3":
            cdn_finder = NexaCDNDetector()
            cdn_finder.run()
        elif choice == "4":
            sub_finder = NexaSubdomainEnumerator()
            sub_finder.run()
        elif choice == "5":
            analytics.display_stats()
        elif choice == "6":
            clear()
            console.print("\n[red]Exiting Nexa Scanner... Goodbye![/red]")
            break
        else:
            console.print("\n[red]Invalid option! Please choose 1, 2, 3, 4, 5, or 6[/red]")
            input("\n[?] Press Enter to continue...")

if __name__ == "__main__":
    main()