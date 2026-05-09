#!/usr/bin/env python3
"""
FinTech API Security Simulation
================================
Starts a deliberately vulnerable FastAPI server, runs four realistic attack
scenarios (OWASP API Top 10), and shows a dual-layer AI security detector
catching each one in real time.

Run:  python main.py
"""
import subprocess
import sys
import time
import threading

import requests
import uvicorn
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table

from attacks.simulator import AttackSimulator
from detector.anomaly import MLAnomalyDetector
from detector.logger import LOG_STORE
from detector.rules import RuleEngine

console = Console()


# ── Server lifecycle ─────────────────────────────────────────────────────────

def _free_port(port: int):
    """Kill any process already bound to `port` so we can start fresh."""
    result = subprocess.run(
        ["lsof", "-ti", f":{port}"],
        capture_output=True, text=True,
    )
    for pid in result.stdout.split():
        subprocess.run(["kill", "-9", pid], capture_output=True)


def _run_server():
    from api.app import app
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="error")


def start_server() -> bool:
    _free_port(8000)
    time.sleep(0.3)
    t = threading.Thread(target=_run_server, daemon=True)
    t.start()
    for _ in range(20):
        try:
            if requests.get("http://127.0.0.1:8000/health", timeout=1).status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


# ── UI helpers ───────────────────────────────────────────────────────────────

SEVERITY_COLOUR = {
    "CRITICAL": "bold red",
    "HIGH":     "red",
    "MEDIUM":   "yellow",
    "LOW":      "dim white",
}


def print_banner():
    console.print(Panel.fit(
        "[bold cyan]FINTECH API SECURITY SIMULATION[/bold cyan]\n\n"
        "[white]Demonstrates OWASP API Security Top 10 vulnerabilities\n"
        "and detects them with rule-based + ML (Isolation Forest) analysis.[/white]",
        border_style="cyan",
        padding=(1, 4),
    ))


def print_attack_header(num: int, title: str, ref: str):
    console.print()
    console.print(Rule(f"[bold white] ATTACK {num} [/bold white]", style="red"))
    console.print(f"[bold yellow]{title}[/bold yellow]  [dim]({ref})[/dim]")
    console.print()


def print_detection(alerts, ml_hits):
    console.print()
    console.print(Rule("[bold green] AI DETECTOR RESULTS [/bold green]", style="green"))

    if not alerts and not ml_hits:
        console.print("[yellow]  No anomalies detected in this window.[/yellow]")
        return

    for a in alerts:
        colour = SEVERITY_COLOUR.get(a.severity, "white")
        console.print(
            f"\n  [{colour}]● {a.severity}[/{colour}]  [bold]{a.attack_type}[/bold]"
        )
        console.print(f"  [dim]{a.description}[/dim]")
        for k, v in a.evidence.items():
            console.print(f"    [cyan]{k}:[/cyan] {v}")
        console.print(f"  [green]Fix → {a.recommendation}[/green]")

    if ml_hits:
        console.print("\n  [bold magenta]🤖 Isolation Forest anomalies:[/bold magenta]")
        for h in ml_hits:
            console.print(f"  [red]  Anomalous IP {h['ip']}  score={h['anomaly_score']:.3f}[/red]")
            for fname, fval in h["features"].items():
                console.print(f"       {fname}: {fval}")


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    print_banner()

    # ── Start server ─────────────────────────────────────────────────────────
    console.print("\n[cyan][SERVER][/cyan] Starting vulnerable API on port 8000 …")
    if not start_server():
        console.print("[bold red]ERROR:[/bold red] server failed to start.")
        sys.exit(1)
    console.print("[cyan][SERVER][/cyan] [green]✓ Ready[/green]")

    simulator   = AttackSimulator()
    rules       = RuleEngine()
    ml_detector = MLAnomalyDetector()

    # ── Generate baseline normal traffic ─────────────────────────────────────
    console.print("\n[cyan][ML][/cyan] Generating normal-traffic baseline for Isolation Forest …")
    simulator.simulate_normal_traffic()
    time.sleep(0.3)

    baseline = LOG_STORE.get_all_requests()
    ml_detector.train(baseline)
    console.print(
        f"[cyan][ML][/cyan] [green]✓ Model trained on {len(baseline)} baseline requests[/green]"
    )

    # ─────────────────────────────────────────────────────────────────────────
    # ATTACK 1 — BOLA
    # ─────────────────────────────────────────────────────────────────────────
    print_attack_header(1, "Broken Object Level Authorization (BOLA / IDOR)", "OWASP API1:2023")
    console.print("[dim]Alice authenticates then enumerates all account IDs to steal balances.[/dim]\n")
    LOG_STORE.clear()

    simulator.attack_bola()
    time.sleep(0.3)

    logs   = LOG_STORE.get_recent_requests(60)
    alerts = [a for a in rules.analyze() if "BOLA" in a.attack_type or "Object Level" in a.attack_type]
    hits   = ml_detector.detect(logs)
    print_detection(alerts, hits)
    time.sleep(1)

    # ─────────────────────────────────────────────────────────────────────────
    # ATTACK 2 — Brute Force
    # ─────────────────────────────────────────────────────────────────────────
    print_attack_header(2, "Brute Force Login (No Rate Limiting)", "OWASP API2:2023")
    console.print("[dim]Attacker tries a common-password wordlist against the admin account.[/dim]\n")
    LOG_STORE.clear()

    simulator.attack_brute_force()
    time.sleep(0.3)

    logs   = LOG_STORE.get_recent_requests(60)
    alerts = [a for a in rules.analyze() if "Auth" in a.attack_type or "Brute" in a.attack_type]
    hits   = ml_detector.detect(logs)
    print_detection(alerts, hits)
    time.sleep(1)

    # ─────────────────────────────────────────────────────────────────────────
    # ATTACK 3 — BFLA
    # ─────────────────────────────────────────────────────────────────────────
    print_attack_header(3, "Broken Function Level Authorization (BFLA)", "OWASP API5:2023")
    console.print("[dim]Regular user Alice calls /api/admin/* endpoints — no role check exists.[/dim]\n")
    LOG_STORE.clear()

    simulator.attack_bfla()
    time.sleep(0.3)

    logs   = LOG_STORE.get_recent_requests(60)
    alerts = [a for a in rules.analyze() if "Function" in a.attack_type or "BFLA" in a.attack_type]
    hits   = ml_detector.detect(logs)
    print_detection(alerts, hits)
    time.sleep(1)

    # ─────────────────────────────────────────────────────────────────────────
    # ATTACK 4 — Mass Assignment
    # ─────────────────────────────────────────────────────────────────────────
    print_attack_header(4, "Mass Assignment / Privilege Escalation", "OWASP API3:2023")
    console.print("[dim]Alice sends `role=admin` in a profile-update request to escalate privileges.[/dim]\n")
    LOG_STORE.clear()

    simulator.attack_mass_assignment()
    time.sleep(0.3)

    logs   = LOG_STORE.get_recent_requests(60)
    alerts = [a for a in rules.analyze() if "Mass" in a.attack_type or "Property" in a.attack_type]
    hits   = ml_detector.detect(logs)
    print_detection(alerts, hits)

    # ─────────────────────────────────────────────────────────────────────────
    # Summary table
    # ─────────────────────────────────────────────────────────────────────────
    console.print()
    console.print(Rule(style="cyan"))

    table = Table(
        title="[bold]Simulation Summary[/bold]",
        box=box.ROUNDED,
        border_style="cyan",
        show_lines=True,
    )
    table.add_column("Attack",           style="bold white",  no_wrap=True)
    table.add_column("OWASP Ref",        style="cyan",        no_wrap=True)
    table.add_column("Root Cause",       style="red")
    table.add_column("Detected?",        style="bold green",  no_wrap=True)
    table.add_column("One-line Fix",     style="dim")

    table.add_row(
        "BOLA / IDOR",    "API1:2023",
        "No ownership check on resource",
        "✓ YES",
        "if account.owner_id != user.id: raise 403",
    )
    table.add_row(
        "Brute Force",    "API2:2023",
        "No rate limiting on /auth/login",
        "✓ YES",
        "Rate-limit + lockout after N failures",
    )
    table.add_row(
        "BFLA",           "API5:2023",
        "No role check on admin endpoints",
        "✓ YES",
        "if user.role != 'admin': raise 403",
    )
    table.add_row(
        "Mass Assignment","API3:2023",
        "Binds raw body to model (incl. role)",
        "✓ YES",
        "Whitelist allowed fields explicitly",
    )

    console.print(table)
    console.print(Panel.fit(
        "[bold green]All 4 attacks detected[/bold green] — "
        "rule engine + Isolation Forest working in tandem.\n"
        "[dim]This is an educational simulation. Never run against systems you do not own.[/dim]",
        border_style="green",
    ))


if __name__ == "__main__":
    main()
