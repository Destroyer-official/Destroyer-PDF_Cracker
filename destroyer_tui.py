"""
Destroyer PDF Security Suite - Fast TUI Launcher
Rich-based interactive menu for the CLI commands. No extra dependencies
(rich is already a project requirement). Works in any modern terminal,
including Ghostty, kitty, WezTerm, Alacritty and Windows Terminal.

Usage:
    python destroyer_tui.py
    python -m destroyer_tui
"""

from __future__ import annotations

import os
import subprocess
import sys

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.prompt import Confirm, IntPrompt, Prompt
    from rich.table import Table
    from rich.text import Text
except ImportError:  # pragma: no cover
    Console = None


def _run(argv):
    cmd = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "main.py"), *argv]
    print("\n$ " + " ".join(cmd) + "\n")
    return subprocess.run(cmd).returncode


def _ask(label, default=""):
    value = Prompt.ask(label, default=default or None) if default else Prompt.ask(label, default="")
    value = (value or "").strip()
    # Users often paste quoted paths ("C:\...file.pdf") — strip the quotes
    # so they don't become part of the filename.
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1].strip()
    return value


def _menu(console):
    table = Table(title="🛡️ Destroyer PDF Security Suite", border_style="cyan")
    table.add_column("#", style="bold cyan", width=4)
    table.add_column("Action")
    table.add_column("CLI equivalent", style="dim")
    rows = [
        ("1", "🧠 Smart wordlist + crack (40+ patterns)", "smart --crack <pdf>"),
        ("2", "🔓 Recover — auto (DOB sweep)", "recover <pdf> --auto"),
        ("3", "🎯 Targeted wordlist (profile)", "wordlist --profile <json>"),
        ("4", "🔐 Generate strong password", "generate [-l N] [--passphrase]"),
        ("5", "🛡️ Audit PDF security", "audit <pdf>"),
        ("6", "🔒 Encrypt / harden PDF (AES-256)", "encrypt -i in.pdf -o out.pdf"),
        ("7", "🔑 Check password strength", "check-password <pw>"),
        ("8", "📋 List smart pattern groups", "smart --list-patterns"),
        ("0", "Exit", ""),
    ]
    for num, action, cli in rows:
        table.add_row(num, action, cli)
    console.print(table)


def action_smart(console):
    pdf = _ask("Encrypted PDF path (your own document)")
    if not pdf:
        return
    argv = ["smart", "--crack", pdf]
    for flag, label in (
        ("--name", "First name"), ("--surname", "Surname"), ("--nick", "Nickname"),
        ("--dob", "DOB (DDMMYYYY or YYYY-MM-DD)"), ("--phone", "Phone"),
        ("--email", "Email"), ("--company", "Company"), ("--city", "City"),
    ):
        value = _ask(label)
        if value:
            argv += [flag, value]
    pet = _ask("Pet name (repeatable, comma-sep, empty=skip)")
    for name in [p.strip() for p in pet.split(",") if p.strip()]:
        argv += ["--pet", name]
    max_candidates = IntPrompt.ask("Max candidates (0 = all patterns)", default=0)
    if max_candidates:
        argv += ["--max", str(max_candidates)]
    workers = IntPrompt.ask("Workers (0 = CPU count)", default=0)
    if workers:
        argv += ["--workers", str(workers)]
    _run(argv)


def action_recover(console):
    pdf = _ask("Encrypted PDF path")
    if not pdf:
        return
    argv = ["recover", pdf, "--auto"]
    name = _ask("Name (optional)")
    if name:
        argv += ["--name", name]
    dob = _ask("DOB YYYY-MM-DD (optional)")
    if dob:
        argv += ["--dob", dob]
    _run(argv)


def action_wordlist(console):
    profile = _ask("Profile JSON path (profiles/target_example.json)", "profiles/target_example.json")
    output = _ask("Output wordlist", "passwords.txt")
    _run(["wordlist", "-p", profile, "-o", output, "--inspect", "20"])


def action_generate(console):
    length = IntPrompt.ask("Length", default=20)
    count = IntPrompt.ask("Count", default=1)
    argv = ["generate", "-l", str(length), "-n", str(count)]
    if Confirm.ask("Passphrase instead of random password?", default=False):
        argv.append("--passphrase")
    _run(argv)


def action_audit(console):
    pdf = _ask("PDF path")
    if pdf:
        _run(["audit", pdf])


def _ask_password(label):
    """Masked password prompt on a real terminal; plain prompt when piped.

    Rich's password=True uses getpass, which reads the Windows console
    directly and blocks forever under piped stdin — so only use it on a TTY.
    """
    if sys.stdin is not None and sys.stdin.isatty():
        return Prompt.ask(label, password=True)
    return Prompt.ask(label)


def action_encrypt(console):
    src = _ask("Input PDF")
    if not src:
        return
    dst = _ask("Output PDF", "hardened.pdf")
    password = _ask_password("Password to protect PDF with")
    if not password:
        console.print("[red]Password cannot be empty — aborted.[/red]")
        return
    confirm = _ask_password("Confirm password")
    if password != confirm:
        console.print("[red]Passwords do not match — aborted.[/red]")
        return
    argv = ["encrypt", "-i", src, "-o", dst, "-p", password]
    if Confirm.ask("Restrict printing and copying?", default=False):
        argv += ["--no-print", "--no-copy"]
    _run(argv)


def action_check(console):
    pw = _ask("Password to evaluate")
    if pw:
        _run(["check-password", pw])


def main():
    if Console is None:
        print("rich is required for the TUI: pip install rich")
        print("Falling back to plain CLI: python main.py --help")
        return 2
    console = Console()
    console.print(Panel(
        Text("Destroyer PDF Security Suite — fast TUI launcher\n"
             "Works best in Ghostty / kitty / WezTerm / Windows Terminal.\n"
             "Only use recovery on documents you own or are authorized to access.",
             style="bold cyan"),
        border_style="blue", title="🧠 Destroyer TUI",
    ))
    actions = {
        "1": action_smart, "2": action_recover, "3": action_wordlist,
        "4": action_generate, "5": action_audit, "6": action_encrypt,
        "7": action_check,
        "8": lambda c: _run(["smart", "--list-patterns", "-q"]),
    }
    while True:
        _menu(console)
        choice = Prompt.ask("Choose", choices=list(actions) + ["0"], default="0")
        if choice == "0":
            console.print("[green]Bye.[/green]")
            return 0
        try:
            actions[choice](console)
        except KeyboardInterrupt:
            console.print("\n[yellow]Interrupted.[/yellow]")
        console.print("\n[dim]Press Enter to continue...[/dim]")
        input()


if __name__ == "__main__":
    raise SystemExit(main())
