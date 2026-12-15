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
        ("9", "🧩 Pattern composer (choose tokens/order)", "smart --template \"...\""),
        ("10", "🌳 PCFG generator (trained, probability-ordered)", "pcfg <corpus> [--crack <pdf>]"),
        ("11", "🕵️ Deep PDF forensics (signatures/compliance)", "forensics <pdf>"),
        ("12", "⚖️ NIST strength check (2025 rules)", "check-password <pw>"),
        ("13", "📊 Benchmark validator/generation rates", "benchmark [<pdf>]"),
        ("14", "🗄️ Corpus manager + ranked merge", "corpus / ranked"),
        ("0", "Exit", ""),
    ]
    for num, action, cli in rows:
        table.add_row(num, action, cli)
    console.print(table)


def _show_detection(console, detection):
    """Display auto-detected hints (filename + readable metadata)."""
    table = Table(title="🔎 Auto-detected hints", border_style="magenta")
    table.add_column("Field", style="bold white")
    table.add_column("Value", style="bold yellow")
    for label, value in detection.summary_rows():
        table.add_row(label, value)
    console.print(table)
    for note in detection.notes:
        console.print(f"[dim]• {note}[/dim]")


def _detect(console, pdf):
    """Run auto-detection, reporting failures without aborting the action."""
    try:
        from auto_detect import detect_from_path

        detection = detect_from_path(pdf)
    except Exception as error:  # pragma: no cover - defensive
        console.print(f"[yellow]Auto-detect skipped: {error}[/yellow]")
        return None
    _show_detection(console, detection)
    return detection


def action_smart(console):
    pdf = _ask("Encrypted PDF path (your own document)")
    if not pdf:
        return

    detection = None
    if Confirm.ask("Auto-detect identity hints from the filename/metadata?", default=True):
        detection = _detect(console, pdf)

    def default_for(attribute, first=False):
        if detection is None or not attribute:
            return ""
        values = getattr(detection, attribute, None) or []
        if not isinstance(values, list):
            return str(values)
        if first:
            values = values[:1]
        return ", ".join(
            value.isoformat() if hasattr(value, "isoformat") else str(value)
            for value in values
        )

    argv = ["smart", "--crack", pdf]
    for flag, label, attribute, first in (
        ("--name", "First name(s), comma-separated", "names", False),
        ("--surname", "Surname(s), comma-separated", "surnames", False),
        ("--nick", "Nickname(s), comma-separated", "", False),
        ("--dob", "DOB (any format, empty=skip)", "parsed_dates", True),
        ("--phone", "Phone", "phones", False),
        ("--email", "Email", "emails", False),
        ("--company", "Company", "companies", True),
        ("--city", "City", "", False),
    ):
        value = _ask(label, default_for(attribute, first))
        if value:
            argv += [flag, value]
    pet = _ask("Pet name (repeatable, comma-sep, empty=skip)")
    for name in [p.strip() for p in pet.split(",") if p.strip()]:
        argv += ["--pet", name]

    # Feed remaining detected tokens (identifiers, extra words) into the engine.
    if detection is not None:
        for token in list(detection.tokens) + list(detection.identifiers):
            argv += ["--custom", token]

    max_candidates = IntPrompt.ask("Max candidates (0 = all patterns)", default=0)
    if max_candidates:
        argv += ["--max", str(max_candidates)]
    workers = IntPrompt.ask("Workers (0 = CPU count)", default=0)
    if workers:
        argv += ["--workers", str(workers)]
    _run(argv)


def action_pattern(console):
    """Interactive pattern composer: tokens, order, separators, date formats."""
    from password_forge import DEFAULT_DATE_FORMATS
    from pattern_builder import (
        PatternOptions,
        TOKEN_SPECS,
        estimate_templates,
        parse_dates,
        parts_to_template,
    )
    from smart_patterns import SmartProfile

    pdf = _ask("Encrypted PDF path (your own document)")
    if not pdf:
        return

    detection = None
    if Confirm.ask("Auto-detect identity hints from the filename/metadata?", default=True):
        detection = _detect(console, pdf)

    def default_for(attribute):
        if detection is None:
            return ""
        values = getattr(detection, attribute, None) or []
        return ", ".join(values) if isinstance(values, list) else str(values)

    names = _ask("First name(s), comma-separated", default_for("names"))
    surnames = _ask("Surname(s), comma-separated", default_for("surnames"))
    nicknames = _ask("Nickname(s), comma-separated")
    dates_raw = _ask(
        "Date(s), any format, comma-separated (empty=skip)",
        ", ".join(day.isoformat() for day in detection.parsed_dates) if detection else "",
    )

    table = Table(title="🧩 Pattern tokens", border_style="magenta")
    table.add_column("Token", style="bold cyan")
    table.add_column("Meaning")
    for spec in TOKEN_SPECS:
        table.add_row("{" + spec.name + "}", spec.description)
    console.print(table)
    console.print(
        "[dim]Modifiers: |upper |lower |cap |title |leet |cases |rev |nospace. "
        "Literal separators are just text (e.g. _ or -).[/dim]"
    )

    if names and surnames and dates_raw:
        suggested = "name,dd,_,mm,surname,yyyy,special"
    elif names and dates_raw:
        suggested = "name,dd,mm,yyyy"
    elif dates_raw:
        suggested = "dd,mm,yyyy"
    else:
        suggested = "name,surname,special"
    parts = _ask(
        "Pattern parts in order, comma-separated (e.g. name,dd,_,mm,surname,yyyy,special)",
        suggested,
    )
    if not parts:
        console.print("[red]No pattern parts supplied — aborted.[/red]")
        return
    try:
        template = parts_to_template(parts.split(","))
    except Exception as error:
        console.print(f"[red]{error}[/red]")
        return

    formats = ""
    if "{date" in template:
        formats = _ask(
            "Date formats for {date} (comma-separated)",
            "ddmmyyyy,dd-mm-yyyy,yyyymmdd",
        )

    case_variants = Confirm.ask("Add lower/UPPER/Cap case variants?", default=False)
    leet = Confirm.ask("Add leet-speak variants (a->4, e->3, ...)?", default=False)
    permute = Confirm.ask("Permute the part order (all combinations)?", default=False)

    date_values = [value.strip() for value in dates_raw.split(",") if value.strip()]
    try:
        dates = parse_dates(date_values, "auto")
        options = PatternOptions(
            date_formats=[fmt.strip() for fmt in formats.split(",") if fmt.strip()]
            or list(DEFAULT_DATE_FORMATS),
            case_variants=case_variants,
            leet=leet,
            permute=permute,
        )
        profile = SmartProfile(
            names=[value.strip() for value in names.split(",") if value.strip()],
            surnames=[value.strip() for value in surnames.split(",") if value.strip()],
            nicknames=[value.strip() for value in nicknames.split(",") if value.strip()],
        )
        estimate = estimate_templates([template], profile, dates, options)
    except Exception as error:
        console.print(f"[red]{error}[/red]")
        return

    console.print(
        f"\n[bold]Template:[/bold] [cyan]{template}[/cyan]\n"
        f"[bold]Estimated candidates:[/bold] [yellow]{estimate:,}[/yellow]"
    )
    max_candidates = IntPrompt.ask("Max candidates (0 = all)", default=0)
    if max_candidates <= 0 and estimate > 5_000_000:
        if not Confirm.ask(
            f"{estimate:,} candidates is very large — continue without a bound?",
            default=False,
        ):
            return
    workers = IntPrompt.ask("Workers (0 = CPU count)", default=0)

    argv = ["smart", "--crack", pdf, "--template", template]
    if names:
        argv += ["--name", names]
    if surnames:
        argv += ["--surname", surnames]
    if nicknames:
        argv += ["--nick", nicknames]
    for value in dates:
        argv += ["--date", value.isoformat()]
    if formats:
        argv += ["--date-format", formats]
    if case_variants:
        argv.append("--case-variants")
    if leet:
        argv.append("--leet")
    if permute:
        argv.append("--permute")
    if max_candidates:
        argv += ["--max", str(max_candidates)]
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
        argv = ["check-password", pw]
        if Confirm.ask("Online Have I Been Pwned k-anonymity check? (network; only a hash prefix is sent)", default=False):
            argv.append("--hibp")
        _run(argv)


def action_pcfg(console):
    """Train a PCFG on a corpus and crack with probability-ordered guesses."""
    corpus = _ask("Training corpus path (one password per line)")
    if not corpus:
        return
    argv = ["pcfg", corpus]
    knowledge = _ask("Knowledge/profile terms file (empty=skip)")
    if knowledge:
        argv += ["--knowledge", knowledge]
    contains = _ask("Required fragment(s), comma-separated (empty=skip)")
    for fragment in [item.strip() for item in contains.split(",") if item.strip()]:
        argv += ["--contains", fragment]
    if Confirm.ask("Export a hashcat -a 4 PCFG ruleset directory?", default=False):
        argv += ["--export-ruleset", _ask("Ruleset directory", "pcfg_ruleset")]
    max_candidates = IntPrompt.ask("Max candidates (0 = exhaust model space)", default=0)
    if max_candidates:
        argv += ["--max", str(max_candidates)]
    pdf = _ask("Encrypted PDF to test against (empty=generate only)")
    if pdf:
        argv += ["--crack", pdf]
        workers = IntPrompt.ask("Workers (0 = CPU count)", default=0)
        if workers:
            argv += ["--workers", str(workers)]
    _run(argv)


def action_forensics(console):
    pdf = _ask("PDF path to analyse deeply")
    if not pdf:
        return
    argv = ["forensics", pdf]
    password = _ask("Document password for your own document (empty=locked scan)")
    if password:
        argv += ["-p", password]
    if Confirm.ask("Write a SARIF report for CI?", default=False):
        argv += ["--sarif", _ask("SARIF output path", "forensics.sarif")]
    if Confirm.ask("Write a JSON report?", default=False):
        argv += ["-o", _ask("JSON output path", "forensics.json")]
    _run(argv)


def action_benchmark(console):
    pdf = _ask("Encrypted PDF to benchmark (empty=generation only)")
    argv = ["benchmark"]
    if pdf:
        argv.append(pdf)
    samples = IntPrompt.ask("Validator samples", default=100)
    argv += ["--samples", str(samples)]
    _run(argv)


def action_corpus(console):
    mode = Prompt.ask(
        "Corpus action", choices=["ingest", "ranked"], default="ingest",
    )
    if mode == "ranked":
        sources = _ask("Source wordlists, comma-separated")
        paths = [item.strip() for item in sources.split(",") if item.strip()]
        if not paths:
            return
        argv = ["ranked", *paths]
        max_candidates = IntPrompt.ask("Max candidates (0 = all)", default=0)
        if max_candidates:
            argv += ["--max", str(max_candidates)]
        pdf = _ask("Encrypted PDF to test against (empty=generate only)")
        if pdf:
            argv += ["--crack", pdf]
        _run(argv)
        return
    files = _ask("Wordlist/corpus files to ingest, comma-separated")
    paths = [item.strip() for item in files.split(",") if item.strip()]
    if not paths:
        return
    argv = ["corpus", *paths, "--db", _ask("Corpus DB path", "destroyer_corpus.db"), "--stats"]
    if Confirm.ask("Export deduped corpus afterwards?", default=False):
        argv += ["--export", _ask("Export path", "corpus_export.txt")]
    _run(argv)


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
        "9": action_pattern,
        "10": action_pcfg,
        "11": action_forensics,
        "12": action_check,
        "13": action_benchmark,
        "14": action_corpus,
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
