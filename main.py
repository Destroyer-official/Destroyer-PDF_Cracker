"""
Destroyer PDF Security Suite - Unified CLI Interface
A modern defensive PDF security suite providing vulnerability auditing,
cryptographic posture evaluation, and AES-256 document hardening.
"""

import argparse
import datetime
import hashlib
import itertools
import math
import os
import re
import sys
import time

from pdf_auditor import PDFSecurityAuditor, render_rich_report
from pdf_encryptor import PDFEncryptor, calculate_entropy, render_encryption_summary
from password_forge import (
    COMMON_PASSWORDS,
    COMMON_SUFFIXES,
    DEFAULT_DATE_FORMATS,
    PasswordForge,
    identifiers_from_text,
    iter_wordlist,
    mask_space,
    parse_iso_date,
)
from smart_patterns import (
    PATTERN_GROUPS,
    PATTERN_NAMES,
    SmartProfile,
    SmartWordlist,
    profile_from_fields,
)

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import (
        BarColumn,
        Progress,
        SpinnerColumn,
        TextColumn,
        TimeElapsedColumn,
        TimeRemainingColumn,
    )
    from rich.table import Table
    from rich.text import Text
except ImportError:
    Console = None


def cli_audit(args):
    auditor = PDFSecurityAuditor(args.file, password=args.password)
    report = auditor.audit()
    if args.json:
        import json
        print(json.dumps(report.to_dict(), indent=2))
    else:
        render_rich_report(report)


def cli_encrypt(args):
    import getpass
    password = args.password
    if not password:
        password = getpass.getpass("Enter password to protect PDF: ")
        if not password:
            print("Error: Password cannot be empty.")
            sys.exit(1)
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: Passwords do not match.")
            sys.exit(1)

    entropy, label, _ = calculate_entropy(password)
    if entropy < 40:
        print(f"\n[SECURITY WARNING] Passphrase entropy is {entropy:.1f} bits ({label}).")
        cont = input("Continue anyway? (y/N): ").strip().lower()
        if cont != "y":
            print("Aborted.")
            sys.exit(0)

    try:
        encryptor = PDFEncryptor(
            input_pdf=args.input,
            output_pdf=args.output,
            user_password=password,
            owner_password=args.owner_password,
            source_password=args.source_password,
            allow_printing=not args.no_print,
            allow_copying=not args.no_copy,
            allow_modifying=args.allow_modify,
            allow_annotations=not args.no_annotations,
            allow_form_filling=not args.no_forms,
            algorithm=getattr(args, "algorithm", "AES-256") or "AES-256",
            allow_legacy=getattr(args, "allow_legacy", False),
            preserve_structure=not getattr(args, "no_preserve_structure", False),
        )
    except ValueError as error:
        raise SystemExit(f"Error: {error}")
    result = encryptor.encrypt()
    render_encryption_summary(result)


VERSION = "3.1.0"


def cli_password_check(args):
    """NIST SP 800-63B-4 / zxcvbn-style assessment (v3.0; was Shannon-only)."""
    import json as _json

    from strength_v2 import assess_password

    result = assess_password(
        args.password,
        breached_file=getattr(args, "breached_file", None),
        use_hibp=getattr(args, "hibp", False),
    )
    data = result.to_dict()
    if getattr(args, "json", False):
        print(_json.dumps(data, indent=2))
        return

    def fmt_years(value):
        return "effectively uncrackable" if value is None or value < 0 else f"{value:,.3g} years"

    if Console:
        console = Console()
        txt = Text()
        txt.append("🔑 Password Strength (NIST SP 800-63B-4 guess-number model)\n\n", style="bold white")
        txt.append(f"Password Length:   {len(args.password)} characters\n")
        txt.append(f"Guesses (log10):   {data['guesses_log10']:.1f}  (score {data['score']}/4)\n", style="bold cyan")
        txt.append(f"Entropy (guesses): {data['entropy_bits']:.1f} bits\n")
        txt.append(f"Shannon entropy:   {data['shannon_entropy_bits']:.1f} bits (legacy metric)\n")
        txt.append(f"Blocklisted:       {'YES — reject' if data['blocklisted'] else 'no'}\n",
                   style="bold red" if data["blocklisted"] else "")
        if data.get("breached") is not None:
            txt.append(f"Breached corpus:   {'FOUND' if data['breached'] else 'not found'}"
                       f"{' (' + format(data['breach_count'] or 0, ',') + ' occurrences)' if data['breach_count'] else ''}\n",
                       style="bold red" if data["breached"] else "")
        txt.append(f"NIST compliant:    {'yes' if data['nist_compliant'] else 'NO'}\n",
                   style="bold green" if data["nist_compliant"] else "bold red")
        for warning in data["nist_warnings"]:
            txt.append(f"  ! {warning}\n", style="yellow")
        if data["matches"]:
            kinds = ", ".join(sorted({str(m["kind"]) for m in data["matches"]}))
            txt.append(f"Segments:          {kinds}\n")
        for item in data["feedback"]:
            txt.append(f"  • {item}\n", style="dim")
        proj = (data.get("projections") or {}).get("2030", {})
        if proj:
            txt.append(f"\nExpected crack time in 2030 (hardware-growth model):\n", style="bold white")
            for scenario in ("offline_fast_hash_gpu", "offline_pdf_r6_gpu", "offline_slow_hash", "online_throttled"):
                if scenario in proj:
                    txt.append(f"  {scenario:24s} {fmt_years(proj[scenario])}\n")
        console.print(Panel(txt, border_style="cyan"))
    else:
        print(f"Password Length: {len(args.password)}")
        print(f"Guesses (log10): {data['guesses_log10']:.1f} (score {data['score']}/4)")
        print(f"Entropy: {data['entropy_bits']:.1f} bits")
        print(f"Blocklisted: {'YES' if data['blocklisted'] else 'no'}")
        print(f"NIST compliant: {'yes' if data['nist_compliant'] else 'NO'}")
        for warning in data["nist_warnings"]:
            print(f"  ! {warning}")
        for item in data["feedback"]:
            print(f"  • {item}")


# --------------------------------------------------------------------------- #
# Authorized password recovery
# --------------------------------------------------------------------------- #

def _parse_span(spec: str, as_date: bool):
    if ":" not in spec:
        raise SystemExit(f"Error: expected START:END, received '{spec}'")
    start, end = spec.split(":", 1)
    if as_date:
        return parse_iso_date(start), parse_iso_date(end)
    return int(start, 0), int(end, 0)


def _split_list(value):
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def _template_values(args):
    values = {}
    names = []
    for name in args.name or []:
        names.extend([name, name.lower(), name.upper(), name.capitalize()])
    if names:
        values["name"] = list(dict.fromkeys(names))

    if args.dob:
        day = parse_iso_date(args.dob)
        values["yyyy"] = [day.strftime("%Y")]
        values["yy"] = [day.strftime("%y")]
        values["mm"] = [day.strftime("%m")]
        values["dd"] = [day.strftime("%d")]
        values["dob"] = [day.strftime(f) for f in DEFAULT_DATE_FORMATS]
        values["year"] = values["yyyy"]
    if args.year:
        values.setdefault("yyyy", []).append(args.year)
        values.setdefault("year", []).append(args.year)
        values.setdefault("yy", []).append(args.year[-2:])
    return values


def _build_sources(args):
    """Returns [(label, iterator, estimated_count_or_None), ...]."""
    forge = PasswordForge()
    sources = []

    if args.dates or args.auto:
        spec = args.dates or "1900-01-01:today"
        if spec.endswith(":today"):
            start = parse_iso_date(spec.split(":", 1)[0])
            end = datetime.date.today()
        else:
            start, end = _parse_span(spec, as_date=True)
        formats = _split_list(args.date_formats) or list(DEFAULT_DATE_FORMATS)
        days = (end - start).days + 1
        sources.append(
            (
                f"date sweep {start}..{end} ({len(formats)} formats)",
                forge.dates(start, end, formats),
                days * len(formats),
            )
        )

    for pattern in args.mask or []:
        sources.append((f"mask {pattern}", forge.mask(pattern), mask_space(pattern)))

    if args.numbers:
        start, end = _parse_span(args.numbers, as_date=False)
        if end < start:
            raise SystemExit("Error: --numbers END must be >= START")
        sources.append(
            (
                f"numbers {start}..{end}",
                forge.numbers(start, end, args.width, args.prefix or "", args.suffix or ""),
                end - start + 1,
            )
        )

    if args.pins or args.auto:
        sources.append(("4-digit PINs", forge.numbers(0, 9999, 4), 10000))
    if args.pins6:
        sources.append(("6-digit PINs", forge.numbers(0, 999999, 6), 1_000_000))

    if args.common or args.auto:
        sources.append(("common passwords", forge.common(), len(COMMON_PASSWORDS) * 3))

    seeds = list(args.seed or [])
    if args.auto:
        seeds.extend(identifiers_from_text(os.path.basename(args.file)))
        seeds.extend(identifiers_from_text(os.path.dirname(args.file)))
    if seeds:
        unique = list(dict.fromkeys(seeds))
        sources.append(("identifier seeds", forge.seeds(unique), len(unique) * 7))

    if args.wordlist:
        suffix_list = (
            [s.strip() for s in args.word_suffixes.split(",")]
            if args.word_suffixes
            else list(COMMON_SUFFIXES)
        )
        sources.append(
            (
                f"wordlist {os.path.basename(args.wordlist)}",
                forge.wordlist(args.wordlist, mutate=not args.no_mutate, suffixes=suffix_list),
                None,
            )
        )

    if args.templates:
        values = _template_values(args)
        missing = {
            key
            for template in args.templates
            for key in re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", template)
            if key not in values
        }
        if missing:
            raise SystemExit(
                "Error: template placeholders without values: "
                + ", ".join(sorted(missing))
                + " (use --name / --dob / --year)"
            )
        estimate = 0
        for template in args.templates:
            product = 1
            for key in re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", template):
                product *= len(values[key])
            estimate += product
        sources.append(("templates", forge.templates(args.templates, values), estimate))

    profile = _profile_from_args(args)
    if profile is not None:
        from wordlist_bridge import iter_profile_candidates

        label = profile.name or profile.birthdate or "custom"
        sources.append(
            (
                f"target profile ({label})",
                iter_profile_candidates(
                    profile,
                    mode=args.gen_mode,
                    min_len=args.min_len,
                    max_len=args.max_len,
                    leet=args.leet,
                    include_corporate=not args.no_corporate,
                    nist=args.nist,
                ),
                None,
            )
        )

    return forge, sources


def _signature(args, sources):
    payload = repr(
        (
            os.path.abspath(args.file),
            os.path.getsize(args.file),
            os.path.getmtime(args.file),
            [label for label, _, _ in sources],
            args.dates,
            args.date_formats,
            args.mask,
            args.numbers,
            args.width,
            args.templates,
            args.seed,
            args.auto,
            args.common,
            args.pins,
            args.pins6,
            args.wordlist,
            os.path.getmtime(args.wordlist) if args.wordlist and os.path.exists(args.wordlist) else None,
            args.limit,
            getattr(args, "profile", None),
            getattr(args, "surname", None),
            getattr(args, "nick", None),
            getattr(args, "email", None),
            getattr(args, "phone", None),
            getattr(args, "company", None),
            getattr(args, "keyword", None),
            getattr(args, "pet", None),
            getattr(args, "gen_mode", None),
            getattr(args, "leet", None),
            getattr(args, "min_len", None),
            getattr(args, "max_len", None),
            getattr(args, "no_corporate", None),
            getattr(args, "nist", None),
            getattr(args, "check_owner", None),
        )
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _render_recovery_result(result, title_console):
    rate = result.attempts / result.elapsed_seconds if result.elapsed_seconds else 0.0
    if Console:
        console = title_console
        if result.success:
            text = Text()
            text.append("PDF password recovered\n\n", style="bold green")
            text.append("Password:  ", style="bold white")
            text.append(f"{result.password}\n", style="bold yellow")
            text.append(f"Algorithm:  {result.info.algorithm}\n")
            text.append(f"Attempts:   {result.attempts:,}\n")
            text.append(f"Elapsed:    {result.elapsed_seconds:.1f}s ({rate:,.0f} tries/s)\n")
            if result.skipped_candidates:
                text.append(
                    f"Resumed:    {result.skipped_candidates:,} candidates skipped "
                    f"from checkpoint\n",
                    style="dim",
                )
            if result.output_path:
                text.append(f"Decrypted:  {result.output_path}\n", style="cyan")
            console.print(Panel(text, border_style="green", title="🔓 Recovery complete"))
        else:
            text = Text()
            text.append("Password not found in the tested space\n\n", style="bold red")
            text.append(f"Algorithm:  {result.info.algorithm}\n")
            text.append(f"Attempts:   {result.attempts:,}\n")
            text.append(f"Elapsed:    {result.elapsed_seconds:.1f}s ({rate:,.0f} tries/s)\n")
            if result.skipped_candidates:
                text.append(
                    f"Resumed:    {result.skipped_candidates:,} candidates skipped "
                    f"from checkpoint\n",
                    style="dim",
                )
            text.append(
                "\nTips: widen --dates, add --mask, --templates, --wordlist or --seeds.\n"
                "Long runs resume automatically from the checkpoint file.",
                style="yellow",
            )
            console.print(Panel(text, border_style="red", title="Recovery exhausted"))
    else:
        from pdf_recover import render_recovery_header

        render_recovery_header(result.info)
        if result.success:
            print(f"[+] PASSWORD FOUND: {result.password}")
            print(f"    attempts={result.attempts:,} elapsed={result.elapsed_seconds:.1f}s")
            if result.output_path:
                print(f"    decrypted={result.output_path}")
        else:
            print(f"[-] Not found after {result.attempts:,} attempts "
                  f"in {result.elapsed_seconds:.1f}s")


def _profile_from_args(args):
    """Builds a target profile from --profile JSON and/or CLI fields."""
    from wordlist_bridge import build_profile, collect_fields

    fields = collect_fields(args)
    if not getattr(args, "profile", None) and not fields:
        return None
    return build_profile(getattr(args, "profile", None), fields)


def _execute_recovery(
    pdf_path,
    candidates,
    total,
    output_path,
    checkpoint,
    signature,
    workers=1,
    chunk_size=2000,
    resume=True,
    quiet=False,
    check_owner=False,
):
    from pdf_recover import RecoveryEngine

    engine = RecoveryEngine(
        pdf_path=pdf_path,
        chunk_size=chunk_size,
        checkpoint_path=checkpoint,
        signature=signature,
        check_owner=check_owner,
    )

    console = Console() if Console else None
    progress = None
    if console and not quiet:
        progress = Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed:,} tried"),
            TextColumn("{task.fields[rate]}"),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            console=console,
        )
        task = progress.add_task("Testing candidates", total=total, rate="")
        started = time.perf_counter()
        last = {"tested": 0, "t": started}

        def callback(tested, total_hint):
            now = time.perf_counter()
            delta_t = now - last["t"]
            rate_text = ""
            if delta_t >= 0.4 and tested > last["tested"]:
                rate = (tested - last["tested"]) / delta_t
                rate_text = f"{rate:,.0f}/s"
                last["tested"], last["t"] = tested, now
            progress.update(
                task,
                completed=tested,
                total=total_hint if total_hint and total_hint > 0 else None,
                rate=rate_text,
            )

        engine.progress = callback
        progress.start()
    else:
        def callback(tested, total_hint):
            if tested and tested % 20000 == 0:
                print(f"[i] {tested:,} candidates tested")

        engine.progress = callback

    try:
        result = engine.recover(
            candidates,
            total=total,
            workers=max(1, workers),
            output_path=output_path,
            resume=resume,
        )
    finally:
        if progress:
            progress.stop()

    _render_recovery_result(result, console)
    return result


def cli_recover(args):
    if not os.path.exists(args.file):
        raise SystemExit(f"Error: file not found: {args.file}")

    from pdf_recover import inspect_encryption

    info = inspect_encryption(args.file)
    if not info.is_encrypted:
        print("[i] This PDF is not encrypted - nothing to recover.")
        return

    forge, sources = _build_sources(args)
    if not sources:
        raise SystemExit(
            "Error: no candidate sources selected. Use --auto, --dates, --mask, "
            "--numbers, --pins, --common, --wordlist, --profile, --templates or --seed."
        )

    total = 0
    for _, _, count in sources:
        if count is None:
            total = None
            break
        total += count
    if args.limit:
        total = min(total, args.limit) if total is not None else args.limit

    for label, _, count in sources:
        shown = f"{count:,}" if count is not None else "unknown"
        print(f"[i] source: {label} -> up to {shown} candidates")
    print(f"[i] candidate space: {total:,}" if total is not None else "[i] candidate space: unknown")
    print(f"[i] encryption: {info.algorithm}")

    if args.dry_run:
        print("[i] dry run - no passwords were tested.")
        return

    candidates = forge.chain(*(source for _, source, _ in sources))
    if args.limit:
        candidates = itertools.islice(candidates, args.limit)

    checkpoint = None
    if not args.no_checkpoint:
        checkpoint = args.checkpoint or f"{args.file}.recover.json"

    output_path = args.output
    if output_path is None:
        root, _ = os.path.splitext(args.file)
        output_path = f"{root}_unlocked.pdf"

    result = _execute_recovery(
        args.file,
        candidates,
        total,
        output_path,
        checkpoint,
        _signature(args, sources),
        workers=args.workers,
        chunk_size=args.chunk_size,
        resume=not args.no_resume,
        quiet=args.quiet,
        check_owner=getattr(args, "check_owner", False),
    )
    if not result.success:
        sys.exit(2)


# --------------------------------------------------------------------------- #
# Password generation
# --------------------------------------------------------------------------- #

def cli_generate(args):
    forge = PasswordForge()
    console = Console() if Console else None

    rows = []
    for _ in range(args.count):
        if args.passphrase:
            password = forge.random_passphrase(
                words=args.words,
                separator=args.separator,
                capitalize=not args.lower,
                add_number=not args.no_number,
            )
            bits = forge.passphrase_entropy(
                args.words,
                separator=args.separator,
                capitalize=not args.lower,
                add_number=not args.no_number,
            )
        else:
            password = forge.random_password(
                length=args.length,
                symbols=not args.no_symbols,
                allow_ambiguous=args.allow_ambiguous,
            )
            bits = forge.random_entropy(args.length, symbols=not args.no_symbols)
        rows.append((password, bits))

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            for password, _ in rows:
                handle.write(password + "\n")
        if console and not args.quiet:
            console.print(f"[green]Wrote {len(rows)} password(s) to {args.output}[/green]")
        return

    if console and not args.quiet:
        table = Table(title="🔐 Generated password" + ("s" if args.count > 1 else ""),
                      show_lines=False)
        table.add_column("Password", style="bold yellow", no_wrap=True)
        table.add_column("Entropy (bits)", justify="right", style="cyan")
        table.add_column("Rating")
        for password, bits in rows:
            _, label, color = calculate_entropy(password)
            table.add_row(password, f"{bits:.1f}", f"[{color}]{label}[/]")
        console.print(table)
    else:
        for password, _ in rows:
            print(password)


# --------------------------------------------------------------------------- #
# Targeted wordlist generation (Destroyer wordlist engine)
# --------------------------------------------------------------------------- #

def cli_wordlist(args):
    from wordlist_bridge import build_profile, collect_fields, write_profile_wordlist

    profile = build_profile(args.profile, collect_fields(args))
    if profile is None:
        raise SystemExit(
            "Error: provide --profile JSON or at least one field "
            "(--name, --surname, --dob, --phone, --email, --company, --keyword ...)."
        )

    if args.save_profile:
        import json

        with open(args.save_profile, "w", encoding="utf-8") as handle:
            json.dump(profile.to_dict(), handle, indent=4)
        print(f"[i] profile saved: {args.save_profile}")

    generator_kwargs = dict(
        mode=args.gen_mode,
        min_len=max(1, args.min_len),
        max_len=max(args.min_len, args.max_len),
        leet=args.leet,
        include_corporate=not args.no_corporate,
        nist=args.nist,
    )

    console = Console() if Console else None
    started = time.perf_counter()
    if console and not args.quiet:
        with console.status("[cyan]Generating targeted wordlist...[/cyan]"):
            stats = write_profile_wordlist(profile, args.output, **generator_kwargs)
    else:
        stats = write_profile_wordlist(profile, args.output, **generator_kwargs)
    elapsed = time.perf_counter() - started

    if console and not args.quiet:
        table = Table(title="🎯 Targeted wordlist", border_style="blue")
        table.add_column("Metric", style="bold white")
        table.add_column("Value", style="bold yellow")
        table.add_row("Candidates", f"{stats['total_words']:,}")
        table.add_row("Mode / leet", f"{args.gen_mode} / {args.leet}")
        table.add_row("Length bounds", f"{generator_kwargs['min_len']}–{generator_kwargs['max_len']}")
        table.add_row("Mean entropy", f"{stats['avg_entropy']:.1f} bits")
        table.add_row("Duration", f"{elapsed:.2f}s")
        table.add_row("Rate", f"{stats['total_words'] / elapsed:,.0f} words/s" if elapsed > 0 else "0 words/s")
        table.add_row("Size", f"{stats['file_size_kb']:.1f} KB")
        table.add_row("Output", stats["output_path"])
        console.print(table)
    else:
        print(f"[+] {stats['total_words']:,} candidates written to {stats['output_path']} "
              f"in {elapsed:.2f}s ({stats['total_words'] / elapsed:,.0f} words/s)")

    if args.inspect:
        try:
            with open(args.output, "r", encoding="utf-8", errors="ignore") as handle:
                print(f"[i] first {args.inspect} candidates:")
                for index, line in enumerate(handle):
                    if index >= args.inspect:
                        break
                    print(f"  {index + 1:03d}: {line.rstrip()}")
        except OSError as error:
            print(f"[!] could not read output: {error}")

    if not args.crack:
        return

    from pdf_recover import inspect_encryption

    if not os.path.exists(args.crack):
        raise SystemExit(f"Error: file not found: {args.crack}")
    info = inspect_encryption(args.crack)
    if not info.is_encrypted:
        print("[i] The target PDF is not encrypted - nothing to recover.")
        return
    print(f"[i] testing {stats['total_words']:,} candidates against {info.algorithm}")

    total = sum(1 for _ in open(args.output, "r", encoding="utf-8", errors="ignore"))
    candidates = iter_wordlist(args.output, mutate=False)
    output_path = args.crack_output
    if output_path is None:
        root, _ = os.path.splitext(args.crack)
        output_path = f"{root}_unlocked.pdf"

    signature = hashlib.sha256(
        f"{os.path.abspath(args.output)}:{os.path.getmtime(args.output)}".encode("utf-8")
    ).hexdigest()[:16]
    result = _execute_recovery(
        args.crack,
        candidates,
        total,
        output_path,
        f"{args.crack}.recover.json",
        signature,
        workers=args.workers,
        resume=not args.no_resume,
        quiet=args.quiet,
        check_owner=getattr(args, "check_owner", False),
    )
    if not result.success:
        sys.exit(2)


def _split_multi(raw):
    """Split a repeatable / comma-separated CLI value into clean strings."""
    if raw is None:
        return []
    items = raw if isinstance(raw, (list, tuple)) else [raw]
    values = []
    for item in items:
        values.extend(part.strip() for part in str(item).split(",") if part.strip())
    return values


def _unique_list(values):
    seen = set()
    result = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _smart_identity(args, detection):
    """Merge explicit identity flags with auto-detected values (flags win)."""
    names = _split_multi(getattr(args, "name", None))
    surnames = _split_multi(getattr(args, "surname", None))
    nicknames = _split_multi(getattr(args, "nick", None))
    pets = _split_multi(getattr(args, "pet", None))
    children = _split_multi(getattr(args, "child", None))
    emails = _split_multi(getattr(args, "email", None))
    phones = _split_multi(getattr(args, "phone", None))
    company = (getattr(args, "company", None) or "").strip() or None
    city = (getattr(args, "city", None) or "").strip() or None
    custom = _split_multi(getattr(args, "custom", None))
    identifiers = []

    if detection is not None:
        names = names or list(detection.names)
        surnames = surnames or list(detection.surnames)
        emails = _unique_list(emails + detection.emails)
        phones = _unique_list(phones + detection.phones)
        identifiers = list(detection.identifiers)
        custom = _unique_list(custom + detection.tokens + detection.identifiers)
        if not company and detection.companies:
            company = detection.companies[0]

    return {
        "names": names,
        "surnames": surnames,
        "nicknames": nicknames,
        "pets": pets,
        "children": children,
        "emails": emails,
        "phones": phones,
        "company": company,
        "city": city,
        "custom": custom,
        "identifiers": identifiers,
    }


def _collect_dates(args, detection):
    from pattern_builder import parse_dates

    raw = _split_multi(getattr(args, "date", None))
    if not raw and getattr(args, "dob", None):
        raw = [args.dob]
    if raw:
        try:
            return parse_dates(raw, getattr(args, "date_order", "auto"))
        except Exception as error:
            raise SystemExit(f"Error: {error}")
    if detection is not None:
        return list(detection.parsed_dates)
    return []


def _date_component_tokens(dates):
    tokens = []
    for day in dates:
        tokens.extend([
            f"{day.day:02d}{day.month:02d}{day.year:04d}",
            f"{day.year:04d}{day.month:02d}{day.day:02d}",
            f"{day.day}{day.month}{day.year:04d}",
            f"{day.day:02d}",
            f"{day.month:02d}",
            f"{day.year:04d}",
            f"{day.year % 100:02d}",
        ])
    return _unique_list(tokens)


def _render_detection(console, detection):
    """Show auto-detected hints (never decrypted values)."""
    rows = detection.summary_rows()
    if console:
        table = Table(title="🔎 Auto-detected hints", border_style="magenta")
        table.add_column("Field", style="bold white")
        table.add_column("Value", style="bold yellow")
        for label, value in rows:
            table.add_row(label, value)
        console.print(table)
        for note in detection.notes:
            console.print(f"[dim]• {note}[/dim]")
        return
    print("[i] Auto-detected hints:")
    for label, value in rows:
        print(f"    {label:14s}: {value}")
    for note in detection.notes:
        print(f"    • {note}")


def cli_smart(args):
    """
    Smart password generation + optional PDF crack.

    Two modes:
      * default: 34 pattern groups (dates, names, numbers, special chars,
        composites, PINs, phone/email, company/city, family/pet, reverse,
        keyboard, common passwords, case/leet) with zero required input.
      * explicit: ``--template`` / ``--preset`` / ``--compose`` builds only the
        exact pattern shapes the operator asks for, with full control over
        token order, separators, date formats, case and leet variants.
    """
    from auto_detect import detect_from_path
    from pattern_builder import (
        TOKEN_SPECS,
        PRESET_DESCRIPTIONS,
        PRESET_TEMPLATES,
        PatternError,
        build_options,
        compose_template,
        estimate_templates,
        parse_dates,
        token_lines,
        write_template_wordlist,
    )
    from pdf_recover import inspect_encryption

    console = Console() if Console else None

    # --- Optional auto-detect (filename + readable PDF metadata) -----------
    detection = None
    if getattr(args, "auto_detect", None) is not None:
        target = args.auto_detect or args.crack
        if not target:
            raise SystemExit(
                "Error: --auto-detect needs a PDF path, or combine it with --crack PDF."
            )
        if not os.path.exists(target):
            raise SystemExit(f"Error: file not found: {target}")
        detection = detect_from_path(target)
        if not args.quiet:
            _render_detection(console, detection)

    identity = _smart_identity(args, detection)
    dates = _collect_dates(args, detection)
    options = build_options(args)

    # --- Explicit templates / presets / interactive composer ---------------
    templates = []
    if getattr(args, "compose", False):
        try:
            composed = compose_template(
                console,
                {
                    "names": identity["names"],
                    "surnames": identity["surnames"],
                    "nicknames": identity["nicknames"],
                    "dates": [day.isoformat() for day in dates],
                },
            )
        except PatternError as error:
            raise SystemExit(f"Error: {error}")
        templates.append(composed["template"])
        identity["names"] = identity["names"] or composed["names"]
        identity["surnames"] = identity["surnames"] or composed["surnames"]
        identity["nicknames"] = identity["nicknames"] or composed["nicknames"]
        if not dates and composed["dates"]:
            dates = parse_dates(composed["dates"], args.date_order)
        if composed["date_formats"]:
            options.date_formats = composed["date_formats"]
        options.case_variants = options.case_variants or composed["case_variants"]
        options.leet = options.leet or composed["leet"]
        options.permute = options.permute or composed["permute"]

    templates.extend(getattr(args, "template", None) or [])

    if getattr(args, "template_file", None):
        try:
            with open(args.template_file, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        templates.append(line)
        except OSError as error:
            raise SystemExit(f"Error: cannot read template file: {error}")

    for preset in getattr(args, "preset", None) or []:
        if preset not in PRESET_TEMPLATES:
            raise SystemExit(
                f"Error: unknown preset '{preset}'. Available: "
                f"{', '.join(sorted(PRESET_TEMPLATES))}"
            )
        templates.extend(PRESET_TEMPLATES[preset])

    # --- Token registry listing (exit before generating anything) ---------
    if getattr(args, "list_tokens", False):
        for line in token_lines():
            print(line)
        print(f"[i] {len(TOKEN_SPECS)} tokens; "
              f"{len(PRESET_TEMPLATES)} presets: {', '.join(sorted(PRESET_TEMPLATES))}")
        for name, description in sorted(PRESET_DESCRIPTIONS.items()):
            print(f"    {name:20s} {description}")
        return

    # --- Build SmartProfile -------------------------------------------------
    custom_tokens = list(identity["custom"])
    if not templates:
        # Group mode: inject date components as tokens so date+name composites work.
        custom_tokens = _unique_list(custom_tokens + _date_component_tokens(dates))

    profile = SmartProfile(
        names=identity["names"],
        surnames=identity["surnames"],
        nicknames=identity["nicknames"],
        pet_names=identity["pets"],
        family_names=identity["children"],
        emails=identity["emails"],
        phones=identity["phones"],
        company=identity["company"],
        city=identity["city"],
        custom_tokens=custom_tokens,
        identifiers=identity["identifiers"],
    )

    # --- Select pattern groups --------------------------------------------
    selected = set(PATTERN_NAMES)
    if args.no_pattern:
        selected -= set(args.no_pattern)
    if args.pattern:
        unknown = set(args.pattern) - PATTERN_NAMES
        if unknown:
            raise SystemExit(
                f"Error: unknown pattern group(s): {', '.join(sorted(unknown))}. "
                f"Use --list-patterns to see valid names."
            )
        selected = set(args.pattern)

    # --- List patterns (exit before generating anything) -------------------
    if args.list_patterns:
        for g in PATTERN_GROUPS:
            mark = "✓" if g.name in selected else " "
            print(f"  [{mark}] {g.name:28s} - {g.description}")
        print(f"[i] {len(selected)}/{len(PATTERN_NAMES)} pattern groups enabled")
        return

    # --- Generate wordlist ------------------------------------------------
    if templates:
        try:
            estimated = estimate_templates(templates, profile, dates, options)
        except PatternError as error:
            raise SystemExit(f"Error: {error}")
        if console and not args.quiet:
            table = Table(title="🧩 Pattern Composer", border_style="magenta")
            table.add_column("Setting", style="bold white")
            table.add_column("Value", style="bold yellow")
            table.add_row("Templates", str(len(templates)))
            for index, template in enumerate(templates[:6], start=1):
                table.add_row(f"Pattern {index}", template)
            if len(templates) > 6:
                table.add_row("…", f"{len(templates) - 6} more")
            table.add_row("Dates", ", ".join(day.isoformat() for day in dates) or "—")
            table.add_row("Date formats", ", ".join(options.date_formats))
            table.add_row("Estimated candidates", f"{estimated:,}")
            table.add_row("Case / leet / permute",
                          f"{options.case_variants} / {options.leet} / {options.permute}")
            table.add_row("Length bounds", f"{options.min_len}–{options.max_len}")
            table.add_row("Profile tokens", f"{len(profile.all_name_tokens())}")
            console.print(table)
        started = time.perf_counter()
        try:
            if console and not args.quiet:
                with console.status("[magenta]Composing pattern candidates...[/magenta]"):
                    stats = write_template_wordlist(templates, profile, dates, options, args.output)
            else:
                stats = write_template_wordlist(templates, profile, dates, options, args.output)
        except PatternError as error:
            raise SystemExit(f"Error: {error}")
        elapsed = time.perf_counter() - started
        if not args.quiet:
            for warning in stats.get("warnings", []):
                print(f"[!] {warning}")
    else:
        swl = SmartWordlist(
            profile,
            groups=sorted(selected),
            min_len=max(1, args.min_len),
            max_len=max(args.min_len, args.max_len),
            max_candidates=getattr(args, "max_candidates", 0) or None,
        )
        if console and not args.quiet:
            est = swl.estimate()
            table = Table(title="🧠 Smart Pattern Engine", border_style="cyan")
            table.add_column("Setting", style="bold white")
            table.add_column("Value", style="bold yellow")
            table.add_row("Pattern groups", f"{len(selected)} enabled")
            table.add_row("Estimated candidates", f"{est:,}")
            table.add_row("Length bounds", f"{swl.min_len}–{swl.max_len}")
            table.add_row("Profile tokens", f"{len(profile.all_name_tokens())}")
            console.print(table)

        started = time.perf_counter()
        if console and not args.quiet:
            with console.status("[cyan]Generating smart wordlist...[/cyan]"):
                stats = swl.write_to_file(args.output)
        else:
            stats = swl.write_to_file(args.output)
        elapsed = time.perf_counter() - started

    if console and not args.quiet:
        table = Table(title="🎯 Smart Wordlist Results", border_style="green")
        table.add_column("Metric", style="bold white")
        table.add_column("Value", style="bold yellow")
        table.add_row("Candidates written", f"{stats['total_words']:,}")
        table.add_row("Duration", f"{elapsed:.2f}s")
        table.add_row("Rate", f"{stats['total_words'] / elapsed:,.0f} words/s" if elapsed > 0 else "0 words/s")
        table.add_row("Mean entropy", f"{stats['avg_entropy']:.1f} bits")
        table.add_row("Size", f"{stats['file_size_bytes'] / 1024:.1f} KB")
        table.add_row("Output", stats["output_path"])
        console.print(table)
    else:
        print(f"[+] {stats['total_words']:,} candidates written to {stats['output_path']} "
              f"in {elapsed:.2f}s ({stats['total_words'] / elapsed:,.0f} words/s)")

    if args.inspect:
        try:
            with open(args.output, "r", encoding="utf-8", errors="ignore") as handle:
                print(f"[i] first {args.inspect} candidates:")
                for index, line in enumerate(handle):
                    if index >= args.inspect:
                        break
                    print(f"  {index + 1:03d}: {line.rstrip()}")
        except OSError as error:
            print(f"[!] could not read output: {error}")

    # --- Optional crack ----------------------------------------------------
    if not args.crack:
        return

    if not os.path.exists(args.crack):
        raise SystemExit(f"Error: file not found: {args.crack}")
    info = inspect_encryption(args.crack)
    if not info.is_encrypted:
        print("[i] The target PDF is not encrypted - nothing to recover.")
        return
    print(f"[i] testing {stats['total_words']:,} candidates against {info.algorithm}")

    total = sum(1 for _ in open(args.output, "r", encoding="utf-8", errors="ignore"))
    candidates = iter_wordlist(args.output, mutate=False)
    output_path = args.crack_output
    if output_path is None:
        root, _ = os.path.splitext(args.crack)
        output_path = f"{root}_unlocked.pdf"

    signature = hashlib.sha256(
        f"{os.path.abspath(args.output)}:{os.path.getmtime(args.output)}".encode("utf-8")
    ).hexdigest()[:16]
    result = _execute_recovery(
        args.crack,
        candidates,
        total,
        output_path,
        f"{args.crack}.recover.json",
        signature,
        workers=args.workers,
        resume=not args.no_resume,
        quiet=args.quiet,
        check_owner=getattr(args, "check_owner", False),
    )
    if not result.success:
        sys.exit(2)


def _add_smart_parser(subparsers):
    sm = subparsers.add_parser(
        "smart",
        help="Smart password list generation (40+ patterns) with optional PDF crack",
        description=(
            "Generate a comprehensive smart wordlist using 40+ default patterns: "
            "years 1400-2026, months (1-12, jan-dec, january-december), days, "
            "names/surnames/nicknames/pet/family, special characters, numbers, "
            "PINs, phone/email, company/city, reverse, keyboard walks, common "
            "passwords, case/leet, and all composite combinations (date+name+"
            "number in every order). Zero required input - runs with defaults."
        ),
    )
    sm.add_argument("-o", "--output", default="smart_passwords.txt",
                    help="Output wordlist path (default: smart_passwords.txt)")
    sm.add_argument("--name", help="First name")
    sm.add_argument("--surname", help="Surname / family name")
    sm.add_argument("--nick", help="Nickname / alias")
    sm.add_argument("--email", help="Email address")
    sm.add_argument("--dob", metavar="DDMMYYYY|YYYY-MM-DD",
                    help="Date of birth (also injected as name-token date parts)")
    sm.add_argument("--phone", help="Phone number")
    sm.add_argument("--company", help="Employer / organization name")
    sm.add_argument("--city", help="City / location")
    sm.add_argument("--pet", action="append", help="Pet name (repeatable)")
    sm.add_argument("--child", action="append", help="Child / family name (repeatable)")
    sm.add_argument("--custom", action="append", help="Custom token (repeatable)")
    sm.add_argument("--min-len", type=int, default=1, help="Minimum candidate length")
    sm.add_argument("--max-len", type=int, default=64, help="Maximum candidate length")
    sm.add_argument("--max", dest="max_candidates", type=int, default=0,
                    help="Stop after N candidates (0 = all; recommended with profile fields)")
    sm.add_argument("--pattern", action="append",
                    help="Enable only these pattern groups (repeatable). Use --list-patterns to see names.")
    sm.add_argument("--no-pattern", action="append",
                    help="Disable these pattern groups (repeatable)")
    sm.add_argument("--list-patterns", action="store_true",
                    help="List all available pattern groups and exit")
    sm.add_argument("--list-tokens", action="store_true",
                    help="List every pattern-composer token, modifier and preset, then exit")

    # --- Pattern composer (explicit control) ------------------------------
    sm.add_argument("--template", action="append", metavar="TEMPLATE",
                    help="Exact pattern to expand, repeatable. Example: "
                         "'{name}{dd}_{mm}{surname}{yyyy}{special}'. "
                         "Runs instead of the 34 default groups.")
    sm.add_argument("--template-file", metavar="PATH",
                    help="Read one template per line (# comments allowed)")
    sm.add_argument("--preset", action="append", metavar="PRESET",
                    help="Built-in template preset: date, date-components, "
                         "name-date, name-date-special, initials (repeatable)")
    sm.add_argument("--compose", action="store_true",
                    help="Interactive pattern composer: choose tokens and their order")
    sm.add_argument("--date", action="append", metavar="DATE",
                    help="Date for date tokens, any format and repeatable: "
                         "14051996, 14-05-1996, 1996-05-14, '14 May 1996'")
    sm.add_argument("--date-format", action="append", metavar="FORMAT",
                    help="Layout(s) for {date}: ddmmyyyy, dd-mm-yyyy, yyyymmdd, "
                         "ddmonyyyy, or a strftime pattern. Comma-separate or repeat.")
    sm.add_argument("--date-order", choices=("auto", "dmy", "mdy", "ymd"), default="auto",
                    help="How to read ambiguous numeric dates (default: auto)")
    sm.add_argument("--separators", metavar="CHARS",
                    help="Characters used by {sep} (default: none, _ - . @)")
    sm.add_argument("--specials", metavar="CHARS",
                    help="Characters used by {special} (default: !@#$%%^&*()_-+=?.)")
    sm.add_argument("--numbers", metavar="LIST",
                    help="Comma list for {num} (default: '', 1, 12, 123, 1234, 007, 2024-2026)")
    sm.add_argument("--number-range", metavar="START:END[:WIDTH]",
                    help="Range for {n}; e.g. 0:9999 or 0:9999:4 (default 0:9999)")
    sm.add_argument("--case-variants", action="store_true",
                    help="Expand identity tokens to lower/UPPER/Cap/Title variants")
    sm.add_argument("--leet", action="store_true",
                    help="Expand identity tokens with leet-speak variants")
    sm.add_argument("--permute", action="store_true",
                    help="Emit every ordering of the template parts (max 6 parts)")
    sm.add_argument("--contains", action="append", metavar="FRAGMENT",
                    help="Only emit template candidates containing FRAGMENT (repeatable; hashcat PCFG contains= parity)")
    sm.add_argument("--auto-detect", nargs="?", const="", metavar="PDF",
                    help="Extract identity hints from the PDF filename and readable "
                         "metadata (use without a value to detect from --crack PDF)")

    sm.add_argument("--inspect", type=int, nargs="?", const=50, metavar="N",
                    help="Print first N candidates (default 50)")
    sm.add_argument("--crack", metavar="PDF", help="Immediately test list against this PDF")
    sm.add_argument("--crack-output", metavar="PDF", help="Decrypted output path for --crack")
    sm.add_argument("--workers", type=int, default=os.cpu_count() or 1,
                    help="Recovery workers for --crack (default: CPU count)")
    sm.add_argument("--no-resume", action="store_true", help="Ignore existing crack checkpoint")
    sm.add_argument("--check-owner", action="store_true",
                    help="Also test candidates as owner passwords (slower, ~half speed on R<=4)")
    sm.add_argument("-q", "--quiet", action="store_true", help="Minimal output")


def _crack_stream(pdf_path, candidates, output_path, workers, quiet=False):
    """Stream candidates into the recovery engine (shared by pcfg/rules)."""
    from pdf_recover import RecoveryEngine, extract_decrypted

    engine = RecoveryEngine(pdf_path, checkpoint_path=None)
    result = engine.recover(
        candidates,
        total=None,
        workers=max(1, workers or (os.cpu_count() or 1)),
        output_path=None,
    )
    if result.password:
        out = output_path or (pdf_path.rsplit(".", 1)[0] + "_unlocked.pdf")
        extract_decrypted(pdf_path, result.password, out)
        print(f"[+] Password recovered: {result.password!r} after {result.attempts:,} attempts")
        print(f"[+] Decrypted copy: {out}")
        return 0
    print("[-] Password not in candidate space (exit 2)")
    return 2


def cli_pcfg(args):
    """Train a PCFG from a corpus and generate candidates in probability order."""
    from pcfg_engine import PCFGError, train_pcfg_from_file, write_wordlist

    try:
        model = train_pcfg_from_file(args.corpus, weighted=args.weighted)
    except (OSError, PCFGError) as error:
        raise SystemExit(f"Error: {error}")

    if getattr(args, "knowledge", None):
        terms = []
        with open(args.knowledge, "r", encoding="utf-8", errors="ignore") as handle:
            terms = [line.strip() for line in handle if line.strip()]
        added = model.add_knowledge(terms, boost=args.knowledge_boost)
        print(f"[i] Injected {added} knowledge terms (boost={args.knowledge_boost})")

    if args.export_ruleset:
        written = model.export_hashcat_ruleset(args.export_ruleset)
        print(f"[+] Hashcat PCFG ruleset exported to {args.export_ruleset}: "
              f"{len(written)} files (use with: hashcat -a 4 <hash> {args.export_ruleset})")

    print(f"[i] Trained on {model.source_passwords:,} passwords; candidate space ~{model.estimate_space():,}")

    def candidates():
        generated = model.generate(
            max_candidates=args.max or 0,
            contains=args.contains or (),
            min_len=args.min_len,
            max_len=args.max_len,
        )
        yield from generated
        if args.markov:
            seen_train = []
            with open(args.corpus, "r", encoding="utf-8", errors="ignore") as handle:
                seen_train = [line.strip() for line in handle if line.strip()]
            model.markov_train(seen_train)
            yield from model.generate_markov(args.markov, seed=args.seed,
                                             min_len=args.min_len, max_len=args.max_len)
        if getattr(args, "neural", 0):
            # v3.1: tiny quantized neural sampler (pure-Python MLP) trained on
            # the same corpus; novel candidates after PCFG/Markov.
            from neural_sampler import QuantizedNeuralSampler

            with open(args.corpus, "r", encoding="utf-8", errors="ignore") as handle:
                train_words = [line.strip() for line in handle if line.strip()]
            sampler = QuantizedNeuralSampler(seed=args.seed)
            sampler.train(train_words, epochs=args.neural_epochs)
            sampler.quantize()
            yield from sampler.generate(args.neural, seed=args.seed,
                                        min_len=args.min_len, max_len=args.max_len)

    if args.crack:
        raise SystemExit(_crack_stream(args.crack, candidates(), args.crack_output, args.workers))
    count = write_wordlist(candidates(), args.output)
    print(f"[+] {count:,} PCFG candidates written to {args.output}")


def cli_rules(args):
    """Apply a hashcat-style rule file / built-in ruleset to a wordlist."""
    from mangling_engine import (
        ManglingError,
        apply_rules_stream,
        builtin_ruleset,
        parse_rules_file,
    )

    try:
        if args.ruleset:
            rules = builtin_ruleset(args.ruleset)
        elif args.rules_file:
            rules = parse_rules_file(args.rules_file)
        else:
            raise SystemExit("Error: pass --ruleset NAME or -r RULEFILE (see --list-rulesets)")
        with open(args.wordlist, "r", encoding="utf-8", errors="ignore") as handle:
            words = [line.rstrip("\n") for line in handle if line.strip()]
    except (OSError, ManglingError) as error:
        raise SystemExit(f"Error: {error}")

    def candidates():
        yield from apply_rules_stream(words, rules, min_len=args.min_len, max_len=args.max_len)

    limited = itertools.islice(candidates(), args.max) if args.max else candidates()
    if args.crack:
        raise SystemExit(_crack_stream(args.crack, limited, args.crack_output, args.workers))
    count = 0
    with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
        for candidate in limited:
            handle.write(candidate + "\n")
            count += 1
    print(f"[+] {count:,} mangled candidates written to {args.output} ({len(rules)} rules)")


def cli_forensics(args):
    """Deep forensic audit: signatures, active content, compliance, PQC."""
    import json as _json

    from pdf_forensics import analyze_pdf, to_sarif

    report = analyze_pdf(args.file, password=args.password)
    data = report.to_dict()

    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as handle:
            _json.dump(to_sarif(report), handle, indent=2)
        print(f"[+] SARIF report written to {args.sarif}")
    if args.json:
        payload = _json.dumps(data, indent=2)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(payload)
        else:
            print(payload)
        return

    enc = data["encryption"] or {}
    print(f"PDF forensics: {args.file}")
    print(f"  Version {data['header_version'] or '?'} | pages {data['page_count']} | "
          f"size {data['file_size']:,} bytes | incremental updates {data['structure'].get('incremental_updates', 0)}")
    print(f"  Encryption: {enc.get('algorithm', 'none')} (V={enc.get('version')} R={enc.get('revision')})")
    print(f"  Signatures: {len(data['signatures'])} | PDF/A declared: {bool(data['compliance'].get('pdf_a'))} | "
          f"ML-DSA present: {bool(data['quantum'].get('ml_dsa_present'))}")
    print(f"  Risk score: {data['risk_score']}/100 (grade {data['grade']})")
    if getattr(args, "verapdf", False):
        from external_tools import run_verapdf

        vera = run_verapdf(args.file)
        if vera is None:
            print("  veraPDF: not installed (set $VERAPDF or install veraPDF for byte-level PDF/A-UA checks)")
        else:
            print(f"  veraPDF ({vera.get('profile')}): passed={vera.get('passed')} "
                  f"errors={vera.get('errors')} executable={vera.get('executable')}")
    for finding in report.findings:
        print(f"  [{finding.severity.upper():8s}] {finding.id}: {finding.title}")
        print(f"             {finding.detail}")
        if finding.recommendation:
            print(f"             -> {finding.recommendation}")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            _json.dump(data, handle, indent=2)


def cli_corpus(args):
    """Ingest wordlists into a disk-backed dedup corpus (v3.1)."""
    from corpus_manager import CorpusManager

    manager = CorpusManager(getattr(args, "db", None) or None)
    try:
        for path in args.files or []:
            stats = manager.ingest(path, label=path)
            print(f"[+] {path}: {stats['added']:,} added, {stats['duplicates']:,} duplicates "
                  f"(total {stats['total']:,})")
        if getattr(args, "stats", False) or not args.files:
            print(f"[i] Corpus size: {len(manager):,} unique passwords; sources: {len(manager.sources())}")
            for record in manager.sources():
                print(f"    - {record.get('label', '')}: +{record.get('added', 0):,} "
                      f"sha256={str(record.get('sha256', ''))[:16]}…")
        if getattr(args, "export", None):
            count = manager.export(args.export, max_candidates=args.max or 0)
            print(f"[+] Exported {count:,} candidates to {args.export}")
    finally:
        manager.close()


def cli_ranked(args):
    """Merge candidate sources by estimated guess number (KAPSM-style, v3.1)."""
    from ranked_stream import write_ranked

    sources = {}
    for path in args.sources or []:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            sources[path] = [line.rstrip("\n") for line in handle if line.strip()]
    if not sources:
        raise SystemExit("Error: pass at least one source wordlist")
    count = write_ranked(sources, args.output, max_candidates=args.max or 0)
    print(f"[+] {count:,} ranked candidates written to {args.output} "
          f"(weakest/most-likely first, from {len(sources)} source(s))")
    if getattr(args, "crack", None):
        with open(args.output, "r", encoding="utf-8") as handle:
            candidates = (line.rstrip("\n") for line in handle)
        raise SystemExit(_crack_stream(args.crack, candidates, args.crack_output, args.workers))


def cli_benchmark(args):
    """Measure validator/generation rates for the 2030 projection model."""
    import json as _json

    from benchmark_harness import full_benchmark

    report = full_benchmark(getattr(args, "pdf", None), samples=args.samples or 100)
    if getattr(args, "json", False) or getattr(args, "output", None):
        payload = _json.dumps(report, indent=2)
        if getattr(args, "output", None):
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(payload)
            print(f"[+] Benchmark report written to {args.output}")
        else:
            print(payload)
        return
    print("[i] Growth model:", report["growth_model"])
    if "validator" in report:
        v = report["validator"]
        print(f"[i] Validator ({v['algorithm']}, {v['mode']}): "
              f"{v['checks_per_second_single_core']}/s single core over {v['samples']} samples")
    gen = report["generation"]
    print(f"[i] Smart generation sample: {gen['words_per_second']} words/s")


def cli_archive(args):
    """Export PDF/A-4 via Ghostscript when available (v3.1)."""
    from external_tools import ArchiveExportError, export_pdf_a4

    try:
        result = export_pdf_a4(args.file, args.output)
    except ArchiveExportError as error:
        raise SystemExit(f"Error: {error}")
    print(f"[+] PDF/A-4 export written to {result['output']} via {result['executable']}")


def cli_export_hash(args):
    """Export the $pdf$ hash line + suggested hashcat mode for a PDF."""
    from hashcat_bridge import BridgeError, build_hashcat_command, command_to_string, extract_pdf_hash, find_tool

    try:
        mode, line, _fields = extract_pdf_hash(args.file)
    except BridgeError as error:
        raise SystemExit(f"Error: {error}")
    print(f"[i] hashcat mode: {mode}")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(line + "\n")
        print(f"[+] Hash written to {args.output}")
    else:
        print(line)
    if getattr(args, "hashcat_wordlist", None):
        hash_file = args.output or "<hashfile>"
        argv = build_hashcat_command(args.file, hash_file, wordlist=args.hashcat_wordlist, attack="dictionary")
        tool = find_tool("hashcat")
        print(f"[i] hashcat found: {tool or 'NOT FOUND (install hashcat for GPU attacks; native engine otherwise)'}")
        print(f"[i] Suggested command: {command_to_string(argv)}")


def main():
    parser = argparse.ArgumentParser(
        prog="destroyer-pdf",
        description="Destroyer PDF Security Suite: Modern Auditing & Hardening",
    )
    parser.add_argument("--version", action="version", version=f"destroyer-pdf {VERSION}")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Audit subcommand
    audit_parser = subparsers.add_parser("audit", help="Audit PDF security posture and CVE risks")
    audit_parser.add_argument("file", help="Path to PDF file to audit")
    audit_parser.add_argument("-p", "--password", help="Optional password to verify decryption")
    audit_parser.add_argument("--json", action="store_true", help="Output in structured JSON format")

    # Encrypt subcommand
    encrypt_parser = subparsers.add_parser("encrypt", help="Apply AES-256 encryption & permission hardening")
    encrypt_parser.add_argument("-i", "--input", required=True, help="Input PDF file path")
    encrypt_parser.add_argument("-o", "--output", required=True, help="Output PDF file path")
    encrypt_parser.add_argument("-p", "--password", help="User password")
    encrypt_parser.add_argument("-op", "--owner-password", help="Owner / Admin password")
    encrypt_parser.add_argument("-sp", "--source-password", help="Current password if input is already encrypted")
    encrypt_parser.add_argument("--no-print", action="store_true", help="Restrict printing")
    encrypt_parser.add_argument("--no-copy", action="store_true", help="Restrict copying / text extraction")
    encrypt_parser.add_argument("--allow-modify", action="store_true", help="Allow modifying contents")
    encrypt_parser.add_argument("--no-annotations", action="store_true", help="Restrict comments and annotations")
    encrypt_parser.add_argument("--no-forms", action="store_true", help="Restrict form filling")
    encrypt_parser.add_argument("--algorithm", choices=("AES-256", "AES-128"), default="AES-256",
                                help="Encryption algorithm (AES-128 is legacy and requires --allow-legacy)")
    encrypt_parser.add_argument("--allow-legacy", action="store_true",
                                help="Allow legacy algorithms (AES-128); AES-256 R6 is the 2030-safe default")
    encrypt_parser.add_argument("--no-preserve-structure", action="store_true",
                                help="Copy pages only instead of preserving structure/attachments/forms")

    # Password check subcommand (v3.0: NIST guess-number model)
    pwd_parser = subparsers.add_parser("check-password", help="NIST SP 800-63B-4 strength assessment (guess-number model, blocklist, crack-time projections)")
    pwd_parser.add_argument("password", help="Password string to analyze")
    pwd_parser.add_argument("--json", action="store_true", help="Structured JSON output")
    pwd_parser.add_argument("--breached-file", metavar="PATH",
                            help="Plaintext breached corpus to check against (offline)")
    pwd_parser.add_argument("--hibp", action="store_true",
                            help="Also check Have I Been Pwned via k-anonymity (network; only 5-char SHA-1 prefix sent)")

    # PCFG generation subcommand (v3.0)
    pcfg_parser = subparsers.add_parser("pcfg", help="Train a PCFG on a corpus and generate candidates in probability order")
    pcfg_parser.add_argument("corpus", help="Training corpus, one password per line")
    pcfg_parser.add_argument("-o", "--output", default="pcfg_candidates.txt", help="Output wordlist (default: pcfg_candidates.txt)")
    pcfg_parser.add_argument("--max", type=int, default=0, help="Stop after N candidates (0 = exhaust model space)")
    pcfg_parser.add_argument("--contains", action="append", metavar="FRAG", help="Only emit candidates containing FRAG (repeatable)")
    pcfg_parser.add_argument("--knowledge", metavar="FILE", help="External knowledge/profile terms to inject (one per line)")
    pcfg_parser.add_argument("--knowledge-boost", type=int, default=50, help="Pseudo-count boost for knowledge terms (default 50)")
    pcfg_parser.add_argument("--weighted", action="store_true", help="Corpus lines are count:password")
    pcfg_parser.add_argument("--export-ruleset", metavar="DIR", help="Also export a hashcat -a 4 PCFG ruleset directory")
    pcfg_parser.add_argument("--markov", type=int, default=0, metavar="N", help="Append N novel Markov-generated candidates")
    pcfg_parser.add_argument("--neural", type=int, default=0, metavar="N", help="Append N candidates from a tiny quantized neural sampler trained on the corpus")
    pcfg_parser.add_argument("--neural-epochs", type=int, default=10, help="Neural sampler training epochs (default 10)")
    pcfg_parser.add_argument("--seed", type=int, default=0, help="Seed for Markov generation (default 0)")
    pcfg_parser.add_argument("--min-len", type=int, default=1)
    pcfg_parser.add_argument("--max-len", type=int, default=64)
    pcfg_parser.add_argument("--crack", metavar="PDF", help="Test generated candidates against this PDF")
    pcfg_parser.add_argument("--crack-output", metavar="PDF", help="Decrypted output path for --crack")
    pcfg_parser.add_argument("--workers", type=int, default=os.cpu_count() or 1)

    # Mangling rules subcommand (v3.0)
    rules_parser = subparsers.add_parser("rules", help="Apply hashcat-style mangling rules to a wordlist")
    rules_parser.add_argument("wordlist", help="Base wordlist, one word per line")
    rules_parser.add_argument("-r", "--rules-file", metavar="FILE", help="Hashcat .rule file to apply")
    rules_parser.add_argument("--ruleset", metavar="NAME", help="Built-in ruleset: best66-lite, rockyou-lite, years, minimal")
    rules_parser.add_argument("-o", "--output", default="mangled_candidates.txt", help="Output wordlist (default: mangled_candidates.txt)")
    rules_parser.add_argument("--max", type=int, default=0, help="Stop after N candidates (0 = all)")
    rules_parser.add_argument("--min-len", type=int, default=1)
    rules_parser.add_argument("--max-len", type=int, default=64)
    rules_parser.add_argument("--crack", metavar="PDF", help="Test mangled candidates against this PDF")
    rules_parser.add_argument("--crack-output", metavar="PDF", help="Decrypted output path for --crack")
    rules_parser.add_argument("--workers", type=int, default=os.cpu_count() or 1)

    # Deep forensics subcommand (v3.0)
    for_parser = subparsers.add_parser("forensics", help="Deep PDF forensics: signatures, active content, PDF/A-UA-PAdES-PQC compliance, PII exposure")
    for_parser.add_argument("file", help="Path to PDF file")
    for_parser.add_argument("-p", "--password", help="Document password (your own document) for content inspection")
    for_parser.add_argument("--json", action="store_true", help="Structured JSON report")
    for_parser.add_argument("--sarif", metavar="FILE", help="Also write a SARIF 2.1.0 report for CI")
    for_parser.add_argument("--verapdf", action="store_true",
                            help="Also run veraPDF (when installed) for byte-level PDF/A-UA verdicts")
    for_parser.add_argument("-o", "--output", help="Write JSON report to this file")

    # Hashcat bridge subcommand (v3.0)
    hash_parser = subparsers.add_parser("export-hash", help="Export $pdf$ hash line for hashcat (modes 10400/10500/10600/10700) or John")
    hash_parser.add_argument("file", help="Path to encrypted PDF")
    hash_parser.add_argument("-o", "--output", help="Write hash line to file instead of stdout")
    hash_parser.add_argument("--command", dest="hashcat_wordlist", metavar="WORDLIST",
                             help="Print a ready hashcat dictionary-attack command using WORDLIST")

    # Authorized recovery subcommand
    rec = subparsers.add_parser(
        "recover",
        help="Recover a forgotten PDF password for a document you own/are authorized to access",
        description=(
            "Targeted, parallel PDF password recovery. Intended for your own "
            "documents (e-PAN, e-Aadhaar, bank statements, etc.)."
        ),
    )
    rec.add_argument("file", help="Path to the encrypted PDF file")
    rec.add_argument("-o", "--output", help="Decrypted output path (default: <name>_unlocked.pdf)")
    rec.add_argument("--auto", action="store_true",
                     help="Smart preset: DOB date sweep, filename identifiers, common passwords, 4-digit PINs")
    rec.add_argument("--dates", metavar="START:END",
                     help="Date sweep range, e.g. 1900-01-01:today or 1940-01-01:2010-12-31")
    rec.add_argument("--date-formats", metavar="LIST",
                     help="Comma list of date formats (aliases or strftime), default: %s"
                          % ",".join(DEFAULT_DATE_FORMATS))
    rec.add_argument("--mask", action="append", metavar="PATTERN",
                     help="Mask, e.g. '?u?l?l?l?d?d?d?d' or '19?d?d' (repeatable)")
    rec.add_argument("--numbers", metavar="START:END", help="Numeric range, e.g. 0:999999")
    rec.add_argument("--width", type=int, help="Zero-pad numeric ranges to this width")
    rec.add_argument("--prefix", help="Prefix applied to every numeric candidate")
    rec.add_argument("--suffix", help="Suffix applied to every numeric candidate")
    rec.add_argument("--pins", action="store_true", help="Try all 4-digit PINs")
    rec.add_argument("--pins6", action="store_true", help="Try all 6-digit PINs (1,000,000 candidates)")
    rec.add_argument("--common", action="store_true", help="Try common weak passwords")
    rec.add_argument("--wordlist", metavar="PATH", help="Wordlist file with one base word per line")
    rec.add_argument("--no-mutate", action="store_true", help="Do not mutate wordlist entries")
    rec.add_argument("--word-suffixes", metavar="LIST",
                     help="Comma list of suffixes for wordlist mutations")
    rec.add_argument("--templates", action="append", metavar="TEMPLATE",
                     help="Template with {name}/{dob}/{yyyy}/{yy}/{mm}/{dd}, e.g. '{name}{dd}{mm}'")
    rec.add_argument("--name", action="append", help="Name value for templates (repeatable)")
    rec.add_argument("--dob", metavar="YYYY-MM-DD", help="Known date of birth for template expansion")
    rec.add_argument("--year", help="Known year for template expansion")
    rec.add_argument("--seed", action="append",
                     help="Extra literal seed (PAN, coupon number, nickname...) (repeatable)")
    rec.add_argument("--profile", metavar="JSON",
                     help="Target profile JSON for the Destroyer wordlist engine")
    rec.add_argument("--surname", help="Target surname for profile generation")
    rec.add_argument("--nick", help="Target nickname / alias for profile generation")
    rec.add_argument("--email", help="Target email for profile generation")
    rec.add_argument("--phone", help="Target phone number for profile generation")
    rec.add_argument("--company", help="Employer / organization name")
    rec.add_argument("--company-acronym", help="Organization acronym")
    rec.add_argument("--department", help="Department name (e.g. IT, Finance)")
    rec.add_argument("--city", help="City / location token")
    rec.add_argument("--team", help="Sports team / affiliation token")
    rec.add_argument("--keyword", action="append", help="Additional keyword (repeatable)")
    rec.add_argument("--pet", action="append", help="Pet name (repeatable)")
    rec.add_argument("--child", action="append", help="Child name (repeatable)")
    rec.add_argument("--handle", action="append", help="Username / handle (repeatable)")
    rec.add_argument("--gen-mode", choices=("fast", "standard", "deep", "passphrase"),
                     default="standard", help="Wordlist generation depth (default: standard)")
    rec.add_argument("--leet", choices=("off", "light", "standard"), default="light",
                     help="Leetspeak mutation depth (default: light)")
    rec.add_argument("--min-len", type=int, default=1,
                     help="Minimum candidate length for profile output (default 1)")
    rec.add_argument("--max-len", type=int, default=64,
                     help="Maximum candidate length for profile output (default 64)")
    rec.add_argument("--no-corporate", action="store_true",
                     help="Disable corporate/seasonal rollover candidates")
    rec.add_argument("--nist", action="store_true",
                     help="Enforce NIST SP 800-63B minimum length for profile candidates")
    rec.add_argument("-w", "--workers", type=int, default=os.cpu_count() or 1,
                     help="Worker processes (default: CPU count=%s)" % (os.cpu_count() or 1))
    rec.add_argument("--chunk-size", type=int, default=2000, help="Candidates per worker task")
    rec.add_argument("--limit", type=int, help="Stop after this many candidates")
    rec.add_argument("--checkpoint", help="Checkpoint file (default: <pdf>.recover.json)")
    rec.add_argument("--no-checkpoint", action="store_true", help="Disable checkpointing")
    rec.add_argument("--no-resume", action="store_true", help="Ignore an existing checkpoint")
    rec.add_argument("--dry-run", action="store_true", help="Show the candidate space without testing")
    rec.add_argument("--check-owner", action="store_true",
                     help="Also test candidates as owner passwords (slower, ~half speed on R<=4)")
    rec.add_argument("-q", "--quiet", action="store_true", help="Minimal output")

    # Smart subcommand
    _add_smart_parser(subparsers)

    # Strong password generation subcommand
    gen = subparsers.add_parser("generate", help="Generate strong random passwords or passphrases")
    gen.add_argument("-l", "--length", type=int, default=20, help="Password length (default 20)")
    gen.add_argument("-n", "--count", type=int, default=1, help="How many passwords (default 1)")
    gen.add_argument("--no-symbols", action="store_true", help="Letters and digits only")
    gen.add_argument("--allow-ambiguous", action="store_true",
                     help="Keep look-alike characters (O/0, l/1, ...)")
    gen.add_argument("--passphrase", action="store_true", help="Diceware-style word passphrase")
    gen.add_argument("-W", "--words", type=int, default=5, help="Words per passphrase (default 5)")
    gen.add_argument("--separator", default="-", help="Passphrase word separator (default '-')")
    gen.add_argument("--no-number", action="store_true", help="Passphrase without trailing number")
    gen.add_argument("--lower", action="store_true", help="Passphrase words in lowercase")
    gen.add_argument("-o", "--output", help="Write passwords to a file (one per line)")
    gen.add_argument("-q", "--quiet", action="store_true", help="Print passwords only")

    # Targeted wordlist generation subcommand
    wl = subparsers.add_parser(
        "wordlist",
        help="Generate a targeted wordlist from a person/organization profile",
        description=(
            "Destroyer wordlist engine: build a ranked candidate list from target "
            "details (name, DOB, phone, company...) or a JSON profile, then "
            "optionally test it against a PDF immediately."
        ),
    )
    wl.add_argument("-p", "--profile", metavar="JSON", help="Target profile JSON")
    wl.add_argument("-o", "--output", default="passwords.txt",
                    help="Output wordlist path (default: passwords.txt)")
    wl.add_argument("--name", help="First name")
    wl.add_argument("--surname", help="Surname")
    wl.add_argument("--nick", help="Nickname / alias")
    wl.add_argument("--email", help="Email address")
    wl.add_argument("--dob", metavar="DDMMYYYY|YYYY-MM-DD", help="Date of birth")
    wl.add_argument("--phone", help="Phone number")
    wl.add_argument("--company", help="Employer / organization")
    wl.add_argument("--company-acronym", help="Organization acronym")
    wl.add_argument("--department", help="Department")
    wl.add_argument("--city", help="City / location")
    wl.add_argument("--team", help="Sports team / affiliation")
    wl.add_argument("--keyword", action="append", help="Additional keyword (repeatable)")
    wl.add_argument("--pet", action="append", help="Pet name (repeatable)")
    wl.add_argument("--child", action="append", help="Child name (repeatable)")
    wl.add_argument("--handle", action="append", help="Username / handle (repeatable)")
    wl.add_argument("-m", "--gen-mode", choices=("fast", "standard", "deep", "passphrase"),
                    default="standard", help="Generation depth (default: standard)")
    wl.add_argument("--leet", choices=("off", "light", "standard"), default="light",
                    help="Leetspeak mutation depth (default: light)")
    wl.add_argument("--min-len", type=int, default=1, help="Minimum candidate length")
    wl.add_argument("--max-len", type=int, default=64, help="Maximum candidate length")
    wl.add_argument("--no-corporate", action="store_true",
                    help="Disable corporate/seasonal rollover candidates")
    wl.add_argument("--nist", action="store_true", help="Enforce NIST SP 800-63B length")
    wl.add_argument("--save-profile", metavar="JSON", help="Save the merged profile as JSON")
    wl.add_argument("--inspect", type=int, nargs="?", const=50, metavar="N",
                    help="Print the first N candidates (default 50)")
    wl.add_argument("--crack", metavar="PDF", help="Immediately test the list against this PDF")
    wl.add_argument("--crack-output", metavar="PDF", help="Decrypted output path for --crack")
    wl.add_argument("--workers", type=int, default=os.cpu_count() or 1,
                    help="Recovery workers for --crack (default: CPU count)")
    wl.add_argument("--no-resume", action="store_true", help="Ignore an existing crack checkpoint")
    wl.add_argument("--check-owner", action="store_true",
                    help="Also test candidates as owner passwords (slower, ~half speed on R<=4)")
    wl.add_argument("-q", "--quiet", action="store_true", help="Minimal output")

    # Corpus manager (v3.1)
    corpus_parser = subparsers.add_parser("corpus", help="Ingest wordlists into a disk-backed dedup corpus (streaming, >2M entries)")
    corpus_parser.add_argument("files", nargs="*", help="Wordlist/corpus files to ingest (.gz supported)")
    corpus_parser.add_argument("--db", metavar="PATH", help="Corpus SQLite DB path (default: temporary)")
    corpus_parser.add_argument("--export", metavar="FILE", help="Export deduped corpus to this file")
    corpus_parser.add_argument("--max", type=int, default=0, help="Export cap (0 = all)")
    corpus_parser.add_argument("--stats", action="store_true", help="Print corpus/source statistics")

    # Ranked merge (v3.1)
    ranked_parser = subparsers.add_parser("ranked", help="Merge wordlists ordered by estimated guess number (weakest first)")
    ranked_parser.add_argument("sources", nargs="+", help="Source wordlist files to merge")
    ranked_parser.add_argument("-o", "--output", default="ranked_candidates.txt", help="Output (default: ranked_candidates.txt)")
    ranked_parser.add_argument("--max", type=int, default=0, help="Stop after N candidates (0 = all)")
    ranked_parser.add_argument("--crack", metavar="PDF", help="Test ranked candidates against this PDF")
    ranked_parser.add_argument("--crack-output", metavar="PDF", help="Decrypted output path for --crack")
    ranked_parser.add_argument("--workers", type=int, default=os.cpu_count() or 1)

    # Benchmark (v3.1)
    bench_parser = subparsers.add_parser("benchmark", help="Measure validator/generation rates vs the 2030 projection model")
    bench_parser.add_argument("pdf", nargs="?", help="Optional encrypted PDF to benchmark the native validator on")
    bench_parser.add_argument("--samples", type=int, default=100, help="Validator samples (default 100)")
    bench_parser.add_argument("--json", action="store_true", help="Structured JSON report")
    bench_parser.add_argument("-o", "--output", help="Write JSON report to this file")

    # PDF/A-4 archive export (v3.1)
    arch_parser = subparsers.add_parser("archive", help="Export PDF/A-4 archival copy via Ghostscript (when installed)")
    arch_parser.add_argument("file", help="Source PDF")
    arch_parser.add_argument("-o", "--output", required=True, help="Output PDF/A-4 PDF path")

    args = parser.parse_args()

    if args.command == "audit":
        cli_audit(args)
    elif args.command == "encrypt":
        cli_encrypt(args)
    elif args.command == "recover":
        cli_recover(args)
    elif args.command == "generate":
        cli_generate(args)
    elif args.command == "wordlist":
        cli_wordlist(args)
    elif args.command == "smart":
        cli_smart(args)
    elif args.command == "check-password":
        cli_password_check(args)
    elif args.command == "pcfg":
        cli_pcfg(args)
    elif args.command == "rules":
        cli_rules(args)
    elif args.command == "forensics":
        cli_forensics(args)
    elif args.command == "export-hash":
        cli_export_hash(args)
    elif args.command == "corpus":
        cli_corpus(args)
    elif args.command == "ranked":
        cli_ranked(args)
    elif args.command == "benchmark":
        cli_benchmark(args)
    elif args.command == "archive":
        cli_archive(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
