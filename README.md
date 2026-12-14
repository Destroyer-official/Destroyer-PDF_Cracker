<div align="center">

# 🛡️ Destroyer PDF Security Suite

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Standard: ISO 32000-2](https://img.shields.io/badge/Standard-ISO%2032000--2%20(PDF%202.0)-green.svg)](https://www.iso.org/standard/75839.html)
[![Tests](https://img.shields.io/badge/Tests-31%20passed-brightgreen.svg)]()

**PDF security auditing · AES-256 hardening · authorized password recovery · smart wordlist generation · strong credential generation**

</div>

---

## 📖 Overview

Destroyer is a production-oriented Python suite for working with password-protected PDFs. It combines five tools in one CLI:

| Command | Purpose |
|---|---|
| `audit` | Inspect encryption strength, permissions, metadata leakage and active-content (PDFex/CVE) risks |
| `encrypt` | Re-encrypt documents with modern AES-256 (Revision 6) and granular permission flags |
| `recover` | Recover a forgotten password for a document you own — parallel, checkpointed, auto-decrypting |
| `smart` | Generate a targeted password list from **34 pattern groups / 40+ sub-patterns** (zero required input) |
| `wordlist` | Generate a ranked wordlist from a target profile (JSON or CLI fields), optionally crack immediately |
| `generate` | Create cryptographically strong random passwords or Diceware-style passphrases |
| `check-password` | Rate any passphrase against dictionary/brute-force resistance (Shannon entropy) |

A fast Rich-based TUI (`destroyer_tui.py`) wraps every command in an interactive menu, and a Ghostty terminal preset is included for the best rendering experience.

> [!IMPORTANT]
> **Authorized use only.** Recovery and wordlist features are intended for documents you own or are explicitly authorized to access — for example your own e-PAN, e-Aadhaar, Form 16, or bank-statement PDFs. Do not use this suite to bypass access controls on third-party data.

---

## ✨ Key features

### Security audit (`pdf_auditor.py`)
- Identifies encryption version/revision and grades the cryptographic posture (RC4-40/128 → critical, AES-128 → legacy, AES-256 R5/R6 → strong).
- Decodes the ISO 32000 `/P` permission integer into readable flags (printing, copying, modification, annotations, form filling, page assembly…).
- Detects unencrypted metadata (`/EncryptMetadata`), advisory-only restrictions, and embedded JavaScript.
- Scans attack surface: `/Launch` actions, `/SubmitForm` exfiltration endpoints (PDFex / CVE-2019-18958), `/URI` beacons, embedded files.
- Human dashboards or machine-readable `--json` for CI/CD pipelines.

### AES-256 hardening (`pdf_encryptor.py`)
- ISO 32000-2 AES-256 encryption with masked passphrase prompts (`getpass`) and entropy warnings before writing.
- Granular permissions: `--no-print`, `--no-copy`, `--allow-modify`, `--no-annotations`, `--no-forms`.
- Re-encrypts already-encrypted files via `--source-password`.

### Authorized recovery (`pdf_recover.py` + `password_forge.py`)
Candidate sources (combinable in one run):
- **Date sweeps** — any range, 13+ formats (`ddmmyyyy`, `ddmmyy`, `yyyymmdd`, `dd-mm-yyyy`, `dd/mm/yyyy`, `dd.mm.yyyy`, `ddmonyyyy`, raw `strftime` patterns…).
- **Masks** (`?d ?l ?u ?a ?s ?h ?p`, e.g. `?u?l?l?l?d?d?d?d`, `19?d?d`), **numeric ranges** with padding/prefix/suffix, 4/6-digit PIN spaces.
- **Templates** (`{name}{dd}{mm}{yyyy}`, `{name}{yyyy}`…) fed by `--name/--dob/--year`.
- **Wordlists** with mutations (case, leetspeak, year/symbol suffixes) or `--no-mutate`.
- **Target profiles** (JSON or CLI fields) via the Destroyer wordlist engine — exact DOB layouts first, then PCFG/mangling/passphrase candidates.
- **Seeds & identifiers** — PAN/coupon numbers auto-extracted from filenames, plus `--seed` literals and common-password lists.
- `--auto` preset: DOB sweep 1900 → today (8 formats) + filename identifiers + common passwords + 4-digit PINs.

Engine properties:
- **Native fast validator** for Revision 2–4 files (hashlib MD5 + PyCryptodome ARC4, ISO 32000 Algorithms 3.5/3.7; every hit confirmed with pypdf) — **~12,800 tries/s on 4 cores** vs ~4,500–5,000/s via pypdf alone. Revision 5/6 files use the pypdf path.
- Multiprocessing worker pool (default: CPU count), 10,000-candidate chunks, live Rich progress with rate/ETA.
- Checkpointing with signature-validated resume (`<pdf>.recover.json`); successful runs clean up and write `<name>_unlocked.pdf` automatically.
- `--check-owner` opt-in: also test candidates as *owner* passwords (≈half fast-path speed).
- Exit codes: `0` = password found, `2` = not in tested space.

### Smart pattern engine (`smart_patterns.py` / `smart`)
Generates every plausible combination by default — **no input required** — and lets users prune to exactly what they need:
- Atomic pools: years **1400–2026**, months (`1–12`, `jan–dec`, `january–december`), days, names/surnames/nicknames/pets/family, special characters, numbers, PINs, phone/email fragments, company/city, reversed names, keyboard walks, common passwords, custom tokens.
- Case + leet variants of every token; composites in **every order** (`date+name+number` and all permutations) with separators `- _ @ .`, space, or none.
- Full-date layouts: `14051996`, `14-05-1996`, `14/05/1996`, `14 May 1996`, `1996-05-14`, short forms…
- `--pattern` (keep only) / `--no-pattern` (drop), `--list-patterns`, length shaping, `--max N` bound, deduped streaming output (~340k–450k words/s).

### Strong credential generation (`generate` / `check-password`)
- `secrets`-based random passwords (length, symbols, ambiguous-character filtering, batch counts, file output).
- Diceware-style passphrases from an embedded corpus, with entropy estimates.
- Shannon-entropy rating for any passphrase, shared by `encrypt` warnings and `generate` tables.

### Terminal UI & Ghostty
- `python destroyer_tui.py` — menu-driven launcher for all commands (smart crack, recover, wordlist, generate, audit, encrypt, check-password, list patterns). Runs in any modern terminal.
- `configs/ghostty/config` — production [Ghostty](https://ghostty.org) preset: GPU rendering, Tokyo Night theme, JetBrains Mono, 10M-line scrollback, split/tab keybinds, `Ctrl+Shift+R` launches the TUI.

---

## 🚀 Installation

Requirements: **Python ≥ 3.10**.

```bash
git clone https://github.com/Destroyer-official/Destroyer-PDF_Cracker.git
cd Destroyer-PDF_Cracker

# Option A — run in place
pip install -r requirements.txt

# Option B — install as a package (adds `destroyer-pdf` and `destroyer-tui` commands)
pip install .
```

Docker:

```bash
docker build -t destroyer-pdf .
docker run --rm -v "C:/path/to/pdfs:/data" destroyer-pdf recover /data/pan.pdf --auto
```

Dependencies: `pypdf`, `cryptography`, `pycryptodome` (fast ARC4; `cryptography` ARC4 is used automatically if absent), `rich`. Dev: `pytest`.

---

## 🧭 Usage

### Audit a PDF

```bash
python main.py audit sample.pdf
python main.py audit sample.pdf -p "MyPassword123!"   # also verify decryption
python main.py audit sample.pdf --json                 # CI/CD-friendly output
```

### Encrypt / harden a PDF (AES-256)

```bash
python main.py encrypt -i document.pdf -o protected.pdf                       # prompts for passphrase
python main.py encrypt -i document.pdf -o protected.pdf --no-print --no-copy # restrict permissions
python main.py encrypt -i legacy.pdf -o modern.pdf -sp "OldPass" -p "NewStr0ngP@ss2027!"
```

### Check passphrase strength

```bash
python main.py check-password "Winter2024!"
python main.py check-password "C0mpl3x#P@ssw0rd!2027"
```

### Generate strong passwords

```bash
python main.py generate                                   # one 20-char password with symbols
python main.py generate -n 10 -l 32 -o passwords.txt      # batch to file
python main.py generate --passphrase -W 6                 # Diceware-style passphrase
python main.py generate -q --no-symbols -l 24             # plain output for scripts
```

### Recover a forgotten PDF password (authorized documents)

Indian government e-documents (e-PAN, e-Aadhaar, Form 16…) are typically protected
with the **date of birth in `DDMMYYYY`** format. The `--auto` preset handles this
out of the box:

```bash
# Smart preset — DOB sweep + filename identifiers + PINs + common passwords
python main.py recover "UTIITSL_ePAN.pdf" --auto

# Custom date range / formats
python main.py recover pan.pdf --dates 1940-01-01:2010-12-31 --date-formats ddmmyyyy,ddmmyy

# Mask + PIN attack
python main.py recover statement.pdf --mask "?d?d?d?d?d?d?d?d" --pins

# Template attack (known name, unknown year/separator)
python main.py recover invoice.pdf --templates "{name}{yyyy}" --name rahul --year 1985

# Wordlist attack (mutated by default; --no-mutate for verbatim testing)
python main.py recover pan.pdf --wordlist passwords.txt --no-mutate

# Preview the candidate space without testing
python main.py recover pan.pdf --auto --dry-run
```

Useful flags: `-o/--output`, `-w/--workers` (default CPU count), `--chunk-size` (default 10000),
`--limit N`, `--pins`/`--pins6`, `--seed VALUE`, `--check-owner`,
`--checkpoint PATH`/`--no-checkpoint`/`--no-resume`, `-q/--quiet`.

Interrupted runs resume automatically from `<pdf>.recover.json` on the next identical run.

### Smart wordlist generation + crack pipeline

```bash
# List all 34 pattern groups (no generation happens)
python main.py smart --list-patterns

# Full default generation (every pattern, years 1400–2026, all composites)
python main.py smart -o smart_passwords.txt

# Focused generation — only what you need, bounded output
python main.py smart --pattern date_name --pattern full_date --pattern pin -o focused.txt
python main.py smart --no-pattern pin --no-pattern full_date -o smaller.txt
python main.py smart --name alex --surname mercer --dob 14051996 --max 500000 -o targeted.txt

# Generate + crack your own PDF in one pipeline
python main.py smart --name alex --surname mercer --dob 14051996 \
    --crack "C:\path\to\your\ePAN.pdf" --workers 4
```

Identity fields (`--name`, `--surname`, `--nick`, `--dob`, `--phone`, `--email`,
`--company`, `--city`, `--pet`, `--child`, `--custom`) enrich generation; `--dob`
digits/components are injected as tokens automatically.

### Targeted wordlist from a profile

```bash
# From a JSON reconnaissance profile
python main.py wordlist -p profiles/target_example.json -o wordlist.txt

# From CLI fields only
python main.py wordlist --name alex --surname mercer --dob 14051996 \
    --phone 9876543210 --company cybercorp -m fast --leet light \
    --min-len 1 --max-len 40 -o wordlist.txt

# Save the merged profile for reuse; inspect the head of the list
python main.py wordlist -p profile.json --save-profile merged.json -o wl.txt --inspect 50

# Generate, then immediately test against your own PDF
python main.py wordlist -p profile.json -o wl.txt \
    --crack pan.pdf --crack-output pan_unlocked.pdf --workers 4
```

Profile JSON schema (all fields optional; see `profiles/target_example.json`):

```json
{
  "name": "alex", "surname": "mercer", "nick": "shadow",
  "handles": ["alexpwns"], "email": "alex.mercer@example.com",
  "birthdate": "14051996", "mobile": "9876543210",
  "partner_name": "elena", "guardian_name": "robert",
  "children_names": ["leo"], "pet_names": ["thor"],
  "company": "cybercorp", "company_acronym": "ccorp",
  "department": "devops", "city": "seattle",
  "keywords": ["hacker", "crypto"]
}
```

Generation modes (`-m/--gen-mode`): `fast`, `standard` (default), `deep`, `passphrase`.
Leet depth (`--leet`): `off`, `light` (default), `standard`. `--nist` enforces the
NIST SP 800-63B 15-character minimum.

> The vendored Destroyer generator also ships its own CLI with interactive
> questionnaire, web keyword harvesting and Hashcat/John exporters:
> `python -m destroyer -i` · `python -m destroyer -p profile.json --hashcat-rules custom.rule --hashcat-masks custom.hcmask --john-rules custom.rules`

### Profile-based recovery (single run)

```bash
python main.py recover pan.pdf \
    --name alex --surname mercer --dob 1996-05-14 --phone 9876543210 \
    --email alex@example.com --company "CyberCorp" \
    --gen-mode standard --leet light --workers 4

python main.py recover pan.pdf --profile profiles/target_example.json --gen-mode deep
```

### Interactive TUI — full guide

The TUI (`destroyer_tui.py`) is a Rich-based interactive launcher for every CLI
command. It needs no extra dependencies beyond `rich` and works in any modern
terminal (Ghostty, kitty, WezTerm, Alacritty, Windows Terminal).

```bash
python destroyer_tui.py        # from the project root
python -m destroyer_tui        # as a module
destroyer-tui                  # console script, after `pip install .`
```

On launch it prints a banner and the action menu:

```text
┌──────┬─────────────────────────────────────┬────────────────────────────────┐
│ #    │ Action                              │ CLI equivalent                 │
├──────┼─────────────────────────────────────┼────────────────────────────────┤
│ 1    │ 🧠 Smart wordlist + crack (40+      │ smart --crack <pdf>            │
│      │ patterns)                           │                                │
│ 2    │ 🔓 Recover — auto (DOB sweep)       │ recover <pdf> --auto           │
│ 3    │ 🎯 Targeted wordlist (profile)      │ wordlist --profile <json>      │
│ 4    │ 🔐 Generate strong password         │ generate [-l N] [--passphrase] │
│ 5    │ 🛡️ Audit PDF security               │ audit <pdf>                    │
│ 6    │ 🔒 Encrypt / harden PDF (AES-256)   │ encrypt -i in.pdf -o out.pdf   │
│ 7    │ 🔑 Check password strength          │ check-password <pw>            │
│ 8    │ 📋 List smart pattern groups        │ smart --list-patterns          │
│ 0    │ Exit                                │                                │
└──────┴─────────────────────────────────────┴────────────────────────────────┘
Choose [1/2/3/4/5/6/7/8/0] (0):
```

Behavior notes: an invalid choice simply re-prompts (the TUI never crashes on
typos); pasted paths may include surrounding quotes (`"C:\...file.pdf"`) — they
are stripped automatically; after each action it pauses (“Press Enter to continue…”) and returns to
the menu; `Ctrl+C` interrupts the current action and returns to the menu; `0`
exits cleanly. Empty answers skip optional fields.

| # | Action | Prompts (in order) | Notes |
|---|---|---|---|
| 1 | Smart wordlist + crack | PDF path → first name → surname → nickname → DOB (`DDMMYYYY`/`YYYY-MM-DD`) → phone → email → company → city → pet names (comma-separated) → **max candidates** → workers | Generates `smart_passwords.txt` in the cwd, then cracks with the fast engine; writes `<pdf>_unlocked.pdf` beside the PDF on success. **Set a max** (e.g. `500000`) when identity fields are filled in — all-patterns generation with a full profile is astronomically large unbound. `0` = all patterns. |
| 2 | Recover — auto | PDF path → name (optional) → DOB `YYYY-MM-DD` (optional) | Runs `recover --auto`; checkpoint/resume and decrypted-output behavior are identical to the CLI. |
| 3 | Targeted wordlist | Profile JSON (default `profiles/target_example.json`) → output path (default `passwords.txt`) | Prints the first 20 candidates afterwards. ⚠ The default output **overwrites** `./passwords.txt` — type a different path to keep the shipped seed list. |
| 4 | Generate password | Length (default 20) → count (default 1) → “Passphrase instead?” | Delegates to `generate` with a full entropy table. |
| 5 | Audit PDF | PDF path | Full Rich audit dashboard (algorithm, permissions, active content, grade). |
| 6 | Encrypt PDF | Input PDF → output PDF (default `hardened.pdf`) → password (masked on a real terminal) → confirm → “Restrict printing and copying?” | Empty/mismatched passwords abort back to the menu. When stdin is piped, the password prompt falls back to plain text (see troubleshooting). |
| 7 | Check password | Password to evaluate | Prints length, Shannon entropy and rating. The typed password is echoed by the terminal — use a private window, or pass it via the CLI in scripts. |
| 8 | List smart patterns | — | Prints all 34 pattern groups with enabled marks; generates **no** file. |
| 0 | Exit | — | Clean exit (`Bye.`). |

Example session (smart crack, bounded — found within the first candidates because
the DOB token is generated early):

```text
Choose [1/2/3/4/5/6/7/8/0] (0): 1
Encrypted PDF path (your own document): C:\path\to\your\ePAN.pdf
First name: alex
Surname: mercer
Nickname: 
DOB (DDMMYYYY or YYYY-MM-DD): 14051996
Phone: 
Email: 
Company: 
City: 
Pet name (repeatable, comma-sep, empty=skip): 
Max candidates (0 = all patterns) (0): 5000
Workers (0 = CPU count) (0): 0
$ python main.py smart --crack C:\path\to\your\ePAN.pdf --name alex \
    --surname mercer --dob 14051996 --max 5000
🧠 Smart Pattern Engine … 🎯 Smart Wordlist Results …
🔓 Recovery complete — Password: 14051996
Decrypted: C:\path\to\your\ePAN_unlocked.pdf
Press Enter to continue...
```

The TUI is a launcher, not a separate implementation: every action shells out to
the same `main.py` commands, so flags, progress bars, checkpoints, exit codes and
outputs behave exactly as documented for the CLI.

### Ghostty preset (recommended terminal)

[Ghostty](https://ghostty.org) is a modern, GPU-accelerated terminal emulator
with a native UI feel and a simple configuration file — an excellent match for
this suite’s wide Rich tables, spinners and progress bars. A production preset
ships in `configs/ghostty/config`:

- **Theme/font:** Tokyo Night, JetBrains Mono 13 with ligatures and cell-height tuning
- **Performance:** GPU rendering (Ghostty default), 10,000,000-line scrollback
- **Keybinds:** splits (`Ctrl+Shift+E/O`, navigate with `Ctrl+Shift+Alt+H/J/K/L`),
  tabs (`Ctrl+Shift+T`, jump `Ctrl+Shift+Alt+1…3`), close (`Ctrl+Shift+W`)
- **Destroyer shortcuts:** `Ctrl+Shift+R` launches `python destroyer_tui.py`,
  `Ctrl+Shift+S` prints `smart --help` (edit paths in the config to match your clone)
- Copy-on-select, audible/visual bell off, confirm-close on

Install the preset:

```bash
# Linux / macOS
mkdir -p ~/.config/ghostty
cp configs/ghostty/config ~/.config/ghostty/config
ghostty +validate-config   # optional sanity check
```

On Windows, run Ghostty under WSL (same config path inside WSL), or use
Windows Terminal / WezTerm / kitty / Alacritty — the Rich UI renders identically
in all of them. Maximise the window before long cracks so tables and progress
bars don’t wrap mid-run.

---

## 🧩 Smart pattern registry (34 groups)

Run `python main.py smart --list-patterns` anytime; groups marked `[✓]` are enabled by default.

| Group | Description |
|---|---|
| `date_only` | Raw year/month/day components |
| `year_only` | Years 1400–2026 standalone |
| `month_only` | Months `1–12` / `jan–dec` / `january–december` standalone |
| `day_only` | Days 1–31 standalone |
| `full_date` | Full date strings (`DDMMYYYY`, `14-05-1996`, `14 May 1996`, …) |
| `name_only` | Name tokens with case + leet |
| `surname_only` | Surnames with case + leet |
| `nickname_only` | Nicknames with case + leet |
| `case_leet` | Case + leet mutations on all name tokens |
| `reverse` | Reversed names |
| `keyboard` | Name + keyboard walks |
| `number_only` | Numbers 0–9999 + common suffixes |
| `pin` | 4-digit and 6-digit PINs |
| `phone` | Phone number fragments |
| `email` | Email addresses and local parts |
| `company_city` | Company/city + year |
| `family_pet` | Pet/family names + year |
| `pet_only` | Pet names with case + leet |
| `custom` | User-provided custom tokens |
| `special_only` | Special characters standalone |
| `common` | Common weak passwords |
| `date_name` / `name_date` | Date + name, both orders |
| `date_number` / `number_date` | Date + number, both orders |
| `name_number` / `number_name` | Name + number, both orders |
| `date_name_number` | Date + name + number (all orders) |
| `name_date_number` | Name + date + number |
| `number_date_name` | Number + date + name |
| `date_special` | Date + special char |
| `name_special` | Name + special char |
| `number_special` | Number + special char |
| `special_date_name` | Special + date + name |

Separators used in composites: `-`, `_`, `@`, `.`, space, and none.

---

## ⚡ Performance (measured on a 4-core machine)

| Operation | Result |
|---|---|
| Smart generation (`full_date`, 8-char) | 721,044 candidates in 2.13s (**~338k words/s**) |
| Default smart generation (no profile) | 4.18M candidates in ~9.4s |
| Crack, Revision 4 (fast validator, 4 workers) | **~12,800 tries/s** — e.g. 682k attempts in 53.3s |
| Crack via pypdf only (comparison) | ~4,500–5,000 tries/s |
| `--auto` e-PAN recovery (250k attempts) | **19.6s** end-to-end incl. decrypted output |

Generation is never the bottleneck — PDF key derivation is. Prefer `--auto` or
profile-ordered candidates (most-likely formats first) over unbounded sweeps.

---

## 📂 Project structure

```bash
.
├── main.py                    # Unified CLI: audit · encrypt · recover · smart · wordlist · generate · check-password
├── destroyer_tui.py           # Rich TUI launcher for every command
├── pdf_recover.py             # Parallel recovery engine (fast R≤4 validator, checkpoints, decryption)
├── smart_patterns.py          # Smart engine: 34 pattern groups, years 1400–2026, all composites
├── password_forge.py          # Candidate sources (dates, masks, ranges, templates) + strong generation
├── wordlist_bridge.py         # Bridge: Destroyer generator → recovery candidates
├── pdf_auditor.py             # Security posture / CVE auditor
├── pdf_encryptor.py           # AES-256 hardening
├── pdf_cracker.py             # Legacy entrypoint / credential-verification bridge
├── destroyer/                 # Vendored wordlist generator (PCFG, passphrase, mangling, corporate, keyboard, Markov)
├── destroyer.cfg              # Generator configuration (years, leet map, cycles, walks, separators)
├── profiles/                  # Example target profiles (JSON)
├── configs/ghostty/config     # Ghostty terminal preset
├── pyproject.toml             # Packaging (`pip install .` → destroyer-pdf / destroyer-tui)
├── Dockerfile                 # Container image
├── .dockerignore              # Docker build-context exclusions
├── CHANGELOG.md               # Release history (Keep a Changelog / SemVer)
├── requirements.txt           # Runtime + dev dependencies
├── tests/                     # 31 tests: security, forge/recovery, smart patterns
└── README.md
```

## ⚙️ Configuration

- **`destroyer.cfg`** — generator defaults parsed with `configparser` (no interpolation):
  `[years]` (4-digit + short years), `[corporate_cycles]` (seasons/quarters/months),
  `[keyboard_walks]`, `[leet]`, `[specialchars]`, `[separators]`, `[nums]` (suffix range),
  `[shaping]` (`wcfrom`/`wcto` length bounds), `[nist]`, `[scraper]`.
  Copy and edit freely; `--config` is accepted by the `python -m destroyer` CLI.
- **Profiles** — JSON files merged with CLI fields (CLI wins); `--save-profile` writes the merged result.
- **Checkpoints** — recovery state in `<pdf>.recover.json`, keyed by a signature of
  (file path/size/mtime, sources, flags). Delete the file or pass `--no-resume` to restart.

## 🔐 PDF security handlers (context)

| PDF versions | Revision | Algorithm | Key derivation | Status |
|---|---|---|---|---|
| 1.1–1.3 | 2 | RC4 40-bit | MD5 | **Insecure** (broken) |
| 1.4–1.5 | 3 | RC4 128-bit | MD5 ×50 | **Insecure** (deprecated) |
| 1.6 | 4 | AES-128 CBC / RC4-128 | MD5 + key wrap | **Legacy** — fast-validator path; dictionary-vulnerable |
| 1.7 Ext 3 | 5 | AES-256 | SHA-256 | **Strong** |
| 2.0 (ISO 32000-2) | 6 | AES-256 CBC | Iterative hash (Alg. 2.B) | **Hardened baseline** — deliberately slow to brute-force |

## 🛠️ Troubleshooting

- **`pypdf`/`rich` not found** → `pip install -r requirements.txt` (or `pip install .`).
- **Run seems stuck at 0** → confirm the file is actually encrypted (`audit`); unencrypted files exit immediately.
- **Resume picked up an old run** → delete `<pdf>.recover.json` or pass `--no-resume`.
- **Revision 5/6 files test slowly** → expected by design; prefer targeted sources (`--auto`, profiles, templates) over blind sweeps. `--workers` scales linearly up to CPU count.
- **Password prompt behaves differently when piped** → masked prompts require a real TTY (Ghostty, Windows Terminal, …). With piped stdin the TUI falls back to a plain prompt automatically, and for scripts pass `-p` explicitly (`encrypt -p`, `generate -o`, …) instead of relying on prompts.
- **Non-ASCII passwords** → Revision ≤4 passwords are byte-oriented (Latin-1 fast path); unusual encodings fall back to pypdf automatically.
- **Exit code 2** → password not present in the tested space; widen sources or check `--dry-run` sizing first.

## 🧪 Development

```bash
pip install -r requirements.txt   # or: pip install -e ".[dev]"
pytest                            # 31 tests: auditing/encryption, forge+recovery, smart patterns
python main.py --help             # CLI reference
python destroyer_tui.py           # interactive launcher
```

On Windows, if pytest's temp cleanup reports a locked `pytest-current` directory
or runs out of space on `C:`, rerun with an explicit base temp on a roomier drive:
`pytest --basetemp=D:\pdfcrack-pytest-tmp`.

## ⚖️ License & disclaimer

MIT — see [LICENSE](LICENSE).

This software is provided for authorized security auditing, document recovery of
files you own, and password-policy validation. The authors accept no liability for
misuse against systems or documents without explicit authorization.
