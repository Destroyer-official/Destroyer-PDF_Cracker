# Changelog

All notable changes to the Destroyer PDF Security Suite are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows [Semantic Versioning](https://semver.org/).

## [3.1.0] — 2026-12-15

All remaining 2027–2030 roadmap items implemented (parallel-engine build; see `RESEARCH_2027_2030.md` §3 for the status table).

### Added
- **Ranked stream + corpus manager** (`ranked_stream.py`, `corpus_manager.py`; `destroyer-pdf ranked` / `corpus`): KAPSM-style merging of arbitrary candidate sources ordered by estimated guess number (weakest first, deduped, source offsets), and a SQLite-backed disk corpus with streaming dedup for >2M-entry corpora (RockYou/SecLists-scale), `.gz` ingest, source SHA-256 provenance records, export.
- **Quantized neural sampler** (`neural_sampler.py`; `pcfg --neural N`): tiny pure-Python single-hidden-layer character model (CBOW context embeddings, SGD, deterministic seeding), int8 weight quantization with save/load — PassBitNet-class CPU-friendly novelty generation behind the PCFG interface, no numpy/GPU needed.
- **Multilingual keyboard walks** (`keyboard_layouts.py`): physical-position layouts for us/de/fr/cz/ru/ar/el/he/fa/th/vi with deterministic walk generation and cross-layout remapping (worng-layout typing), hashcat 8.1 ruleset parity.
- **Pattern-composer `--contains`** (`smart --contains FRAG`, repeatable): template candidates filtered by required fragments.
- **Crypto-agility registry** (`crypto_handlers.py`): Table-driven V/R → algorithm/hashcat-mode/deprecation/quantum-resistance dispatch; unknown/future handlers degrade gracefully. `inspect_encryption` now labels V5/R6 files correctly as Revision 6 (previously mislabelled Revision 5 by a V-only branch).
- **Object-preserving clone**: `extract_decrypted(..., preserve_structure=True)` and the encryptor now clone via pypdf (`clone_from` first) so attachments/AcroForm/outlines survive decrypt/re-encrypt (structure preserved; signature validity explicitly not claimed), with page-copy fallback.
- **Legacy-algorithm gate**: `PDFEncryptor(algorithm=..., allow_legacy=False)` refuses non-AES-256 by default (CLI: `encrypt --algorithm/--allow-legacy`), the 2030 transition default.
- **External tools**: `external_tools.py` — veraPDF discovery + profile inference from XMP (PDF/A parts incl. 4f, PDF/UA-1/2) + `forensics --verapdf` byte-level verdicts when installed; Ghostscript PDF/A-4 export (`destroyer-pdf archive`, clean guidance when absent).
- **Hybrid PQC signatures** (`pades_hybrid.py`): ML-DSA-44/65/87 detection/keygen and hybrid RSA+ML-DSA signing (verified working in this environment: ML-DSA-65, 3309-byte signatures), PAdES-LTV DSS dictionary build/embed (`/OCSPs /CRLs /Certs /VRI`). Full PAdES CMS `ByteRange` signing documented as the extension point.
- **Benchmark harness** (`benchmark_harness.py`; `destroyer-pdf benchmark`): measured validator/generation rates vs the 2030 growth model (R6 ≈370–410/s/core native).
- **CI** (`.github/workflows/ci.yml`): Ubuntu+Windows × Python 3.10/3.12/3.13 — compile, tests, CLI smoke.
- TUI options **13** (benchmark) and **14** (corpus ingest / ranked merge).

### Tests
82 → **149 passed, 1 skipped** (67 new: ranked/corpus 22, neural/keyboard 16, crypto/clone 13, external/PAdES 16).

## [3.0.0] — 2026-12-15

### Added
- **Deep research & 2027–2030 roadmap** (`RESEARCH_2027_2030.md`): NIST SP 800-63B-4 (2025), hashcat 8.x PCFG attack, KAPG knowledge-augmented guessing (arXiv:2510.23036), PagPassGPT/SOPG/PassBitNet, semantically-enhanced PCFG (IEEE TDSC 2025), PDFex & signature-forgery research, ISO 32000-2/PDF-A/PDF-UA/PAdES, FIPS 204 ML-DSA + NIST IR 8547 PQC transition, DPDP Act/Rules 2025 — with a year-by-year implementation roadmap to 2030.
- **PCFG engine** (`pcfg_engine.py`, `destroyer-pdf pcfg`): train structure+terminal probabilities from any corpus (optionally weighted), generate in descending probability order (best-first heap), `contains=` fragment filtering, KAPG-style knowledge/profile-term injection, second-order Markov novel candidates, and **hashcat `-a 4` ruleset export** (`export_hashcat_ruleset`). Optional `--crack` streams into the recovery engine (verified: AES-256 R6 test PDF recovered in 17 attempts).
- **Mangling-rule engine** (`mangling_engine.py`, `destroyer-pdf rules`): hashcat `.rule` interpreter (`: l u t c C r d f [ ] { } k K q $ ^ s S @ D T x p i o`), built-in `best66-lite` / `rockyou-lite` / `years` / `minimal` rulesets with dynamically generated years, strict parse errors.
- **NIST strength v2** (`strength_v2.py`, upgraded `check-password`): zxcvbn-style guess-number DP segmentation (dictionary/date/sequence/spatial/repeat/bruteforce), whole-password blocklist (SP 800-63B-4 §3.1.1.2), 15-char NIST verdict, offline breached-corpus check (`--breached-file`), Have I Been Pwned k-anonymity (`--hibp`, suffix matched locally), attack-scenario crack times with **2027/2030 hardware-growth projections**, `--json`.
- **PDF forensics** (`pdf_forensics.py`, `destroyer-pdf forensics`): signature inventory with ByteRange-vs-filesize coverage, post-signature incremental updates, DocMDP/DSS-LTV signals, deep active-content walk (nested actions, XFA, RichMedia, Launch, embedded files), PDF/A (pdfaid/OutputIntent), PDF/UA (StructTreeRoot/Lang) signals, **ML-DSA/SLH-DSA OID detection** with classical-only transition findings, PAN/Aadhaar/email/phone PII exposure (DPDP), risk score/grade, JSON + **SARIF 2.1.0** export.
- **Hashcat bridge** (`hashcat_bridge.py`, `destroyer-pdf export-hash`): `$pdf$` extraction for modes 10400 (R2) / 10500 (R3·R4) / 10600 (R5) / 10700 (R6) per pdf2john field layout, `/P` signed-32 conversion, command construction (dictionary/hybrid/PCFG/mask), tool detection.
- **Fast AES-256 R5/R6 validator** (`pdf_recover.py`): native ISO 32000-2 Algorithm 2.B user/owner checks without a PdfReader per candidate (hits still pypdf-confirmed); measured ≈366/s/core vs ≈264/s pypdf-only on the test machine, scaling with workers; GPU path available via the bridge.
- TUI options **10** (PCFG wizard), **11** (forensics wizard), **12** (NIST check with opt-in HIBP); `destroyer-pdf --version`.

### Fixed
- **Auditor `/EncryptMetadata` bug**: `bool(BooleanObject(False))` is truthy in pypdf, so metadata-leak grading was wrong — now reads `.value` (mirrors `pdf_recover._pdf_bool`).
- **Non-Latin-1 silent miss**: R≤4 fast path returned `False` for non-Latin-1 candidates with no pypdf fallback; such candidates (and non-ASCII on R5/R6, SASLprep caveats) now route to pypdf.
- **Dockerfile** COPY list was missing 7 modules (v2.1 composer + v3 engines) — in-container `smart --template`/`pcfg` crashed with ImportError; fixed.
- **Hardcoded 2026 time bombs**: `YEAR_END`, suffix lists and pattern-builder numbers now compute dynamically (current year +4) in `smart_patterns.py`, `password_forge.py`, `pattern_builder.py`, and the mangling exporters' dynamic rules.

### Changed
- `check-password` output is now the NIST guess-number report (Shannon retained as a legacy field); `--json` added.
- Tests: 60 → **82 passed, 1 skipped** (22 new tests for PCFG, mangling, strength, forensics, bridge, R6 validator, dynamic years, auditor fix). Legacy `test_year_range_covers_1400_to_2026` updated to the dynamic-horizon contract.

## [2.1.0] — 2026-12-15

### Added
- **Pattern composer** (`pattern_builder.py`, `smart --template` / `--preset` / `--compose`): exact user-defined patterns with 29 tokens, literal separators, per-token modifiers (`|upper`, `|lower`, `|leet`, `|cases`, `|rev`, …), `--permute` for every part order, `--case-variants`, `--leet`. Streamed, de-duplicated, bounded by `--max`, with hard errors for unknown tokens or missing values.
- **Flexible date tokens**: `--date`/`--dob` accept `DDMMYYYY`, `YYYYMMDD`, `DD-MM-YYYY`, `YYYY-MM-DD`, `14 May 1996`, `May 14, 1996`, `DDMMYY`, etc.; `--date-format` selects whole-date layouts; `--date-order` resolves ambiguity.
- **Auto-detection** (`auto_detect.py`, `smart --auto-detect [PDF]`): names/surnames, PAN/coupon identifiers, dates, emails, phones and companies from the PDF filename and readable metadata, all overridable.
- **TUI pattern composer** (option 9): token table, ordered parts, date formats, case/leet/permute prompts, live estimate and unbound-run warning; option 1 now offers auto-detect with editable suggestions.
- **Token/preset listing** (`smart --list-tokens`) and template files (`--template-file`).
- 29 new tests for the composer and auto-detection (60 total).

### Changed
- `smart` identity fields accept comma-separated lists, and `--dob`/`--date` also feed the default group mode as tokens.
- README expanded with the pattern-composer reference (tokens, modifiers, presets, rules) and updated TUI guide.

## [2.0.0] — 2026-12-14

### Added
- **Smart pattern engine** (`smart_patterns.py`, `main.py smart`): 34 pattern groups / 40+ sub-patterns generated by default with zero required input — years 1400–2026, months in numeric/short/full forms, days, names/surnames/nicknames/pets/family, special characters, numbers, PINs, phone/email fragments, company/city, reversed names, keyboard walks, common passwords, case+leet mutations, and all composite orders (date+name+number permutations, special+date+name, …) with `- _ @ .` separators. User-controlled via `--pattern`/`--no-pattern`, `--list-patterns`, `--max`, `--min-len/--max-len`.
- **Targeted recovery engine** (`pdf_recover.py`): parallel worker pool, native fast validator for Revision 2–4 (hashlib MD5 + PyCryptodome ARC4; ~12,800 tries/s on 4 cores vs ~4,500–5,000 via pypdf), checkpoint/resume with signature validation, automatic decrypted output, opt-in `--check-owner`.
- **Candidate forge** (`password_forge.py`): date sweeps with 13+ formats, masks, numeric ranges, PIN spaces, templates, wordlist mutations, identifier extraction, common passwords, plus `secrets`-based strong password/passphrase generation.
- **Destroyer wordlist integration** (`destroyer/` + `wordlist_bridge.py`): PCFG templates, passphrase synthesis, corporate rollovers, leet mangling, keyboard walks, Markov variants; profile JSON or CLI fields; `--save-profile`, `--inspect`, `--crack` pipeline.
- **Interactive TUI** (`destroyer_tui.py`): Rich menu launcher for all commands, TTY-aware masked password prompts, bounded smart-crack flow.
- **Ghostty preset** (`configs/ghostty/config`): GPU terminal configuration with Destroyer keybinds.
- **Production packaging**: `pyproject.toml` (`destroyer-pdf`, `destroyer-tui` console scripts), `Dockerfile`, `.dockerignore`.
- **Full documentation**: complete README (all commands, flags, pattern registry, performance, configuration, troubleshooting) and this changelog.

### Changed
- Legacy dictionary cracker replaced by the targeted recovery engine (`pdf_cracker.py` kept as a migration bridge).
- Default recovery chunk size raised to 10,000; `--auto` preset added (DOB sweep 1900→today, filename identifiers, PINs, common passwords).

### Fixed
- `EncryptMetadata` boolean handling for pypdf `BooleanObject` (was incorrectly truthy).
- Robust `/O`, `/U`, `/ID` byte extraction (`original_bytes`, unsigned `/P` packing).
- `smart --list-patterns` no longer generates the wordlist file before listing.
- `smart --dob` is now honored (injected as custom tokens).
- TUI encrypt password prompt no longer blocks under piped stdin.

## [1.0.0]
- PDF security auditor (encryption grading, permissions, PDFex/CVE surface scan), AES-256 encryptor/hardener, passphrase entropy checker, legacy credential-verification bridge.
