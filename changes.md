# Angalizi — Changelog

## [0.2.0] — 2026-04-19

### Phase 4: Reports, History, Batch, Fix Mode

**New Files:**
- `angalizi/history.py` — SQLite scan history (save, list, get, compare)
- `angalizi/templates/report.html` — Jinja2 HTML report template (self-contained, dark theme)

**Modified Files:**
- `angalizi/cli.py` — Added `history` command group (list/show/compare), `--html`, `--fix`, `--targets-file`/`-T` flags on `scan`, auto-save to history after every scan
- `angalizi/reporter.py` — Added `export_html()` for HTML report generation
- `angalizi/remediation.py` — Added `generate_fix_script()` for bash remediation script generation
- `angalizi/__init__.py` — Version bump to 0.2.0
- `pyproject.toml` — Added `jinja2>=3.1.0` dependency, version bump, template packaging

**Type:** feature
**Description:** Production-ready features — HTML reports (Jinja2, dark theme, severity-colored), SQLite scan history with comparison diffs, batch scanning from target files, and commented-out bash fix script generation from remediation DB.

**New Commands:**
- `angalizi history list [-t TARGET] [-n LIMIT]`
- `angalizi history show <ID>`
- `angalizi history compare <ID1> <ID2>`

**New Flags on `scan`:**
- `--html <path>` — Export HTML report
- `--fix` — Generate remediation shell script
- `-T / --targets-file <path>` — Batch scan from file

**Roles:** Mutinda (coordination), Innovator (implementation)

---

## [0.1.0] — 2026-03-27

### Phases 1-3: Core Scanner

**Type:** feature
**Description:** Initial release — port scanning (4 profiles), vulnerability detection (vulners NSE + NVD enrichment), remediation engine with YAML database.
**Commands:** `angalizi scan`, `angalizi discover`, `angalizi profiles`
