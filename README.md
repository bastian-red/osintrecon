# osintrecon

[![CI](https://github.com/bastian-red/osintrecon/actions/workflows/ci.yml/badge.svg)](https://github.com/bastian-red/osintrecon/actions/workflows/ci.yml)

A small, modular **OSINT reconnaissance tool** for domains. It gathers public
information from several sources, deduplicates and merges the results, and
produces a single unified report in **HTML** and **JSON**.

It demonstrates multi-API integration, concurrent automation, graceful error
handling, and report generation.

```
 DNS   ─┐
 WHOIS ─┤
 crt.sh ┼─► aggregator (concurrent, dedup, error isolation) ─► HTML + JSON report
 VT    ─┤
Shodan ─┘
```

## ⚠️ Scope and legal notice

This project is for **authorized, educational use only**. Run it **only against
domains you own or have explicit written permission to test**. All data it
collects is already public (DNS, WHOIS, certificate transparency logs, and
third-party API indexes), but automated reconnaissance against systems you do
not control may still be unlawful in your jurisdiction. You are responsible for
how you use it. No warranty is provided.

## Features

- **Subdomain enumeration** from certificate transparency (crt.sh) and
  VirusTotal, merged and de-duplicated with per-source attribution.
- **DNS records**: A, AAAA, MX, NS, TXT, CNAME, SOA (via `dnspython`).
- **WHOIS**: registrar, key dates, name servers, emails, status.
- **Certificate transparency**: certificate metadata from crt.sh.
- **Shodan host data**: open ports, org, OS, known vulns (optional, key-gated).
- **Optional liveness resolution** (`--resolve`): resolves A records for every
  discovered subdomain.
- **Unified report**: self-contained HTML (no external assets) + machine-readable JSON.
- **Resilient by design**: sources run concurrently and never abort the run;
  a failing or key-less source is recorded as an error/skip and the rest proceed.

## Architecture

One module per data source, plus an aggregator and a report generator
(as suggested by the project brief):

```
osintrecon/
  cli.py                 # Typer + Rich command-line interface
  config.py              # env / .env loading, API keys, source toggles
  models.py              # dataclasses + JSON serialization
  aggregator.py          # concurrent orchestration, merge + dedup
  sources/
    base.py              # Source contract; turns exceptions into SourceErrors
    dns_records.py       # dnspython
    whois_lookup.py      # python-whois (normalizes loose return shapes)
    crtsh.py             # crt.sh certificate transparency JSON
    virustotal.py        # VirusTotal API v3 subdomains (key-gated, paginated)
    shodan_host.py       # Shodan host lookups (key-gated)
    subdomains.py        # optional concurrent A-record liveness resolution
  report/
    html_report.py       # Jinja2 render + JSON writer
    templates/report.html.j2
tests/                   # pytest suite, fully mocked (no network)
```

Every source implements the same `Source` contract and returns a
`SourceResult`. The base class wraps `collect()` so any exception becomes a
`SourceError` instead of crashing the run (graceful degradation). The aggregator
runs sources in a thread pool, merges their partial results, and unions the
`sources` set on subdomains seen by more than one source.

## Installation

Requires Python 3.9+.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
# for development / running the tests:
pip install -r requirements-dev.txt
```

Or install as a package (provides the `osintrecon` console command):

```bash
pip install -e .
```

## Configuration

The two key-gated sources (VirusTotal and Shodan) are optional. Without keys
they are cleanly **skipped** (recorded as `skipped`, not as an error). To enable
them, copy `.env.example` to `.env` and fill in:

```dotenv
VIRUSTOTAL_API_KEY=your_key_here
SHODAN_API_KEY=your_key_here
```

Keys may also be passed as plain environment variables.

## Usage

```bash
# Full run, HTML + JSON into ./out (default)
osintrecon recon example.com

# Choose output dir and formats; resolve subdomain IPs
osintrecon recon example.com -o ./reports -f html,json --resolve

# Disable specific sources
osintrecon recon example.com --no-shodan --no-vt --no-whois

# Or without installing the console script:
python -m osintrecon recon example.com
```

Options:

| Option              | Description                                            |
| ------------------- | ------------------------------------------------------ |
| `-o, --output DIR`  | Output directory for report files (default `out`).     |
| `-f, --format LIST` | Comma-separated formats: `html`, `json`.               |
| `--resolve`         | Resolve A records for each discovered subdomain.       |
| `--no-vt`           | Disable the VirusTotal source.                         |
| `--no-shodan`       | Disable the Shodan source.                             |
| `--no-whois`        | Disable the WHOIS source.                              |
| `--version`         | Print version and exit.                                |

![The HTML report for example.com: summary counts, DNS records and WHOIS](assets/report.png)

### Example output

A console summary is printed, and reports are written to disk. See
[`samples/example.com.html`](samples/example.com.html) and
[`samples/example.com.json`](samples/example.com.json) for a real run against
`example.com` (VirusTotal/Shodan skipped, no keys configured).

```
            Recon summary: example.com
  DNS A records      2
  WHOIS registrar    RESERVED-Internet Assigned ...
  Subdomains         6
  Certificates       69
  Shodan hosts       0
  Errors             0
  Skipped sources    2
```

## Development

```bash
pip install -r requirements-dev.txt
pytest
```

The test suite mocks all network access (`responses` for HTTP, monkeypatched
resolver/whois), so it runs offline and deterministically.

## Data sources

| Source      | Key required | Endpoint / library                                    |
| ----------- | ------------ | ----------------------------------------------------- |
| DNS         | no           | `dnspython` resolver                                  |
| WHOIS       | no           | `python-whois`                                        |
| crt.sh      | no           | `https://crt.sh/?q=%.<domain>&output=json`            |
| VirusTotal  | yes          | VirusTotal API v3 `/domains/<domain>/subdomains`      |
| Shodan      | yes          | `shodan` library host lookups                         |

## License

MIT. For educational use only; see the scope and legal notice above.
