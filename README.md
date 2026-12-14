# PhishGuard Sentinel

**PhishGuard Sentinel** is a beginner-friendly, security-focused web application that analyzes URLs statically for common phishing indicators and presents an explainable **0–100 risk assessment** inside a dark SOC-inspired dashboard.

> **Safety First:** PhishGuard **never visits, fetches, or resolves DNS** for any submitted URL. All inspection happens statically on the URL string in memory, and inspected URLs are displayed as non-clickable plain text.

---

## Key Features

1. **Safe URL Validation & Normalization** (`phishguard/url_analyzer.py`)
   - Enforces an `http` / `https` allowlist and rejects unsafe schemes (`javascript:`, `data:`, `file:`, `ftp:`).
   - Rejects overly long inputs (`> 2048` characters), internal whitespace, control characters, and malformed ports.
   - Normalizes internationalized Unicode domains to ASCII Punycode (`xn--...`) to expose IDN homograph tricks.

2. **7-Category Heuristic Detection Engine** (`phishguard/detector.py`)
   - **Suspicious Keywords:** Flags lure terms (`login`, `verify`, `secure`, `update`, `password`, etc.) in hostnames or paths.
   - **IP-Address URLs:** Detects raw IPv4 and IPv6 addresses used instead of domain names.
   - **URL & Hostname Length:** Flags abnormally long URLs (`75+` / `120+` chars) and long hostnames (`45+` chars).
   - **Subdomain Nesting:** Identifies multi-level subdomain chains used to impersonate trusted hierarchies.
   - **Misleading Domain Patterns:** Checks for `@` userinfo tricks, Punycode (`xn--`) homographs, brand names inside non-official domains, multiple/excessive hyphens, high-risk TLDs, URL shorteners, and non-standard ports.
   - **Suspicious URL Encoding:** Detects elevated `%XX` percent-encoding and `%25XX` double-encoding.
   - **HTTPS Usage:** Flags missing HTTPS while clarifying that HTTPS alone does not guarantee legitimacy.

3. **Explainable Risk Scoring** (`phishguard/scorer.py`)
   - Aggregates weighted indicator points into a **0–100 risk score**:
     - `0 – 29`: **Low Risk**
     - `30 – 59`: **Medium Risk**
     - `60 – 100`: **High Risk**
   - Generates a plain-English explanation for every score and includes an explicit advisory that no automated heuristic check can guarantee a website is safe.

4. **Dark SOC Dashboard & Interactive UI** (`templates/`, `static/`)
   - Built with dark navy/charcoal surfaces, cyan/blue accents, and semantic green/yellow/red risk indicators.
   - Includes an animated scanning progress indicator, radial SVG risk gauge, URL structural telemetry breakdown, and one-click **safe synthetic test examples**.

5. **SQLite Scan History & Audit Log** (`phishguard/database.py`)
   - Stores scan results locally in SQLite (`phishguard.db`, excluded from Git) using parameterized SQL queries.
   - Tracks aggregate statistics (total scans, risk breakdown, average score), supports search/filtering on `/history`, and allows clearing history.

---

## Technology Stack

- **Backend:** Python 3, Flask (`>=3.0,<4.0`)
- **Frontend:** HTML5 (Jinja2), CSS3, Vanilla JavaScript
- **Database:** SQLite (`sqlite3` standard library)
- **Testing:** `pytest` (`>=8.0,<10.0`)

---

## Project Structure

```text
phishguard/
├── app.py                        # Flask application factory, routes & security headers
├── config.py                     # Central configuration (paths, length limits, thresholds)
├── requirements.txt              # Python dependencies
├── .gitignore                    # Excludes venv, caches, local SQLite DBs, and secrets
├── README.md                     # Project documentation
├── phishguard/
│   ├── __init__.py               # Package initializer
│   ├── url_analyzer.py           # Safe URL validation, normalization & feature parsing
│   ├── detector.py               # 7-category heuristic phishing indicator checks
│   ├── scorer.py                 # 0-100 risk score aggregation & plain-English summary
│   └── database.py               # SQLite schema, parameterized CRUD & dashboard stats
├── templates/
│   ├── base.html                 # Shared layout & navigation bar
│   ├── index.html                # Scanner homepage, sample chips, stats & recent scans
│   ├── results.html              # Risk gauge, URL telemetry & indicator breakdown
│   ├── history.html              # Searchable/filterable scan history log
│   └── not_found.html            # Friendly 404 page
├── static/
│   ├── css/style.css             # Dark SOC theme & responsive layout
│   └── js/app.js                 # Animated scan flow, sample chips & history filtering
├── docs/
│   └── screenshots/              # Add UI screenshots here before sharing
└── tests/
    ├── __init__.py
    ├── test_url_analyzer.py      # URL validation, Punycode & parsing unit tests
    ├── test_detector_and_scorer.py # Heuristic rule & risk-scoring unit tests
    └── test_database_and_app.py  # SQLite CRUD & Flask route integration tests
```

---

## Installation & Local Setup

### 1. Clone the repository
```bash
git clone https://github.com/rohan231133/phishguard.git
cd phishguard
```

### 2. Create and activate a virtual environment

**Windows (PowerShell):**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Run the application
```bash
python app.py
```

Open your browser and visit **`http://127.0.0.1:5000`**.

> **Note:** By default, the server binds only to `127.0.0.1` (localhost) with `debug=False` for safe local usage.

---

## Running Tests

Run the automated unit and integration test suite with:

```bash
python -m pytest -v
```

*(On Windows if `pytest.exe` is restricted by policy, run `.\venv\Scripts\python.exe -m pytest -v`.)*

The test suite covers:
- Valid URL parsing, assumed `http://` schemes, IPv4 detection, `@` userinfo, and Unicode-to-Punycode homographs.
- Rejection of unsafe schemes (`javascript:`, `data:`, `file:`, `ftp:`), invalid ports, whitespace/control characters, and oversized URLs.
- All 7 heuristic detection categories, official-domain false-positive guards, and `0–100` risk-score boundaries.
- SQLite persistence, statistics aggregation, history clearing, Flask routes, `404` handling, and response security headers.

---

## Screenshots

Save screenshots from your local session into `docs/screenshots/` and they will render automatically here on GitHub:

| Scanner Dashboard | Threat Assessment Report | Scan History Log |
| :---: | :---: | :---: |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Results](docs/screenshots/results.png) | ![History](docs/screenshots/history.png) |

---

## Security & Safety Practices

- **Zero-Contact Analysis:** PhishGuard never sends HTTP requests or DNS queries to scanned URLs.
- **Input Validation:** Strict URL scheme allowlisting and length/character sanitization.
- **SQL Injection Prevention:** All SQLite operations use parameterized `?` queries.
- **Safe Output Rendering:** Jinja2 auto-escaping is enabled and scanned URLs are rendered in `<code>` blocks rather than clickable `<a>` links.
- **HTTP Security Headers:** Responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.

---

## Limitations & Future Improvements

### Current Limitations
- **Heuristic False Positives & Negatives:** Rule-based checks cannot detect every novel or compromised-domain phishing link (false negatives), and legitimate URLs with long query strings or multiple subdomains may trigger warnings (false positives).
- **Subdomain Estimation:** Without an external Public Suffix List dependency, subdomain depth uses a simple 2-label root heuristic (`registered_domain`), which can overestimate subdomains on multi-part TLDs like `.co.uk` or `.co.in`.
- **Static Scope Only:** PhishGuard does not inspect live webpage HTML, SSL/TLS certificate age, WHOIS registration dates, or external blocklists.

### Planned Future Improvements
- Integrate the Public Suffix List (e.g., `publicsuffix2` or `tldextract`) for accurate multi-part TLD parsing.
- Add optional, rate-limited WHOIS / domain-age and threat-intelligence feed lookups.
- Train and evaluate a lightweight supervised ML classifier on labeled benign/phishing URL datasets alongside the explainable rule engine.
- Export scan reports as JSON or CSV for SOC analyst workflows.
