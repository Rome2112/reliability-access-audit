# Reliability & Access-Hygiene Audit

A zero-dependency Python 3.10+ CLI that audits HTTP endpoints and creates a static, keyboard-navigable dashboard. It checks HTTP status and latency, HTTPS certificate trust and expiry, common security headers, and optional DNS resolution. The generated `index.html` embeds its report, so it works offline, through `file://`, and on GitHub Pages.

## Run

```sh
python audit.py
python audit.py --config targets.json --timeout 10 --out index.html
python audit.py --strict
```

The default run writes `report.json` and `index.html` next to the selected output path. Each target has an overall `PASS`, `WARN`, or `FAIL` status; individual checks include remediation guidance when action is needed. TLS expiry under 30 days is a warning, under 7 days is critical (fail). The process exits successfully for warnings and failures by default; `--strict` returns a non-zero exit code if any target fails.

The dashboard uses **↑ / ↓** to select a target, **Enter** to inspect findings, and **/** to focus search. Status tiles filter targets; the **ALL** tile resets the filter. It has no external assets, JavaScript packages, or database.

Targets can be edited in the browser as a localStorage draft, imported/exported as `targets.json`, and disabled or configured with per-target request timeouts and TLS warning/critical day thresholds. Load another `report.json` to compare snapshots; status changes and latency increases greater than 20% and 50 ms are highlighted. Markdown handoff actions copy remediation for a finding, the selected target, or the full report. **Export Report** opens a print-friendly light report.

The page remains a standalone snapshot with `file://` and on GitHub Pages; those modes show **Static Snapshot (CLI/Workflow updates)**. Browser-edited targets are drafts only in those modes. Export `targets.json` and run `python audit.py --config targets.json` to inspect them, or start the loopback-only server to run from the editor:

```sh
python audit.py
python serve.py
```

Open `http://127.0.0.1:8000/`. The local page can use `GET /api/report` and `POST /api/run`; it updates `report.json` and `index.html` after an audit. The server binds only to `127.0.0.1`.

Example terminal summary:

```text
TARGET                           STATUS   HTTP     LATENCY     TLS DAYS
----------------------------------------------------------------------------
Example Domain                   PASS     200      85.2 ms     180
Python                           WARN     200      94.1 ms     22
GitHub                           FAIL     503      110.4 ms    90
IANA                             PASS     200      75.8 ms     200

Targets: 2 PASS, 1 WARN, 1 FAIL, 0 SKIP
```

## Configure targets

Edit `targets.json`:

```json
{
  "targets": [
    {
      "name": "Public site",
      "url": "https://www.example.com",
      "check_dns": true
    }
  ]
}
```

Each target requires an absolute HTTP or HTTPS `url`; `name` is optional. Set `check_dns` to `true` to resolve its host and include the IP addresses in the report. The default configuration contains four public example endpoints and runs without modification.

Optional target fields are `enabled` (default `true`), `timeout` in seconds, `tls_warn_days` (default `30`), and `tls_critical_days` (default `7`). The TLS warning threshold must be greater than the positive critical threshold.

## GitHub Pages automation

The included workflow runs daily and on manual dispatch, then publishes the generated report and dashboard. In the repository's **Settings → Pages**, select **GitHub Actions** as the build and deployment source. Scheduled runs use `--strict`, so a failing target is published and then marked as a failed audit job.
