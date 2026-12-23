# TaskScam Shield

A network-based fraud detection tool for **e-commerce task scams**. It reads network metadata (Zeek DNS, connection and TLS logs), scores every domain with a hybrid **rule engine + Random Forest** model, sinkholes high-risk domains through a **BIND9 Response Policy Zone**, and gives analysts a **Flask dashboard** for reviewing alerts, labelling domains and retraining the model.

Final-year project: *A Fraud Detection Model for E-Commerce Task Scams*. Tersor Joy Doofan (BHU/23/04/09/0048), Department of Cyber Security, Bingham University. Supervisor: Dr. Egena Onu.

> **About the included dataset.** `shield/simulate.py` generates a *simulated* laboratory capture so that the whole pipeline can be built and tested without visiting live scam sites. Results in `results/` come from that simulated data. Before the results are reported as findings, rerun the same scripts on the real capture described in Section 3.6 of the report.

## Project layout

```
shield/            detection engine (Python package)
  zeek.py          Zeek TSV/JSON log reader and writer
  anonymise.py     salted HMAC hashing of client IPs (FR2)
  domainutil.py    lexical domain features
  features.py      domain, DNS, flow, TLS and infrastructure-graph features (Table 3.3)
  model.py         SMOTE, Random Forest, thresholds, metrics, explanations
  rules.py         threat-intelligence and allowlist rules
  detector.py      Algorithm 1: scoring, decisions, database, sinkhole
  rpz.py           BIND9 RPZ zone and nftables rule writer
  db.py            database schema (SQLite; portable to PostgreSQL)
  retrain.py       retraining with analyst labels (FR9)
  certfetch.py     certificate enrichment for TLS 1.3 sessions
  simulate.py      laboratory traffic simulator
  cli.py           command-line interface
webapp/            Flask analyst dashboard (templates, CSS)
scripts/           train_evaluate.py, system_test.py, demo_setup.py, replot.py
tests/             38 Pytest unit, integration, security and web tests
deploy/            Zeek script, BIND9 snippet, systemd units, nginx HTTPS proxy
results/           metrics (results.json, system_test.json) and figures
models/            trained model (model.joblib)
```

## Quick start (Ubuntu 22.04+ / Windows / macOS, Python 3.11+)

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 1. Generate the laboratory capture (about 1.3 million log events, ~20 s)
python -m shield.cli simulate --out data/lab

# 2. Train and evaluate (grid search, baselines, ablation, evasion tests; ~5 min)
python scripts/train_evaluate.py --data data/lab --out results

# 3. Replay the held-out traffic through the full system (system test)
python scripts/system_test.py

# 4. Create dashboard users and demo decisions, then start the dashboard
python scripts/demo_setup.py
python -m webapp.app            # open http://127.0.0.1:5000
```

Demo logins: `admin` / `Admin@Shield2027` (administrator) and `analyst` / `Analyst@Shield2027`. Change them before any real use.

Run the tests with `python -m pytest -q tests` (38 tests).

## Using real traffic

1. Install Zeek and the JA4+ package (`zkg install zeek/foxio/ja4`), and load `deploy/zeek/taskscam.zeek`.
2. Mirror the gateway traffic to the sensor (SPAN port) and point Zeek at that interface.
3. Put threat-intelligence domains (URLhaus, OpenPhish exports) in `data/threat_intel_blocklist.txt` and never-block domains in `data/allowlist.txt`. An IP-to-ASN table goes in `data/ip2asn.csv`.
4. Run detection on each closed log batch: `python -m shield.cli detect /opt/zeek/logs/current --ip2asn data/ip2asn.csv` (see `deploy/systemd/taskscam-detect.timer`), or upload logs from the dashboard (**Analyse logs**).
5. Add the snippet in `deploy/named.conf.snippet` to BIND9 and link `deploy/rpz.taskscam.zone` to `/etc/bind/rpz.taskscam.zone`. The zone is rewritten and `rndc reload` is called after every change.
6. Serve the dashboard with gunicorn behind HTTPS (`deploy/nginx-taskscam.conf`, `deploy/systemd/taskscam-dashboard.service`). Set `TSS_SECRET_KEY` and `TSS_IP_SALT` to secret values and `SESSION_COOKIE_SECURE=True`.

TLS 1.3 hides the server certificate from passive sensors, so for new domains run `python -m shield.certfetch new_domains.txt --out certs.csv` (or use Certificate Transparency logs) to obtain issuer and validity data.

## Labelling a real dataset

Write `labels.csv` (`domain,label,first_seen,evasion`) next to the captured `dns.log`, `conn.log`, `ssl.log` and `whois.csv`, using the same folder layout as `data/lab/capture`, and run `train_evaluate.py --data <folder>`.

## Configuration (environment variables)

| Variable | Purpose | Default |
|---|---|---|
| `TSS_DB` | database file | `data/taskscam_shield.db` |
| `TSS_MODEL_DIR` | model folder | `models/` |
| `TSS_RPZ` | RPZ zone file written by the system | `deploy/rpz.taskscam.zone` |
| `TSS_IP_SALT` | salt for hashing client IPs | change in production |
| `TSS_SECRET_KEY` | Flask session key | change in production |
| `TSS_SINKHOLE_CNAME` | warning page host | `warning.taskscam-shield.local.` |

## Notes

- The package includes a ready-made demo database (`data/taskscam_shield.db`) and trained model, so `python -m webapp.app` works straight after installing the requirements. The 200 MB laboratory capture is not included; regenerate it with step 1.
- The saved model was trained with scikit-learn 1.9. If a different version refuses to load it, run steps 1–4 again to retrain.
- Figures used in Chapter Four are in `results/figures/`; all metrics are in `results/results.json` and `results/system_test.json`.
