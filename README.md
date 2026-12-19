# SentinelAI — Hybrid Malware Triage & Mini-SIEM

## Run
Windows: `py -m venv .venv` then `.venv\\Scripts\\Activate.ps1`, `pip install -r requirements.txt`, `streamlit run app.py`.
Linux/macOS: `python3 -m venv .venv` then `source .venv/bin/activate`, `pip install -r requirements.txt`, `streamlit run app.py`.

## Modules
- Static file triage: MD5/SHA1/SHA256, Shannon entropy, URL/IP/suspicious-string indicators.
- Host monitor: read-only process and established network-connection inventory.
- Mini-SIEM: SSH login failures/successes, sudo and UFW block events.
- Random Forest demonstration using synthetic training data.

## Limitations
Uploaded files are never executed. Host monitoring is not a sandbox. The synthetic ML model is not validated on real malware; do not present its demo accuracy as real-world malware detection performance. This is an educational defensive prototype, not a production SIEM or antivirus.
