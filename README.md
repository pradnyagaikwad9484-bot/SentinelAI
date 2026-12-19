# SentinelAI — AI-Driven Hybrid Malware Triage & Mini-SIEM

A Python-based defensive cybersecurity project that combines static file analysis, host monitoring, security log analysis, and a machine-learning demonstration in an interactive Streamlit dashboard.

## Overview

SentinelAI is an educational cybersecurity prototype designed to help users inspect suspicious files, observe host activity, and identify selected security events from system logs.

The project brings multiple defensive security techniques together in a single dashboard to demonstrate basic malware triage and security monitoring workflows.

## Key Features

### 1. Static File Analysis
- Calculates MD5, SHA-1, and SHA-256 file hashes.
- Calculates Shannon entropy to identify potentially unusual file characteristics.
- Extracts URL and IP address indicators.
- Searches for suspicious strings and command patterns.
- Generates a heuristic risk score based on detected indicators.

### 2. Host Monitoring
- Collects running process information.
- Observes process CPU usage.
- Lists established network connections.
- Provides read-only host activity visibility using Python process-monitoring capabilities.

### 3. Mini-SIEM Log Analysis
- Identifies SSH login success events.
- Detects repeated SSH login failures.
- Flags possible brute-force activity based on a configurable threshold.
- Identifies sudo command activity.
- Detects UFW firewall block events.
- Displays security alerts with severity levels.
- Supports CSV export of analyzed alerts.

### 4. Machine Learning Demonstration
- Uses a Random Forest classifier.
- Demonstrates classification using synthetic training data.
- Provides an example of how machine learning can support security triage.

## Technology Stack

- **Programming Language:** Python
- **Dashboard:** Streamlit
- **File Analysis:** hashlib, entropy calculation, regular expressions
- **Host Monitoring:** psutil
- **Data Processing:** Python
- **Machine Learning:** scikit-learn
- **Log Analysis:** Python regular expressions and custom detection logic
- **Version Control:** Git and GitHub

## Project Structure

```text
SentinelAI/
│
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── sentinel/
│   ├── __init__.py
│   ├── static_analyzer.py
│   ├── dynamic_monitor.py
│   ├── siem_analyzer.py
│   └── ai_classifier.py
│
└── tests/
    └── test_modules.py
```

## Installation and Setup

### Prerequisites

- Python 3.10 or compatible version
- Git
- pip

### Windows

Clone the repository:

```bash
git clone https://github.com/pradnyagaikwad9484-bot/SentinelAI.git
cd SentinelAI
```

Create a virtual environment:

```powershell
py -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the application:

```bash
streamlit run app.py
```

### Linux / macOS

```bash
git clone https://github.com/pradnyagaikwad9484-bot/SentinelAI.git
cd SentinelAI
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

## Usage

1. Start the Streamlit application.
2. Open the dashboard in your browser.
3. Use Static Analysis to inspect a file.
4. Use Host Monitor to view process and network information.
5. Use Mini-SIEM to analyze supported security log entries.
6. Review generated alerts and export them as CSV.
7. Explore the machine-learning demonstration.

## Security and Limitations

- Uploaded files are analyzed statically and are never executed.
- Host monitoring is a read-only inventory feature, not an isolated malware sandbox.
- Static indicators and heuristic scores do not prove that a file is malicious.
- The Random Forest model uses synthetic demonstration data and has not been validated on real-world malware datasets.
- Demo accuracy must not be interpreted as real-world malware detection performance.
- The project does not claim zero-day malware detection.
- This is an educational defensive cybersecurity prototype, not a production antivirus or enterprise SIEM.

## Future Enhancements

- YARA-based file detection.
- Portable Executable (PE) file metadata analysis.
- Real-time security log monitoring.
- Threat intelligence API integration.
- Improved ML evaluation using appropriate real-world datasets.
- AWS CloudTrail log analysis for cloud security monitoring.
- Enhanced alert correlation and dashboard visualizations.

## Project Objective

The objective of SentinelAI is to demonstrate practical defensive cybersecurity concepts by combining file triage, host visibility, log-based threat detection, and machine-learning techniques in one application.

## Author

**Pradnya Gaikwad**

Cybersecurity | Python | Linux | Networking | Cloud Security

## Repository

[SentinelAI on GitHub](https://github.com/pradnyagaikwad9484-bot/SentinelAI)

---

*Built as an educational cybersecurity project to explore malware triage and security monitoring concepts.*
