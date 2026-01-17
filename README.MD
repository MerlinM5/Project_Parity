# Parity — Hybrid Intrusion Detection & Semantic Intent Analysis Platform

Parity is a cybersecurity monitoring and forensic analysis platform that demonstrates **hybrid intrusion detection** (rule-based + semantic inference) for identifying malicious activity from **URL/network log signals**. It is designed for **education, research, and hackathon demos**, with an explainable interface that helps users understand *what happened* and *why it likely happened* (attacker intent).

> **Note:** Parity is a simulation and demo platform. It does **not** perform real-world exploitation or scanning.

---

## What Parity Does

* Ingests or simulates network/IPDR-like records and HTTP URL activity
* Detects suspicious patterns using a **Hybrid Detection System (HDPS)**
* Runs **SAII (Semantic Attack-Intent Inference)** to infer attacker objectives, such as:

  * Reconnaissance / probing
  * Credential theft attempts
  * Database manipulation (SQLi)
  * Malware drop / web-shell probing
  * Internal access attempts (SSRF-like)
* Produces **explainable detections** with a Hybrid Threat Score (HTS)
* Demonstrates **SOAR-like actions** (e.g., simulated blocking / sweeps)

---

## Core Features

### 1) Network Monitor

* Real-time visualization of simulated/analyzed traffic
* Shows src/dst IP, protocol, URL metadata, and severity levels
* Designed for quick triage and “what’s happening now” insight

### 2) Semantic Detector (SAII Engine)

* Submit a URL and receive:

  * Predicted attack type (if applicable)
  * **Semantic intent** (probable attacker goal)
  * Evidence highlights (keywords/patterns) and confidence-like scoring

### 3) Proactive Gateway Protection (TI Feed)

* Simulated Threat Intelligence ingestion:

  * Adds known malicious IoCs
  * Demonstrates how “known bad” indicators can trigger blocking decisions

### 4) Explainable Security Output

* Each alert includes a `detection_log` containing:

  * Detection source: **Rule-Engine** or **ML/Heuristic Fallback**
  * Evidence markers and reasoning
  * HTS (Hybrid Threat Score) basis

### 5) Automated SOAR Simulation

* Demonstrates automated response actions such as:

  * Simulated WAF blocks
  * Simulated forensic sweeps
  * Alert tagging and escalation behavior

---

## Tech Stack

### Backend

* **Framework:** Flask (3.x)
* **Detection Engine:** `detection_engine.py` (multi-threaded traffic generation + analysis)
* **SAII Engine:** `saii_engine.py` (regex + heuristic scoring for semantic intent inference)

### Frontend

* HTML5 / CSS3 / JavaScript
* Jinja2 templates (dashboard modules such as Monitor, File Processor, Semantic Detector)

---

## Project Structure (suggested)

```
Project_Parity/
├─ app.py
├─ detection_engine.py
├─ saii_engine.py
├─ gen_certs.py
├─ requirements.txt
├─ templates/
│  ├─ index.html
│  ├─ monitor.html
│  ├─ semantic.html
│  └─ ...
├─ static/
│  ├─ css/
│  ├─ js/
│  └─ ...
└─ data/ (optional: sample logs, rule packs, demo inputs)
```

---

## Installation & Setup

### 1) Clone and install dependencies

```bash
git clone <your-repo-url>
cd Project_Parity
pip install -r requirements.txt
```

### 2) Run the application

```bash
python app.py
```

Then open:

* `http://127.0.0.1:5000`

### 3) Optional: Run over HTTPS (local demo)

Generate certificates:

```bash
python gen_certs.py
```

Run again and open the HTTPS URL shown in your console.

---

## How to Use (Demo Flow)

1. **Open Dashboard**

   * View traffic stream and severity labels
2. **Start Simulation / Monitor**

   * Use the controls to start/stop/clear generator (if available)
3. **Try Semantic Detector**

   * Paste a suspicious URL and get intent classification + reasoning
4. **Ingest Threat Feed**

   * Add IoCs and watch how detection/response changes
5. **Export Evidence**

   * Export data as CSV to demonstrate forensic reporting

---

## API Endpoints

> Endpoints may vary slightly depending on your implementation.

* `POST /api/control`
  Start/stop/clear the traffic generator

* `GET /api/packets`
  Fetch the current analyzed packet buffer

* `POST /api/analyze_intent`
  Submit a URL and receive semantic intent analysis

* `POST /api/process_ip_range`
  Simulate analysis for a given IP range

* `GET /api/export_packets_csv`
  Export captured threats as CSV (flattened for reporting)

* `POST /api/ingest_threat_feed`
  Update IoC list / threat feed inputs

---

## Hybrid Threat Score (HTS) — How Scoring Works (High Level)

Parity assigns an HTS based on combined signals such as:

* Rule hits and evidence strength
* Heuristic/semantic confidence from SAII
* Frequency/repetition patterns
* Response indicators (when applicable)

This helps prioritize:

* **Low** → informational
* **Medium** → suspicious
* **High** → likely malicious
* **Critical** → strong evidence / high risk

---

## Security & Ethics Disclaimer

Parity is a **simulation tool** built for:

* Education
* Demonstrations
* Controlled research environments

It should **not** be used for unauthorized monitoring, scanning, or real-world offensive activity. Any test traffic must be generated and analyzed in **isolated and authorized environments only**.

---

## Contributing (Optional)

* Fork the repo and create a feature branch
* Keep PRs focused (one improvement per PR)
* Add short notes/screenshots for UI changes

---

## License

Add a license based on how you want others to use the code:

* MIT (open and permissive), or
* No license (default: all rights reserved)

---

## Contact / Team

* Team: Ethic Secura 
