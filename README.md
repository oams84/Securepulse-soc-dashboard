# 🔐 SecurePulse SOC Dashboard

### Security Operations Center (SOC) Dashboard for Healthcare Device Security  

Threat Detection • Risk Scoring • MITRE ATT&CK Mapping • Anomaly Detection

---

## 🎯 Project Summary

**SecurePulse** is an end-to-end cybersecurity application that simulates a real-world **Security Operations Center (SOC)** environment for monitoring connected medical devices.

The platform detects and analyzes security threats using:

- IOC (Indicators of Compromise) intelligence  
- Behavioral anomaly detection  
- MITRE ATT&CK framework mapping  
- Risk-based device scoring  

This project demonstrates hands-on experience in **threat detection, SOC workflows, and security analytics**.

---

## 🚀 Core Capabilities

### 🖥️ Device Risk Monitoring

- Dynamic risk scoring (Low / Medium / High)
- Detection of:
  - Outdated firmware
  - Failed login attempts
  - Suspicious network activity

---

### 🚨 Threat Detection & Alerting

- IOC watchlist matching (malicious IP detection)
- Brute-force attack detection
- Malware activity detection
- Suspicious outbound connection monitoring

---

### 🧠 Anomaly Detection Engine

- Event spike detection (volume anomalies)
- Off-hours access detection
- High-severity escalation tracking
- Behavioral pattern analysis

---

### 🛡️ MITRE ATT&CK Integration

Maps alerts to real-world attack tactics and techniques:

- Command and Control (T1071)
- Credential Access (T1110)
- Execution (T1204)
- Defense Evasion (T1601)
- Impact (T1499)

---

### 📊 SOC Dashboard

- Alerts dashboard with search/filter functionality
- Device inventory and risk overview
- Event timeline visualization
- Analyst-friendly interface

---

### 📄 Reporting & Export

- Generate structured **CSV reports**
- Export professional **PDF security reports**
- Executive summary generation

---

## 🛠️ Technical Stack

| Category        | Technology |
|----------------|------------|
| Backend        | Python, Flask |
| Database       | SQLite |
| Frontend       | HTML, CSS |
| Reporting      | ReportLab |
| Detection Logic| Python (custom SOC rules & anomaly detection) |

---

---

### ⚙️ Setup Instructions

### Clone repository

```bash
git clone https://github.com/oams84/Securepulse-soc-dashboard.git
cd Securepulse-soc-dashboard
```

### Create virtual environment

```bash
python -m venv venv
venv\Scripts\activate
```

### Install dependencies

```bash
pip install flask reportlab
```

### Run the application

```bash
python app.py
```

### Access the dashboard

```bash
http://127.0.0.1:5000

```

## 📥 Uploading Logs

SecurePulse allows users to upload log data for threat detection and analysis.

### Supported Format

Logs must be uploaded as a **CSV file** with the following columns:

device_name,event_type,severity,source_ip,destination_ip,event_time

### Example Log Entry

Vital Signs Monitor D4,malware_detected,High,10.0.0.5,185.22.1.10,2026-04-15 13:25:00

---

### 📂 Steps to Upload Logs

- Start the application:

```bash
   python app.py

```

- Open the web interface:

```bash
<http://127.0.0.1:5000>

```

- Navigate to:
👉 Upload Logs
   Select your CSV file
   Click Upload

---
🔍 What Happens After Upload

Once logs are uploaded, SecurePulse will:

- Store logs in the database
- Analyze events for suspicious activity

Detect:

- Malware activity
- Brute-force login attempts
- Suspicious IP communication (IOC match)
- Anomalous behavior patterns
- Generate alerts mapped to MITRE ATT&CK

---

⚠️ Notes

Ensure timestamps follow this format:

YYYY-MM-DD HH:MM:SS

---

### 🧪 Real-World Use Cases

- Monitor hospital-connected devices for cybersecurity risks
- Detect malicious communication with known threat infrastructure
- Identify brute-force login attempts and suspicious behavior
- Analyze abnormal device activity patterns
- Generate SOC-level security reports for leadership

---

### 📈 Future Enhancements

- 🔐 Role-Based Access Control (SOC Analyst login)
- ⚡ Real-time alert streaming (WebSockets)
- 📊 SIEM-style dashboards and correlation engine
- 🌐 Cloud deployment (AWS / Docker)
- 🔍 Integration with external threat intelligence feeds

---
