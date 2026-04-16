from flask import Flask, render_template, request, redirect, url_for, Response, send_file
import sqlite3
import csv
import io
from collections import defaultdict, Counter
from datetime import datetime
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import letter

app = Flask(__name__)

DB_NAME = "securepulse.db"


def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            type TEXT NOT NULL,
            department TEXT NOT NULL,
            status TEXT NOT NULL,
            outdated_firmware INTEGER NOT NULL,
            failed_logins INTEGER NOT NULL,
            unknown_ip INTEGER NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_name TEXT NOT NULL,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            source_ip TEXT,
            destination_ip TEXT,
            event_time TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ioc_watchlist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ioc_value TEXT NOT NULL UNIQUE,
            ioc_type TEXT NOT NULL,
            threat_label TEXT NOT NULL,
            severity TEXT NOT NULL,
            source_name TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


def seed_devices():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM devices")
    count = cursor.fetchone()[0]

    if count == 0:
        sample_devices = [
            ("Infusion Pump A1", "Infusion Pump", "Cardiology", "Online", 1, 6, 1),
            ("Bedside Monitor B2", "Monitor", "ICU", "Online", 0, 0, 0),
            ("Telemetry Unit C3", "Telemetry", "Med-Surg", "Offline", 1, 2, 0),
            ("Vital Signs Monitor D4", "Vital Monitor", "Emergency", "Online", 1, 7, 1)
        ]

        cursor.executemany("""
            INSERT INTO devices (
                name, type, department, status,
                outdated_firmware, failed_logins, unknown_ip
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, sample_devices)

    conn.commit()
    conn.close()


def seed_ioc_watchlist():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM ioc_watchlist")
    count = cursor.fetchone()[0]

    if count == 0:
        sample_iocs = [
            ("185.22.1.10", "IP", "Known C2 Infrastructure", "High", "Internal Threat Intel"),
            ("185.22.1.11", "IP", "Known Malicious Scanner", "High", "Internal Threat Intel"),
            ("185.22.1.12", "IP", "Botnet Node", "High", "Internal Threat Intel"),
            ("172.16.0.7", "IP", "Malware Hosting Indicator", "High", "SOC Watchlist"),
            ("203.0.113.77", "IP", "Suspicious External Beacon", "Medium", "SOC Watchlist")
        ]

        cursor.executemany("""
            INSERT INTO ioc_watchlist (
                ioc_value, ioc_type, threat_label, severity, source_name
            )
            VALUES (?, ?, ?, ?, ?)
        """, sample_iocs)

    conn.commit()
    conn.close()


def parse_event_time(value):
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d %H:%M:%S")
    except Exception:
        return None


def calculate_risk(device):
    score = 0

    if device["outdated_firmware"]:
        score += 40

    if device["failed_logins"] >= 5:
        score += 35
    elif device["failed_logins"] >= 1:
        score += 15

    if device["unknown_ip"]:
        score += 25

    if score >= 70:
        risk = "High"
    elif score >= 30:
        risk = "Medium"
    else:
        risk = "Low"

    return score, risk


def get_devices():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM devices")
    rows = cursor.fetchall()
    conn.close()

    devices = []

    for row in rows:
        device = dict(row)
        score, risk = calculate_risk(device)
        device["risk_score"] = score
        device["risk"] = risk
        devices.append(device)

    return devices


def get_device_by_id(device_id):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    row = cursor.fetchone()
    conn.close()

    if row:
        return dict(row)
    return None


def get_logs():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM logs
        ORDER BY event_time DESC, id DESC
    """)
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_logs_for_device(device_name):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM logs
        WHERE device_name = ?
        ORDER BY event_time ASC, id ASC
    """, (device_name,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_ioc_watchlist():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM ioc_watchlist
        ORDER BY severity DESC, threat_label ASC
    """)
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_ioc_lookup():
    watchlist = get_ioc_watchlist()
    return {item["ioc_value"]: item for item in watchlist}


def map_to_mitre(alert_type):
    alert = alert_type.lower()

    mappings = [
        {
            "match": ["known malicious ip contact", "ioc watchlist hit"],
            "tactic": "Command and Control",
            "technique": "Application Layer Protocol (T1071)"
        },
        {
            "match": ["anomalous event volume"],
            "tactic": "Impact",
            "technique": "Endpoint Denial of Service / Traffic Spike"
        },
        {
            "match": ["anomalous high-severity activity"],
            "tactic": "Impact",
            "technique": "Service Interruption / Elevated Threat Activity"
        },
        {
            "match": ["anomalous off-hours pattern"],
            "tactic": "Persistence / Valid Accounts",
            "technique": "Valid Accounts (T1078)"
        },
        {
            "match": ["brute force", "failed login"],
            "tactic": "Credential Access",
            "technique": "Brute Force (T1110)"
        },
        {
            "match": ["multiple source ips targeting device"],
            "tactic": "Reconnaissance / Resource Development",
            "technique": "Active Scanning (T1595)"
        },
        {
            "match": ["unknown outbound connection", "suspicious outbound traffic", "unknown connection"],
            "tactic": "Command and Control",
            "technique": "Application Layer Protocol (T1071)"
        },
        {
            "match": ["off-hours access"],
            "tactic": "Persistence / Valid Accounts",
            "technique": "Valid Accounts (T1078)"
        },
        {
            "match": ["event spike detected"],
            "tactic": "Impact",
            "technique": "Endpoint Denial of Service (T1499)"
        },
        {
            "match": ["malware detected"],
            "tactic": "Execution",
            "technique": "User Execution / Malicious File (T1204)"
        },
        {
            "match": ["firmware change"],
            "tactic": "Defense Evasion",
            "technique": "Modify System Image / Firmware (T1601)"
        },
        {
            "match": ["device offline"],
            "tactic": "Impact",
            "technique": "Availability Impact / Device Disruption"
        },
        {
            "match": ["outdated firmware"],
            "tactic": "Initial Access",
            "technique": "Exploit Vulnerable Device Exposure"
        },
        {
            "match": ["critical escalation"],
            "tactic": "Impact",
            "technique": "Service Interruption / Multi-Event Escalation"
        },
    ]

    for item in mappings:
        if any(term in alert for term in item["match"]):
            return item["tactic"], item["technique"]

    return "Unknown", "Unknown"


def attach_mitre(alerts):
    enriched = []

    for alert in alerts:
        tactic, technique = map_to_mitre(alert["alert_type"])
        updated = alert.copy()
        updated["mitre_tactic"] = tactic
        updated["mitre_technique"] = technique
        enriched.append(updated)

    return enriched


def build_device_alerts(devices):
    alerts = []

    for device in devices:
        if device["outdated_firmware"]:
            alerts.append({
                "time": "2026-04-15 10:15:00",
                "device": device["name"],
                "alert_type": "Outdated Firmware",
                "severity": "Medium"
            })

        if device["failed_logins"] >= 5:
            alerts.append({
                "time": "2026-04-15 11:02:00",
                "device": device["name"],
                "alert_type": "Repeated Failed Login",
                "severity": "High"
            })

        if device["unknown_ip"]:
            alerts.append({
                "time": "2026-04-15 12:30:00",
                "device": device["name"],
                "alert_type": "Unknown Outbound Connection",
                "severity": "High"
            })

    return attach_mitre(alerts)


def build_anomaly_alerts(logs):
    alerts = []

    if not logs:
        return alerts

    volume_by_device_hour = defaultdict(int)
    high_by_device_hour = defaultdict(int)
    offhours_by_device_day = defaultdict(int)
    latest_time_by_device = {}

    for log in logs:
        device = log["device_name"]
        severity = log["severity"].strip().title()
        event_time = log["event_time"]
        dt = parse_event_time(event_time)

        latest_time_by_device[device] = event_time

        if not dt:
            continue

        hour_bucket = dt.strftime("%Y-%m-%d %H:00:00")
        day_bucket = dt.strftime("%Y-%m-%d")

        volume_by_device_hour[(device, hour_bucket)] += 1

        if severity == "High":
            high_by_device_hour[(device, hour_bucket)] += 1

        if dt.hour < 6 or dt.hour >= 20:
            offhours_by_device_day[(device, day_bucket)] += 1

    volume_history = defaultdict(list)
    for (device, hour_bucket), count in volume_by_device_hour.items():
        volume_history[device].append((hour_bucket, count))

    for device, entries in volume_history.items():
        counts = [count for _, count in entries]
        avg_count = sum(counts) / len(counts) if counts else 0

        for hour_bucket, count in entries:
            if count >= 5 and count > avg_count * 1.8:
                alerts.append({
                    "time": hour_bucket,
                    "device": device,
                    "alert_type": f"Anomalous Event Volume ({count} events vs avg {avg_count:.1f})",
                    "severity": "High"
                })

    high_history = defaultdict(list)
    for (device, hour_bucket), count in high_by_device_hour.items():
        high_history[device].append((hour_bucket, count))

    for device, entries in high_history.items():
        counts = [count for _, count in entries]
        avg_count = sum(counts) / len(counts) if counts else 0

        for hour_bucket, count in entries:
            if count >= 3 and count > avg_count * 1.5:
                alerts.append({
                    "time": hour_bucket,
                    "device": device,
                    "alert_type": f"Anomalous High-Severity Activity ({count} high events vs avg {avg_count:.1f})",
                    "severity": "High"
                })

    offhours_history = defaultdict(list)
    for (device, day_bucket), count in offhours_by_device_day.items():
        offhours_history[device].append((day_bucket, count))

    for device, entries in offhours_history.items():
        counts = [count for _, count in entries]
        avg_count = sum(counts) / len(counts) if counts else 0

        for day_bucket, count in entries:
            if count >= 3 and count > max(1, avg_count * 1.5):
                alerts.append({
                    "time": f"{day_bucket} 23:59:59",
                    "device": device,
                    "alert_type": f"Anomalous Off-Hours Pattern ({count} off-hours events)",
                    "severity": "Medium"
                })

    unique_alerts = []
    seen = set()

    for alert in alerts:
        key = (alert["time"], alert["device"], alert["alert_type"], alert["severity"])
        if key not in seen:
            seen.add(key)
            unique_alerts.append(alert)

    return attach_mitre(sorted(unique_alerts, key=lambda x: x["time"], reverse=True))


def build_log_alerts():
    logs = get_logs()
    alerts = []

    failed_login_counts = defaultdict(int)
    high_severity_counts = defaultdict(int)
    source_ips_by_device = defaultdict(set)
    hourly_counts = defaultdict(int)
    latest_time_by_device = {}
    off_hours_counts = defaultdict(int)
    ioc_lookup = get_ioc_lookup()

    for log in logs:
        device_name = log["device_name"]
        event_type = log["event_type"].strip().lower()
        severity = log["severity"].strip().title()
        event_time = log["event_time"]
        source_ip = (log["source_ip"] or "").strip()
        destination_ip = (log["destination_ip"] or "").strip()
        dt = parse_event_time(event_time)

        latest_time_by_device[device_name] = event_time

        if source_ip:
            source_ips_by_device[device_name].add(source_ip)

        if severity == "High":
            high_severity_counts[device_name] += 1

        if event_type == "failed_login":
            failed_login_counts[device_name] += 1

        if dt:
            hour_bucket = dt.strftime("%Y-%m-%d %H:00:00")
            hourly_counts[(device_name, hour_bucket)] += 1

            if dt.hour < 6 or dt.hour >= 20:
                off_hours_counts[device_name] += 1

        for ip_value in [source_ip, destination_ip]:
            if ip_value and ip_value in ioc_lookup:
                match = ioc_lookup[ip_value]
                alerts.append({
                    "time": event_time,
                    "device": device_name,
                    "alert_type": f"Known Malicious IP Contact ({match['threat_label']})",
                    "severity": match["severity"]
                })

        if event_type == "unknown_connection":
            alerts.append({
                "time": event_time,
                "device": device_name,
                "alert_type": "Suspicious Outbound Traffic",
                "severity": "High"
            })

        elif event_type == "malware_detected":
            alerts.append({
                "time": event_time,
                "device": device_name,
                "alert_type": "Malware Detected",
                "severity": "High"
            })

        elif event_type == "device_offline":
            alerts.append({
                "time": event_time,
                "device": device_name,
                "alert_type": "Device Offline",
                "severity": "Medium"
            })

        elif event_type == "firmware_change":
            alerts.append({
                "time": event_time,
                "device": device_name,
                "alert_type": "Firmware Change Detected",
                "severity": "Medium"
            })

    for device_name, count in failed_login_counts.items():
        if count >= 5:
            alerts.append({
                "time": latest_time_by_device.get(device_name, "Unknown"),
                "device": device_name,
                "alert_type": f"Brute Force Suspected ({count} failed logins)",
                "severity": "High"
            })

    for device_name, ip_set in source_ips_by_device.items():
        if len(ip_set) >= 3:
            alerts.append({
                "time": latest_time_by_device.get(device_name, "Unknown"),
                "device": device_name,
                "alert_type": f"Multiple Source IPs Targeting Device ({len(ip_set)} IPs)",
                "severity": "High"
            })

    for (device_name, hour_bucket), count in hourly_counts.items():
        if count >= 4:
            alerts.append({
                "time": hour_bucket,
                "device": device_name,
                "alert_type": f"Event Spike Detected ({count} events in one hour)",
                "severity": "High"
            })

    for device_name, count in off_hours_counts.items():
        if count >= 2:
            alerts.append({
                "time": latest_time_by_device.get(device_name, "Unknown"),
                "device": device_name,
                "alert_type": f"Off-Hours Access Detected ({count} events)",
                "severity": "Medium"
            })

    for device_name, count in high_severity_counts.items():
        if count >= 3:
            alerts.append({
                "time": latest_time_by_device.get(device_name, "Unknown"),
                "device": device_name,
                "alert_type": f"Critical Escalation ({count} high severity events)",
                "severity": "High"
            })

    unique_alerts = []
    seen = set()

    for alert in alerts:
        key = (alert["time"], alert["device"], alert["alert_type"], alert["severity"])
        if key not in seen:
            seen.add(key)
            unique_alerts.append(alert)

    enriched_alerts = attach_mitre(sorted(unique_alerts, key=lambda x: x["time"], reverse=True))
    anomaly_alerts = build_anomaly_alerts(logs)

    combined = enriched_alerts + anomaly_alerts
    deduped = []
    seen2 = set()

    for alert in combined:
        key = (alert["time"], alert["device"], alert["alert_type"], alert["severity"])
        if key not in seen2:
            seen2.add(key)
            deduped.append(alert)

    return sorted(deduped, key=lambda x: x["time"], reverse=True)


def build_timeline_data(device_name):
    logs = get_logs_for_device(device_name)

    labels = []
    values = []
    point_styles = []

    severity_map = {
        "Low": 1,
        "Medium": 2,
        "High": 3
    }

    for log in logs:
        labels.append(log["event_time"])
        severity = log["severity"].strip().title()
        values.append(severity_map.get(severity, 1))

        if severity == "High":
            point_styles.append("#ef4444")
        elif severity == "Medium":
            point_styles.append("#f59e0b")
        else:
            point_styles.append("#22c55e")

    return labels, values, point_styles, logs


def build_executive_summary(devices, alerts):
    total_devices = len(devices)
    high_risk_devices = len([d for d in devices if d["risk"] == "High"])
    total_alerts = len(alerts)

    if alerts:
        top_device = Counter(a["device"] for a in alerts).most_common(1)[0][0]
        top_tactic = Counter(a["mitre_tactic"] for a in alerts).most_common(1)[0][0]
    else:
        top_device = "No specific device"
        top_tactic = "No dominant tactic"

    ioc_hits = len([a for a in alerts if "Known Malicious IP Contact" in a["alert_type"]])
    anomaly_hits = len([a for a in alerts if "Anomalous" in a["alert_type"]])

    summary_parts = [
        f"SecurePulse is currently monitoring {total_devices} connected medical devices."
    ]

    if high_risk_devices > 0:
        summary_parts.append(
            f"{high_risk_devices} device{'s are' if high_risk_devices != 1 else ' is'} currently rated high risk."
        )
    else:
        summary_parts.append("No devices are currently rated high risk.")

    if total_alerts > 0:
        summary_parts.append(
            f"The platform identified {total_alerts} active security alert{'s' if total_alerts != 1 else ''}."
        )
        summary_parts.append(f"The most affected device is {top_device}.")
        summary_parts.append(f"The most common MITRE ATT&CK tactic observed is {top_tactic}.")
    else:
        summary_parts.append("No active security alerts were detected at this time.")

    if ioc_hits > 0:
        summary_parts.append(
            f"{ioc_hits} alert{'s' if ioc_hits != 1 else ''} matched the IOC watchlist, indicating known suspicious infrastructure contact."
        )

    if anomaly_hits > 0:
        summary_parts.append(
            f"{anomaly_hits} anomaly-based alert{'s were' if anomaly_hits != 1 else ' was'} generated from unusual device behavior patterns."
        )

    if high_risk_devices > 0 or total_alerts > 0:
        summary_parts.append(
            "Security teams should prioritize investigation of the highest-risk devices and review related alert activity."
        )
    else:
        summary_parts.append(
            "Current security posture appears stable, but continued monitoring is recommended."
        )

    return " ".join(summary_parts)


@app.route("/")
def dashboard():
    devices = get_devices()
    device_alerts = build_device_alerts(devices)
    log_alerts = build_log_alerts()
    all_alerts = sorted(device_alerts + log_alerts, key=lambda x: x["time"], reverse=True)
    watchlist = get_ioc_watchlist()

    total_devices = len(devices)
    active_alerts = len(all_alerts)
    high_risk_devices = len([d for d in devices if d["risk"] == "High"])
    compliant_devices = len([d for d in devices if not d["outdated_firmware"]])
    patch_compliance = f"{int((compliant_devices / len(devices)) * 100)}%" if devices else "0%"

    risk_counts = {
        "High": len([d for d in devices if d["risk"] == "High"]),
        "Medium": len([d for d in devices if d["risk"] == "Medium"]),
        "Low": len([d for d in devices if d["risk"] == "Low"])
    }

    department_counts = {}
    for device in devices:
        dept = device["department"]
        department_counts[dept] = department_counts.get(dept, 0) + 1

    alert_counts = {
        "High": len([a for a in all_alerts if a["severity"] == "High"]),
        "Medium": len([a for a in all_alerts if a["severity"] == "Medium"]),
        "Low": len([a for a in all_alerts if a["severity"] == "Low"])
    }

    top_devices = sorted(devices, key=lambda x: x["risk_score"], reverse=True)[:5]
    high_percent = int((risk_counts["High"] / total_devices) * 100) if total_devices else 0
    recent_alerts = all_alerts[:5]
    executive_summary = build_executive_summary(devices, all_alerts)
    ioc_hit_count = len([a for a in all_alerts if "Known Malicious IP Contact" in a["alert_type"]])
    anomaly_hit_count = len([a for a in all_alerts if "Anomalous" in a["alert_type"]])

    return render_template(
        "dashboard.html",
        total_devices=total_devices,
        active_alerts=active_alerts,
        high_risk_devices=high_risk_devices,
        patch_compliance=patch_compliance,
        high_percent=high_percent,
        risk_labels=list(risk_counts.keys()),
        risk_values=list(risk_counts.values()),
        department_labels=list(department_counts.keys()),
        department_values=list(department_counts.values()),
        alert_labels=list(alert_counts.keys()),
        alert_values=list(alert_counts.values()),
        top_devices=top_devices,
        alerts=recent_alerts,
        executive_summary=executive_summary,
        ioc_hit_count=ioc_hit_count,
        anomaly_hit_count=anomaly_hit_count,
        watchlist_count=len(watchlist)
    )


@app.route("/devices")
def devices():
    all_devices = get_devices()

    search = request.args.get("search", "").strip().lower()
    risk_filter = request.args.get("risk", "").strip()
    status_filter = request.args.get("status", "").strip()
    department_filter = request.args.get("department", "").strip()

    filtered_devices = all_devices

    if search:
        filtered_devices = [
            d for d in filtered_devices
            if search in d["name"].lower()
            or search in d["type"].lower()
            or search in d["department"].lower()
        ]

    if risk_filter:
        filtered_devices = [d for d in filtered_devices if d["risk"] == risk_filter]

    if status_filter:
        filtered_devices = [d for d in filtered_devices if d["status"] == status_filter]

    if department_filter:
        filtered_devices = [d for d in filtered_devices if d["department"] == department_filter]

    departments = sorted(list(set(d["department"] for d in all_devices)))

    return render_template(
        "devices.html",
        devices=filtered_devices,
        search=search,
        risk_filter=risk_filter,
        status_filter=status_filter,
        department_filter=department_filter,
        departments=departments
    )


@app.route("/device/<int:device_id>")
def device_detail(device_id):
    device = get_device_by_id(device_id)

    if not device:
        return "Device not found", 404

    score, risk = calculate_risk(device)
    device["risk_score"] = score
    device["risk"] = risk

    logs = get_logs_for_device(device["name"])
    alerts = []

    if device["outdated_firmware"]:
        alerts.append({"alert": "Outdated Firmware", "severity": "Medium"})
    if device["failed_logins"] >= 5:
        alerts.append({"alert": "Repeated Failed Login", "severity": "High"})
    if device["unknown_ip"]:
        alerts.append({"alert": "Unknown Connection", "severity": "High"})

    return render_template(
        "device_detail.html",
        device=device,
        logs=logs,
        alerts=alerts
    )


@app.route("/timeline")
def timeline():
    devices = get_devices()
    selected_device = request.args.get("device", "").strip()

    if not selected_device and devices:
        selected_device = devices[0]["name"]

    timeline_labels = []
    timeline_values = []
    timeline_colors = []
    device_logs = []

    if selected_device:
        timeline_labels, timeline_values, timeline_colors, device_logs = build_timeline_data(selected_device)

    device_names = [d["name"] for d in devices]

    return render_template(
        "timeline.html",
        device_names=device_names,
        selected_device=selected_device,
        timeline_labels=timeline_labels,
        timeline_values=timeline_values,
        timeline_colors=timeline_colors,
        device_logs=list(reversed(device_logs))[-10:]
    )


@app.route("/alerts")
def alerts():
    devices = get_devices()
    device_alerts = build_device_alerts(devices)
    log_alerts = build_log_alerts()
    all_alerts = sorted(device_alerts + log_alerts, key=lambda x: x["time"], reverse=True)

    return render_template("alerts.html", alerts=all_alerts)


@app.route("/logs")
def logs():
    return render_template("logs.html", logs=get_logs())


@app.route("/ioc-watchlist")
def ioc_watchlist():
    watchlist = get_ioc_watchlist()
    return render_template("ioc_watchlist.html", watchlist=watchlist)


@app.route("/upload-logs", methods=["GET", "POST"])
def upload_logs():
    message = ""
    error = ""

    if request.method == "POST":
        file = request.files.get("logfile")

        if not file or file.filename == "":
            error = "Please choose a CSV file."
            return render_template("upload_logs.html", message=message, error=error)

        try:
            content = file.read().decode("utf-8")
            stream = io.StringIO(content)
            reader = csv.DictReader(stream)

            required_columns = [
                "device_name",
                "event_type",
                "severity",
                "source_ip",
                "destination_ip",
                "event_time"
            ]

            if not reader.fieldnames:
                error = "CSV file is empty or invalid."
                return render_template("upload_logs.html", message=message, error=error)

            missing_columns = [col for col in required_columns if col not in reader.fieldnames]
            if missing_columns:
                error = f"Missing columns: {', '.join(missing_columns)}"
                return render_template("upload_logs.html", message=message, error=error)

            rows_to_insert = []
            uploaded_count = 0

            for row in reader:
                device_name = row["device_name"].strip()
                event_type = row["event_type"].strip()
                severity = row["severity"].strip().title()
                source_ip = row["source_ip"].strip()
                destination_ip = row["destination_ip"].strip()
                event_time = row["event_time"].strip()

                if not device_name or not event_type or not severity or not event_time:
                    continue

                rows_to_insert.append((
                    device_name,
                    event_type,
                    severity,
                    source_ip,
                    destination_ip,
                    event_time
                ))
                uploaded_count += 1

            conn = get_connection()
            cursor = conn.cursor()
            cursor.executemany("""
                INSERT INTO logs (
                    device_name, event_type, severity, source_ip, destination_ip, event_time
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, rows_to_insert)
            conn.commit()
            conn.close()

            message = f"{uploaded_count} log events uploaded successfully."

        except Exception as e:
            error = f"Upload failed: {str(e)}"

    return render_template("upload_logs.html", message=message, error=error)


@app.route("/clear-logs", methods=["POST"])
def clear_logs():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM logs")
    conn.commit()
    conn.close()
    return redirect(url_for("logs"))


@app.route("/add-device", methods=["GET", "POST"])
def add_device():
    if request.method == "POST":
        name = request.form["name"]
        device_type = request.form["type"]
        department = request.form["department"]
        status = request.form["status"]
        outdated_firmware = 1 if request.form.get("outdated_firmware") == "on" else 0
        failed_logins = int(request.form["failed_logins"])
        unknown_ip = 1 if request.form.get("unknown_ip") == "on" else 0

        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO devices (
                name, type, department, status,
                outdated_firmware, failed_logins, unknown_ip
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            name,
            device_type,
            department,
            status,
            outdated_firmware,
            failed_logins,
            unknown_ip
        ))
        conn.commit()
        conn.close()

        return redirect(url_for("devices"))

    return render_template("add_device.html")


@app.route("/edit-device/<int:device_id>", methods=["GET", "POST"])
def edit_device(device_id):
    device = get_device_by_id(device_id)

    if not device:
        return "Device not found", 404

    if request.method == "POST":
        name = request.form["name"]
        device_type = request.form["type"]
        department = request.form["department"]
        status = request.form["status"]
        outdated_firmware = 1 if request.form.get("outdated_firmware") == "on" else 0
        failed_logins = int(request.form["failed_logins"])
        unknown_ip = 1 if request.form.get("unknown_ip") == "on" else 0

        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE devices
            SET name = ?, type = ?, department = ?, status = ?,
                outdated_firmware = ?, failed_logins = ?, unknown_ip = ?
            WHERE id = ?
        """, (
            name,
            device_type,
            department,
            status,
            outdated_firmware,
            failed_logins,
            unknown_ip,
            device_id
        ))
        conn.commit()
        conn.close()

        return redirect(url_for("devices"))

    return render_template("edit_device.html", device=device)


@app.route("/delete-device/<int:device_id>", methods=["POST"])
def delete_device(device_id):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM devices WHERE id = ?", (device_id,))
    conn.commit()
    conn.close()

    return redirect(url_for("devices"))


@app.route("/export/report")
def export_report():
    devices = get_devices()
    logs = get_logs()
    watchlist = get_ioc_watchlist()
    device_alerts = build_device_alerts(devices)
    log_alerts = build_log_alerts()
    all_alerts = sorted(device_alerts + log_alerts, key=lambda x: x["time"], reverse=True)
    executive_summary = build_executive_summary(devices, all_alerts)

    total_devices = len(devices)
    active_alerts = len(all_alerts)
    high_risk_devices = len([d for d in devices if d["risk"] == "High"])
    compliant_devices = len([d for d in devices if not d["outdated_firmware"]])
    patch_compliance = f"{int((compliant_devices / len(devices)) * 100)}%" if devices else "0%"
    anomaly_hits = len([a for a in all_alerts if "Anomalous" in a["alert_type"]])

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow(["SECUREPULSE SECURITY REPORT"])
    writer.writerow([])
    writer.writerow(["EXECUTIVE SUMMARY"])
    writer.writerow([executive_summary])
    writer.writerow([])

    writer.writerow(["SUMMARY"])
    writer.writerow(["Metric", "Value"])
    writer.writerow(["Total Devices", total_devices])
    writer.writerow(["Active Alerts", active_alerts])
    writer.writerow(["High Risk Devices", high_risk_devices])
    writer.writerow(["Patch Compliance", patch_compliance])
    writer.writerow(["IOC Watchlist Entries", len(watchlist)])
    writer.writerow(["IOC Watchlist Hits", len([a for a in all_alerts if 'Known Malicious IP Contact' in a['alert_type']])])
    writer.writerow(["Anomaly Alerts", anomaly_hits])
    writer.writerow([])

    writer.writerow(["DEVICES"])
    writer.writerow([
        "ID", "Name", "Type", "Department", "Status",
        "Outdated Firmware", "Failed Logins", "Unknown IP",
        "Risk Score", "Risk Level"
    ])

    for d in devices:
        writer.writerow([
            d["id"],
            d["name"],
            d["type"],
            d["department"],
            d["status"],
            d["outdated_firmware"],
            d["failed_logins"],
            d["unknown_ip"],
            d["risk_score"],
            d["risk"]
        ])

    writer.writerow([])
    writer.writerow(["ALERTS"])
    writer.writerow(["Time", "Device", "Alert Type", "Severity", "MITRE Tactic", "MITRE Technique"])

    for a in all_alerts:
        writer.writerow([
            a["time"],
            a["device"],
            a["alert_type"],
            a["severity"],
            a["mitre_tactic"],
            a["mitre_technique"]
        ])

    writer.writerow([])
    writer.writerow(["IOC WATCHLIST"])
    writer.writerow(["IOC Value", "IOC Type", "Threat Label", "Severity", "Source"])

    for item in watchlist:
        writer.writerow([
            item["ioc_value"],
            item["ioc_type"],
            item["threat_label"],
            item["severity"],
            item["source_name"]
        ])

    writer.writerow([])
    writer.writerow(["LOGS"])
    writer.writerow([
        "ID", "Device Name", "Event Type", "Severity",
        "Source IP", "Destination IP", "Event Time"
    ])

    for log in logs:
        writer.writerow([
            log["id"],
            log["device_name"],
            log["event_type"],
            log["severity"],
            log["source_ip"],
            log["destination_ip"],
            log["event_time"]
        ])

    csv_data = output.getvalue()
    output.close()

    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=securepulse_report.csv"}
    )


@app.route("/export/pdf")
def export_pdf():

    devices = get_devices()
    alerts = build_alerts()

    buffer = io.BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()
    elements = []

    # =========================
    # TITLE
    # =========================
    elements.append(Paragraph("<b>SecurePulse Security Report</b>", styles["Title"]))
    elements.append(Spacer(1, 20))

    # =========================
    # SUMMARY
    # =========================
    elements.append(Paragraph("<b>Summary</b>", styles["Heading2"]))
    elements.append(Spacer(1, 10))

    summary_data = [
        ["Metric", "Value"],
        ["Total Devices", str(len(devices))],
        ["Active Alerts", str(len(alerts))],
        ["High Risk Devices", str(len([d for d in devices if d["risk"] == "High"]))],
    ]

    summary_table = Table(summary_data, colWidths=[250, 150])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))

    elements.append(summary_table)
    elements.append(Spacer(1, 25))

    # =========================
    # DEVICES
    # =========================
    elements.append(Paragraph("<b>Devices</b>", styles["Heading2"]))
    elements.append(Spacer(1, 10))

    device_data = [["Name", "Dept", "Status", "Risk"]]

    for d in devices:
        device_data.append([
            d["name"],
            d["department"],
            d["status"],
            d["risk"]
        ])

    device_table = Table(device_data, colWidths=[170, 110, 80, 80])

    device_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))

    elements.append(device_table)
    elements.append(Spacer(1, 25))

    # =========================
    # ALERTS (FIXED CLEAN)
    # =========================
    elements.append(Paragraph("<b>Alerts</b>", styles["Heading2"]))
    elements.append(Spacer(1, 10))

    alert_data = [["Time", "Device", "Type", "Severity"]]

    for a in alerts[:12]:
        alert_data.append([
            a["time"],
            a["device"],
            Paragraph(a["alert_type"], styles["BodyText"]),  # WRAP
            a["severity"]
        ])

    alert_table = Table(
        alert_data,
        colWidths=[100, 120, 220, 70]  # 🔥 PERFECT BALANCE
    )

    alert_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.red),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),

        # CENTER severity
        ("ALIGN", (3, 1), (3, -1), "CENTER"),
    ]))

    elements.append(alert_table)

    # =========================
    # BUILD PDF
    # =========================
    doc.build(elements)

    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name="securepulse_report.pdf",
        mimetype="application/pdf"
    )


if __name__ == "__main__":
    init_db()
    seed_devices()
    seed_ioc_watchlist()
    app.run(debug=True)
