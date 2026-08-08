#!/usr/bin/env python3
"""
Alert Ingestion — PRJ-10
Ingests security alerts from multiple sources
and normalises them into a standard format.
Author: Lohith
"""

import json
import random
from datetime import datetime, timedelta


# ── Standardised alert schema ─────────────────────────────
class Alert:
    def __init__(
        self,
        alert_id,
        source,
        severity,
        alert_type,
        description,
        source_ip=None,
        dest_ip=None,
        user=None,
        hostname=None,
        raw_data=None,
        timestamp=None
    ):
        self.alert_id    = alert_id
        self.source      = source
        self.severity    = severity
        self.alert_type  = alert_type
        self.description = description
        self.source_ip   = source_ip
        self.dest_ip     = dest_ip
        self.user        = user
        self.hostname    = hostname
        self.raw_data    = raw_data or {}
        self.timestamp   = (timestamp or
                            datetime.now().isoformat())
        self.status      = "NEW"
        self.tags        = []

    def to_dict(self):
        return {
            "alert_id":    self.alert_id,
            "source":      self.source,
            "severity":    self.severity,
            "alert_type":  self.alert_type,
            "description": self.description,
            "source_ip":   self.source_ip,
            "dest_ip":     self.dest_ip,
            "user":        self.user,
            "hostname":    self.hostname,
            "timestamp":   self.timestamp,
            "status":      self.status,
            "tags":        self.tags,
            "raw_data":    self.raw_data
        }

    def __repr__(self):
        return (f"Alert({self.alert_id}, "
                f"{self.severity}, {self.alert_type})")


def generate_sample_alerts():
    """
    Generate realistic sample security alerts
    that the agent will investigate.
    Includes correlated alerts that belong together.
    """
    now  = datetime.now()
    alerts = []

    # ── Scenario 1: SSH brute force leading to success ────
    # These three alerts are correlated — same attacker IP
    alerts.append(Alert(
        alert_id    = "ALT-001",
        source      = "Wazuh SIEM",
        severity    = "HIGH",
        alert_type  = "SSH_BRUTE_FORCE",
        description = "Multiple failed SSH login attempts detected",
        source_ip   = "45.33.32.156",
        dest_ip     = "192.168.56.2",
        hostname    = "web-server-01",
        timestamp   = (now - timedelta(minutes=30)).isoformat(),
        raw_data    = {
            "failed_attempts": 247,
            "usernames_tried": ["root", "admin", "ubuntu"],
            "port":            22,
            "duration_secs":   180
        }
    ))

    alerts.append(Alert(
        alert_id    = "ALT-002",
        source      = "Wazuh SIEM",
        severity    = "CRITICAL",
        alert_type  = "SUCCESSFUL_LOGIN_AFTER_FAILURES",
        description = "Successful SSH login after 247 failures",
        source_ip   = "45.33.32.156",
        dest_ip     = "192.168.56.2",
        user        = "root",
        hostname    = "web-server-01",
        timestamp   = (now - timedelta(minutes=25)).isoformat(),
        raw_data    = {
            "auth_method":    "password",
            "session_opened": True,
            "prior_failures": 247
        }
    ))

    alerts.append(Alert(
        alert_id    = "ALT-003",
        source      = "Network IDS",
        severity    = "HIGH",
        alert_type  = "LATERAL_MOVEMENT",
        description = "Suspicious internal scanning from compromised host",
        source_ip   = "192.168.56.2",
        dest_ip     = "192.168.56.0/24",
        hostname    = "web-server-01",
        timestamp   = (now - timedelta(minutes=20)).isoformat(),
        raw_data    = {
            "ports_scanned":  [22, 80, 443, 3306, 5432],
            "hosts_scanned":  14,
            "scan_tool":      "nmap-like pattern"
        }
    ))

    # ── Scenario 2: Web application attack ────────────────
    alerts.append(Alert(
        alert_id    = "ALT-004",
        source      = "WAF",
        severity    = "HIGH",
        alert_type  = "SQL_INJECTION",
        description = "SQL injection payload detected in web request",
        source_ip   = "103.114.163.1",
        dest_ip     = "192.168.1.100",
        hostname    = "web-app-01",
        timestamp   = (now - timedelta(minutes=15)).isoformat(),
        raw_data    = {
            "url":     "/api/users?id=1 OR 1=1",
            "payload": "1 OR 1=1",
            "method":  "GET",
            "status":  200,
            "response_size": 15420
        }
    ))

    alerts.append(Alert(
        alert_id    = "ALT-005",
        source      = "WAF",
        severity    = "CRITICAL",
        alert_type  = "DATA_EXFILTRATION",
        description = "Large data transfer to external IP after SQLi",
        source_ip   = "192.168.1.100",
        dest_ip     = "103.114.163.1",
        hostname    = "web-app-01",
        timestamp   = (now - timedelta(minutes=10)).isoformat(),
        raw_data    = {
            "bytes_sent":    2547832,
            "duration_secs": 45,
            "protocol":      "HTTPS",
            "port":          443
        }
    ))

    # ── Scenario 3: Ransomware indicators ─────────────────
    alerts.append(Alert(
        alert_id    = "ALT-006",
        source      = "EDR",
        severity    = "CRITICAL",
        alert_type  = "RANSOMWARE_INDICATOR",
        description = "Mass file encryption behavior detected",
        source_ip   = None,
        dest_ip     = None,
        user        = "john.smith",
        hostname    = "workstation-42",
        timestamp   = (now - timedelta(minutes=5)).isoformat(),
        raw_data    = {
            "files_encrypted":    847,
            "extension_added":    ".locked",
            "process":            "svchost.exe",
            "ransom_note_found":  True,
            "shadow_copies_deleted": True,
            "bitcoin_address":    "1A1zP1eP5QGefi2DMPTfTL5SLmv7"
        }
    ))

    # ── Scenario 4: Insider threat ─────────────────────────
    alerts.append(Alert(
        alert_id    = "ALT-007",
        source      = "DLP",
        severity    = "HIGH",
        alert_type  = "DATA_EXFILTRATION",
        description = "Employee uploading sensitive files to personal cloud",
        source_ip   = "192.168.1.55",
        dest_ip     = "34.102.136.180",
        user        = "alice.wong",
        hostname    = "laptop-alice",
        timestamp   = (now - timedelta(minutes=2)).isoformat(),
        raw_data    = {
            "files_uploaded":   23,
            "total_size_mb":    450,
            "destination":      "dropbox.com",
            "file_types":       ["xlsx", "pdf", "docx"],
            "classification":   "CONFIDENTIAL",
            "outside_hours":    True
        }
    ))

    print(f"[+] Generated {len(alerts)} sample alerts")
    return alerts


def load_alerts_from_json(filepath):
    """Load alerts from a JSON file."""
    try:
        with open(filepath) as f:
            data = json.load(f)
        alerts = []
        for a in data:
            alert = Alert(
                alert_id    = a.get("alert_id", "UNKNOWN"),
                source      = a.get("source", "unknown"),
                severity    = a.get("severity", "MEDIUM"),
                alert_type  = a.get("alert_type", "UNKNOWN"),
                description = a.get("description", ""),
                source_ip   = a.get("source_ip"),
                dest_ip     = a.get("dest_ip"),
                user        = a.get("user"),
                hostname    = a.get("hostname"),
                raw_data    = a.get("raw_data", {}),
                timestamp   = a.get("timestamp")
            )
            alerts.append(alert)
        return alerts
    except Exception as e:
        print(f"[-] Error loading alerts: {e}")
        return []


def print_alert_summary(alerts):
    """Print a summary of all ingested alerts."""
    print("\n" + "=" * 60)
    print("  ALERT INGESTION SUMMARY")
    print("=" * 60)
    print(f"  Total alerts: {len(alerts)}")

    by_severity = {}
    by_type     = {}
    for alert in alerts:
        by_severity[alert.severity] = \
            by_severity.get(alert.severity, 0) + 1
        by_type[alert.alert_type] = \
            by_type.get(alert.alert_type, 0) + 1

    print("\n  By severity:")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count = by_severity.get(sev, 0)
        if count:
            print(f"    {sev}: {count}")

    print("\n  By type:")
    for t, count in sorted(
        by_type.items(), key=lambda x: -x[1]
    ):
        print(f"    {t}: {count}")

    print("\n  Alert list:")
    for a in alerts:
        print(f"    [{a.severity:8s}] {a.alert_id} — "
              f"{a.alert_type}")
    print("=" * 60)


if __name__ == "__main__":
    print("\n[*] Testing alert ingestion...\n")
    alerts = generate_sample_alerts()
    print_alert_summary(alerts)
