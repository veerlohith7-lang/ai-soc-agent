#!/usr/bin/env python3
"""
Correlation Engine — PRJ-10
Groups related alerts into incidents.
This is what makes a SOC effective —
seeing the attack story not just individual alerts.
Author: Lohith
"""

import os
import json
import requests
from datetime import datetime, timedelta
from collections import defaultdict

GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")
GROQ_URL     = "https://api.groq.com/openai/v1/chat/completions"
MODEL        = "llama-3.3-70b-versatile"


def correlate_by_ip(alerts):
    """
    Group alerts that share the same source or dest IP.
    Same attacker IP across multiple alerts = one incident.
    """
    ip_groups = defaultdict(list)

    for alert in alerts:
        if alert.source_ip:
            ip_groups[alert.source_ip].append(alert)
        if alert.dest_ip and "/" not in alert.dest_ip:
            ip_groups[alert.dest_ip].append(alert)

    # Only return groups with more than one alert
    correlated = {
        ip: alts for ip, alts in ip_groups.items()
        if len(alts) > 1
    }
    return correlated


def correlate_by_hostname(alerts):
    """
    Group alerts from the same host.
    Multiple alerts on one machine = likely compromised.
    """
    host_groups = defaultdict(list)

    for alert in alerts:
        if alert.hostname:
            host_groups[alert.hostname].append(alert)

    return {
        h: alts for h, alts in host_groups.items()
        if len(alts) > 1
    }


def correlate_by_time_window(alerts, window_minutes=60):
    """
    Group alerts that occur within a time window.
    Attack chains happen in sequence — time matters.
    """
    if not alerts:
        return []

    sorted_alerts = sorted(
        alerts,
        key=lambda a: a.timestamp
    )

    groups  = []
    current = [sorted_alerts[0]]

    for alert in sorted_alerts[1:]:
        try:
            prev_time = datetime.fromisoformat(
                current[-1].timestamp
            )
            curr_time = datetime.fromisoformat(
                alert.timestamp
            )
            diff = abs(
                (curr_time - prev_time).total_seconds()
            )
            if diff <= window_minutes * 60:
                current.append(alert)
            else:
                if len(current) > 1:
                    groups.append(current)
                current = [alert]
        except Exception:
            current.append(alert)

    if len(current) > 1:
        groups.append(current)

    return groups


def build_incidents(alerts):
    """
    Combine all correlation methods to build
    incident groups — the full attack story.
    """
    print("\n[*] Running correlation engine...")

    incidents   = []
    assigned    = set()

    # Method 1: IP-based correlation
    ip_groups = correlate_by_ip(alerts)
    for ip, alts in ip_groups.items():
        alert_ids = [a.alert_id for a in alts]
        new_ids   = [i for i in alert_ids
                     if i not in assigned]
        if len(new_ids) > 1:
            incident_id = f"INC-{len(incidents)+1:04d}"
            incidents.append({
                "incident_id":    incident_id,
                "correlation":    "IP_BASED",
                "pivot":          ip,
                "alerts":         alts,
                "alert_ids":      alert_ids,
                "alert_count":    len(alts),
                "severity":       max(
                    [a.severity for a in alts],
                    key=lambda s: {
                        "CRITICAL": 4, "HIGH": 3,
                        "MEDIUM": 2, "LOW": 1
                    }.get(s, 0)
                )
            })
            assigned.update(alert_ids)
            print(f"  [+] {incident_id}: "
                  f"{len(alts)} alerts correlated by IP "
                  f"{ip}")

    # Method 2: Hostname correlation
    host_groups = correlate_by_hostname(alerts)
    for host, alts in host_groups.items():
        alert_ids = [a.alert_id for a in alts]
        new_ids   = [i for i in alert_ids
                     if i not in assigned]
        if len(new_ids) > 1:
            incident_id = f"INC-{len(incidents)+1:04d}"
            incidents.append({
                "incident_id":    incident_id,
                "correlation":    "HOST_BASED",
                "pivot":          host,
                "alerts":         alts,
                "alert_ids":      alert_ids,
                "alert_count":    len(alts),
                "severity":       max(
                    [a.severity for a in alts],
                    key=lambda s: {
                        "CRITICAL": 4, "HIGH": 3,
                        "MEDIUM": 2, "LOW": 1
                    }.get(s, 0)
                )
            })
            assigned.update(alert_ids)
            print(f"  [+] {incident_id}: "
                  f"{len(alts)} alerts correlated by "
                  f"host {host}")

    # Remaining single alerts become their own incidents
    for alert in alerts:
        if alert.alert_id not in assigned:
            incident_id = f"INC-{len(incidents)+1:04d}"
            incidents.append({
                "incident_id":  incident_id,
                "correlation":  "SINGLE_ALERT",
                "pivot":        alert.alert_id,
                "alerts":       [alert],
                "alert_ids":    [alert.alert_id],
                "alert_count":  1,
                "severity":     alert.severity
            })
            assigned.add(alert.alert_id)

    print(f"\n  [+] Built {len(incidents)} incidents "
          f"from {len(alerts)} alerts")
    return incidents


def generate_incident_summary(incident):
    """
    Use AI to write a narrative summary
    of what happened across correlated alerts.
    """
    if not GROQ_API_KEY:
        return "API key not set"

    alerts = incident["alerts"]
    alert_descriptions = "\n".join([
        f"  - [{a.severity}] {a.alert_type}: "
        f"{a.description} "
        f"(IP: {a.source_ip or 'N/A'}, "
        f"Host: {a.hostname or 'N/A'})"
        for a in alerts
    ])

    prompt = f"""You are a SOC lead reviewing a correlated
security incident.

INCIDENT ID: {incident['incident_id']}
CORRELATION: {incident['correlation']}
SEVERITY:    {incident['severity']}
ALERTS ({len(alerts)}):
{alert_descriptions}

Write a 3-paragraph incident narrative:
1. What attack occurred (technical summary)
2. Timeline and progression of the attack
3. Business impact and urgency

Then add:
ATTACK PATTERN: (name the attack — e.g. "APT lateral
movement", "Ransomware delivery chain")
CONFIDENCE: HIGH/MEDIUM/LOW

Keep total response under 250 words."""

    headers = {
        "Authorization": f"Bearer {GROQ_API_KEY}",
        "Content-Type":  "application/json"
    }
    payload = {
        "model":       MODEL,
        "max_tokens":  400,
        "temperature": 0.1,
        "messages": [
            {
                "role":    "system",
                "content": (
                    "You are a senior SOC analyst. "
                    "Be concise and professional."
                )
            },
            {
                "role":    "user",
                "content": prompt
            }
        ]
    }

    try:
        r = requests.post(
            GROQ_URL, headers=headers,
            json=payload, timeout=30
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]
    except Exception as e:
        return f"Error: {str(e)}"


if __name__ == "__main__":
    from alert_ingestion import (generate_sample_alerts,
                                  print_alert_summary)
    print("\n[*] Testing correlation engine...\n")
    alerts    = generate_sample_alerts()
    incidents = build_incidents(alerts)

    print("\n" + "=" * 60)
    print("  INCIDENT CORRELATION RESULTS")
    print("=" * 60)
    for inc in incidents:
        print(f"\n  {inc['incident_id']} | "
              f"{inc['severity']} | "
              f"{inc['correlation']}")
        print(f"  Alerts: "
              f"{', '.join(inc['alert_ids'])}")
