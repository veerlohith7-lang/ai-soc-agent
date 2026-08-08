#!/usr/bin/env python3
"""
Report Writer — PRJ-10
Generates professional SOC incident reports
from agent investigation results.
Author: Lohith
"""

import os
import json
from datetime import datetime


def generate_incident_report(
    incident,
    investigation_results,
    output_file=None
):
    """
    Generate a professional incident report
    combining all agent investigation results.
    """
    now       = datetime.now()
    alerts    = incident["alerts"]
    inc_id    = incident["incident_id"]
    severity  = incident["severity"]

    lines = []

    # ── Header ─────────────────────────────────────────────
    lines += [
        "=" * 70,
        f"  SOC INCIDENT REPORT",
        "=" * 70,
        f"  Incident ID : {inc_id}",
        f"  Severity    : {severity}",
        f"  Alert count : {len(alerts)}",
        f"  Analyst     : AI SOC Agent (Lohith — PRJ-10)",
        f"  Generated   : {now.strftime('%Y-%m-%d %H:%M:%S')}",
        f"  Correlation : {incident['correlation']}",
        f"  Pivot       : {incident['pivot']}",
        "=" * 70,
        ""
    ]

    # ── Alert timeline ─────────────────────────────────────
    lines += ["ALERT TIMELINE", "-" * 70]
    sorted_alerts = sorted(
        alerts, key=lambda a: a.timestamp
    )
    for a in sorted_alerts:
        ts = a.timestamp[:19] if a.timestamp else "unknown"
        lines.append(
            f"  [{ts}] [{a.severity:8s}] "
            f"{a.alert_id} — {a.alert_type}"
        )
        if a.source_ip:
            lines.append(
                f"    Source: {a.source_ip} -> "
                f"{a.dest_ip or 'N/A'} | "
                f"Host: {a.hostname or 'N/A'}"
            )
    lines.append("")

    # ── Incident narrative ─────────────────────────────────
    if incident.get("narrative"):
        lines += [
            "INCIDENT NARRATIVE (AI-Generated)",
            "-" * 70,
            incident["narrative"],
            ""
        ]

    # ── Individual alert investigations ───────────────────
    lines += ["ALERT INVESTIGATIONS", "-" * 70]
    for alert_id, results in investigation_results.items():
        triage      = results.get("triage", {})
        intel       = results.get("intel", {})
        investigate = results.get("investigation", {})
        scoring     = results.get("scoring", {})
        actions     = results.get("actions", {})

        lines += [
            "",
            f"  Alert: {alert_id}",
            f"  {'─' * 54}",
            f"  Action:   {triage.get('action', 'N/A')}",
            f"  Severity: {scoring.get('final_severity', 'N/A')} "
            f"(score: {scoring.get('adjusted_score', 'N/A')}/100)",
        ]

        if intel.get("indicators"):
            lines.append("  Threat Intel Matches:")
            for ind in intel["indicators"]:
                lines.append(
                    f"    [!] {ind['type'].upper()}: "
                    f"{ind['value']} — {ind['verdict']}"
                )

        if investigate.get("analysis"):
            lines += [
                "",
                "  AI Investigation:",
                ""
            ]
            for line in (
                investigate["analysis"].split("\n")[:15]
            ):
                lines.append(f"  {line}")

        if actions.get("playbook"):
            lines += [
                "",
                "  Response Playbook:",
                ""
            ]
            for line in (
                actions["playbook"].split("\n")[:12]
            ):
                lines.append(f"  {line}")

    lines.append("")

    # ── Summary table ──────────────────────────────────────
    lines += [
        "SUMMARY TABLE",
        "-" * 70,
        f"  {'Alert ID':<12} {'Severity':<10} "
        f"{'Score':<8} {'Action':<15} {'True Pos':<10}",
        "  " + "-" * 54
    ]

    for alert_id, results in investigation_results.items():
        scoring  = results.get("scoring", {})
        triage   = results.get("triage", {})
        invest   = results.get("investigation", {})
        sev      = scoring.get("final_severity", "?")
        score    = scoring.get("adjusted_score", "?")
        action   = triage.get("action", "?")[:14]
        true_pos = "YES" if invest.get(
            "is_true_positive"
        ) else "NO"
        lines.append(
            f"  {alert_id:<12} {sev:<10} "
            f"{str(score):<8} {action:<15} {true_pos:<10}"
        )

    lines += [
        "",
        "=" * 70,
        f"  Report end — {now.strftime('%Y-%m-%d %H:%M:%S')}",
        "=" * 70
    ]

    report_text = "\n".join(lines)
    print(report_text)

    if output_file:
        os.makedirs("reports", exist_ok=True)
        path = f"reports/{output_file}"
        with open(path, "w") as f:
            f.write(report_text)
        print(f"\n  [+] Report saved -> {path}")

    return report_text


def generate_executive_brief(all_incidents):
    """
    One-page executive brief summarising
    all incidents for a CISO or security manager.
    """
    now   = datetime.now()
    lines = []

    critical = sum(
        1 for i in all_incidents
        if i["severity"] == "CRITICAL"
    )
    high = sum(
        1 for i in all_incidents
        if i["severity"] == "HIGH"
    )

    lines += [
        "=" * 70,
        "  EXECUTIVE SECURITY BRIEF",
        "=" * 70,
        f"  Date:      {now.strftime('%Y-%m-%d %H:%M')}",
        f"  Generated: AI SOC Agent — PRJ-10 | Lohith",
        "=" * 70,
        "",
        "AT A GLANCE",
        "-" * 70,
        f"  Total incidents:   {len(all_incidents)}",
        f"  Critical:          {critical}",
        f"  High:              {high}",
        f"  Requires action:   {critical + high}",
        ""
    ]

    lines += ["INCIDENTS REQUIRING IMMEDIATE ACTION", "-" * 70]
    urgent = [
        i for i in all_incidents
        if i["severity"] in ("CRITICAL", "HIGH")
    ]

    for inc in urgent:
        alerts = inc["alerts"]
        types  = list(set(a.alert_type for a in alerts))
        lines += [
            "",
            f"  {inc['incident_id']} [{inc['severity']}]",
            f"  Alert types: {', '.join(types[:3])}",
            f"  Alert count: {inc['alert_count']}"
        ]

    lines += [
        "",
        "=" * 70,
        f"  Brief generated: "
        f"{now.strftime('%Y-%m-%d %H:%M:%S')}",
        "=" * 70
    ]

    brief_text = "\n".join(lines)
    print(brief_text)

    os.makedirs("reports", exist_ok=True)
    path = (f"reports/executive_brief_"
            f"{now.strftime('%Y%m%d%H%M')}.txt")
    with open(path, "w") as f:
        f.write(brief_text)
    print(f"\n  [+] Executive brief saved -> {path}")
    return brief_text
