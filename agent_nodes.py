#!/usr/bin/env python3
"""
Agent Nodes — PRJ-10
Individual reasoning steps the AI agent takes.
Each node is a discrete investigation action.
This is the core of the agentic architecture.
Author: Lohith
"""

import os
import json
import requests

GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")
GROQ_URL     = "https://api.groq.com/openai/v1/chat/completions"
MODEL        = "llama-3.3-70b-versatile"

# ── Known threat intelligence ─────────────────────────────
KNOWN_MALICIOUS_IPS = [
    "45.33.32.156", "185.220.101.45",
    "194.165.16.78", "103.114.163.1",
    "91.108.4.200"
]

KNOWN_MALICIOUS_DOMAINS = [
    "evil-c2-server.ru", "malware-download.xyz",
    "ransomware-payment.onion"
]

HIGH_RISK_PORTS = [4444, 1337, 31337, 8888, 9999]


def _call_llm(prompt, max_tokens=600):
    """Make API call to Groq LLM."""
    if not GROQ_API_KEY:
        return "GROQ_API_KEY not set — run: export GROQ_API_KEY='gsk_...'"

    headers = {
        "Authorization": f"Bearer {GROQ_API_KEY}",
        "Content-Type":  "application/json"
    }
    payload = {
        "model":       MODEL,
        "max_tokens":  max_tokens,
        "temperature": 0.1,
        "messages": [
            {
                "role":    "system",
                "content": (
                    "You are an expert SOC analyst with 10 years "
                    "experience in incident response. Be concise, "
                    "accurate, and actionable. Focus on facts."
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
    except requests.exceptions.ConnectionError:
        return "Error: No internet connection"
    except requests.exceptions.Timeout:
        return "Error: API timeout"
    except Exception as e:
        return f"Error: {str(e)}"


# ── Node 1: Triage ────────────────────────────────────────
def triage_node(alert):
    """
    First node — quickly assess if this alert is
    worth investigating or can be auto-closed.

    Real SOCs auto-close 60-70% of alerts at triage.
    This node mimics that first-pass judgment.
    """
    print(f"  [TRIAGE] {alert.alert_id}: "
          f"{alert.alert_type}")

    # Rule-based triage first (fast, no API call)
    auto_escalate = False
    auto_close    = False
    reason        = ""

    # Always escalate these
    if alert.severity == "CRITICAL":
        auto_escalate = True
        reason        = "Critical severity — auto escalate"

    # Check for known malicious IPs
    if alert.source_ip in KNOWN_MALICIOUS_IPS:
        auto_escalate = True
        reason        = (f"Known malicious IP: "
                         f"{alert.source_ip}")

    # Ransomware always critical
    if "RANSOMWARE" in alert.alert_type.upper():
        auto_escalate = True
        reason        = "Ransomware indicator detected"

    # Data exfiltration always investigate
    if "EXFILTRATION" in alert.alert_type.upper():
        auto_escalate = True
        reason        = "Data exfiltration detected"

    triage_result = {
        "alert_id":      alert.alert_id,
        "action":        "ESCALATE" if auto_escalate
                         else "INVESTIGATE",
        "priority":      alert.severity,
        "reason":        reason,
        "auto_resolved": auto_close
    }

    print(f"         Action: {triage_result['action']} — "
          f"{reason}")
    return triage_result


# ── Node 2: Threat Intelligence Lookup ───────────────────
def threat_intel_node(alert):
    """
    Look up indicators against threat intelligence.
    Checks IPs, domains, and hashes against known bad.
    """
    print(f"  [THREAT INTEL] {alert.alert_id}")

    intel = {
        "alert_id":        alert.alert_id,
        "indicators":      [],
        "malicious_found": False,
        "risk_score":      0
    }

    # Check source IP
    if alert.source_ip:
        if alert.source_ip in KNOWN_MALICIOUS_IPS:
            intel["indicators"].append({
                "type":      "ip",
                "value":     alert.source_ip,
                "verdict":   "MALICIOUS",
                "source":    "Internal threat intel"
            })
            intel["malicious_found"] = True
            intel["risk_score"]     += 40

        # Check for Tor exit nodes (known ranges)
        if alert.source_ip.startswith(("185.220.", "45.142.")):
            intel["indicators"].append({
                "type":    "ip",
                "value":   alert.source_ip,
                "verdict": "TOR_EXIT_NODE",
                "source":  "Tor exit node database"
            })
            intel["risk_score"] += 30

    # Check raw data for domains and hashes
    raw = alert.raw_data or {}
    for domain in KNOWN_MALICIOUS_DOMAINS:
        if domain in str(raw):
            intel["indicators"].append({
                "type":    "domain",
                "value":   domain,
                "verdict": "MALICIOUS",
                "source":  "Domain blacklist"
            })
            intel["malicious_found"] = True
            intel["risk_score"]     += 35

    # Check for bitcoin addresses (ransomware)
    if raw.get("bitcoin_address"):
        intel["indicators"].append({
            "type":    "bitcoin",
            "value":   raw["bitcoin_address"],
            "verdict": "RANSOMWARE_PAYMENT",
            "source":  "Ransom payment indicator"
        })
        intel["malicious_found"] = True
        intel["risk_score"]     += 50

    intel["risk_score"] = min(intel["risk_score"], 100)

    print(f"         Risk score: {intel['risk_score']}/100 | "
          f"Malicious: {intel['malicious_found']}")
    return intel


# ── Node 3: AI Investigation ──────────────────────────────
def investigation_node(alert, triage_result, intel_result):
    """
    Core AI reasoning node.
    The LLM acts as a Tier-2 SOC analyst reviewing
    all available evidence and writing an investigation.
    """
    print(f"  [INVESTIGATE] {alert.alert_id} "
          f"— calling AI...")

    intel_summary = ""
    if intel_result.get("indicators"):
        intel_summary = "\n".join([
            f"  - {i['type'].upper()}: {i['value']} "
            f"[{i['verdict']}]"
            for i in intel_result["indicators"]
        ])
    else:
        intel_summary = "  No malicious indicators in threat intel"

    prompt = f"""You are a Tier-2 SOC analyst investigating
a security alert. Provide a detailed investigation.

ALERT DETAILS:
- Alert ID:    {alert.alert_id}
- Type:        {alert.alert_type}
- Severity:    {alert.severity}
- Source:      {alert.source}
- Description: {alert.description}
- Source IP:   {alert.source_ip or 'N/A'}
- Dest IP:     {alert.dest_ip or 'N/A'}
- User:        {alert.user or 'N/A'}
- Hostname:    {alert.hostname or 'N/A'}
- Timestamp:   {alert.timestamp}

RAW DATA:
{json.dumps(alert.raw_data, indent=2)}

THREAT INTELLIGENCE:
{intel_summary}
Risk Score: {intel_result.get('risk_score', 0)}/100

Write a structured investigation with:
1. ASSESSMENT (2-3 sentences — what happened)
2. ATTACK STAGE (which kill chain stage: recon/weaponize/
   deliver/exploit/install/c2/exfil)
3. CONFIDENCE (HIGH/MEDIUM/LOW — is this a true positive?)
4. IMMEDIATE ACTIONS (3 specific actions right now)
5. FURTHER INVESTIGATION (2 things to check next)

Be specific. Reference the actual data provided."""

    analysis = _call_llm(prompt, max_tokens=500)

    result = {
        "alert_id":  alert.alert_id,
        "analysis":  analysis,
        "is_true_positive": (
            intel_result.get("malicious_found") or
            alert.severity == "CRITICAL"
        )
    }

    print(f"         Complete. "
          f"True positive: {result['is_true_positive']}")
    return result


# ── Node 4: Severity Scoring ──────────────────────────────
def severity_scoring_node(
    alert, triage, intel, investigation
):
    """
    Re-score severity based on all gathered evidence.
    Initial severity from the tool may be wrong —
    this node makes a final evidence-based assessment.
    """
    print(f"  [SCORING] {alert.alert_id}")

    base_scores = {
        "CRITICAL": 90,
        "HIGH":     70,
        "MEDIUM":   50,
        "LOW":      30
    }
    score = base_scores.get(alert.severity, 50)

    # Adjust based on evidence
    if intel.get("malicious_found"):
        score = min(score + 20, 100)
    if intel.get("risk_score", 0) > 60:
        score = min(score + 15, 100)
    if not investigation.get("is_true_positive"):
        score = max(score - 20, 0)

    # Specific alert type boosts
    if "RANSOMWARE" in alert.alert_type:
        score = min(score + 25, 100)
    if "LATERAL_MOVEMENT" in alert.alert_type:
        score = min(score + 15, 100)
    if "EXFILTRATION" in alert.alert_type:
        score = min(score + 20, 100)

    if score >= 85:
        final_severity = "CRITICAL"
    elif score >= 65:
        final_severity = "HIGH"
    elif score >= 40:
        final_severity = "MEDIUM"
    else:
        final_severity = "LOW"

    result = {
        "alert_id":       alert.alert_id,
        "original":       alert.severity,
        "adjusted_score": score,
        "final_severity": final_severity,
        "changed":        final_severity != alert.severity
    }

    change = ""
    if result["changed"]:
        change = (f" (was {alert.severity} -> "
                  f"now {final_severity})")
    print(f"         Score: {score}/100 — "
          f"{final_severity}{change}")
    return result


# ── Node 5: Action Recommender ────────────────────────────
def action_recommender_node(alert, investigation, scoring):
    """
    Final node — generates specific actionable
    response steps tailored to this exact alert.
    """
    print(f"  [ACTIONS] {alert.alert_id} — "
          f"generating playbook...")

    prompt = f"""You are an incident response expert.
Based on this security alert generate a specific
response playbook.

ALERT TYPE: {alert.alert_type}
SEVERITY:   {scoring.get('final_severity', alert.severity)}
SOURCE IP:  {alert.source_ip or 'N/A'}
HOSTNAME:   {alert.hostname or 'N/A'}
USER:       {alert.user or 'N/A'}

INVESTIGATION SUMMARY:
{investigation.get('analysis', 'N/A')[:400]}

Generate a response playbook with:

IMMEDIATE (next 15 minutes):
- 3 specific actions with exact commands or steps

SHORT TERM (next 2 hours):
- 3 specific investigation or containment steps

LONG TERM (next 24-48 hours):
- 2 remediation and prevention steps

Format each action as a numbered step.
Be specific — include actual commands, tool names,
or exact steps where possible."""

    playbook = _call_llm(prompt, max_tokens=500)

    result = {
        "alert_id": alert.alert_id,
        "severity": scoring.get(
            "final_severity", alert.severity
        ),
        "playbook": playbook
    }

    print(f"         Playbook generated")
    return result
