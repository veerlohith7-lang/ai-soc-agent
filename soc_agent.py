#!/usr/bin/env python3
"""
=======================================================
  Agentic AI SOC Assistant  |  PRJ-10
  Author  : Lohith
  GitHub  : github.com/veerlohith7-lang
  Stack   : Python, Groq LLM, FastAPI
=======================================================
"""

import os
import sys
import json
import argparse
from datetime import datetime

from alert_ingestion   import (generate_sample_alerts,
                                print_alert_summary)
from agent_nodes       import (triage_node,
                                threat_intel_node,
                                investigation_node,
                                severity_scoring_node,
                                action_recommender_node)
from correlation_engine import (build_incidents,
                                 generate_incident_summary)
from report_writer      import (generate_incident_report,
                                 generate_executive_brief)


def run_agent_pipeline(alerts, use_ai=True, verbose=True):
    """
    Run the complete agentic SOC pipeline.

    For each alert the agent:
    1. Triages (should we investigate?)
    2. Checks threat intel (is this IP known bad?)
    3. Investigates with AI (what happened?)
    4. Re-scores severity (is the original score right?)
    5. Recommends actions (what do we do?)

    Then correlates alerts into incidents
    and generates reports.
    """
    start = datetime.now()

    print("\n" + "=" * 60)
    print("  Agentic AI SOC Assistant  |  PRJ-10  |  Lohith")
    print("=" * 60)
    print(f"  Alerts:  {len(alerts)}")
    print(f"  AI mode: {'Enabled' if use_ai else 'Disabled'}")
    print(f"  Started: {start.strftime('%H:%M:%S')}")
    print("=" * 60)

    # ── Phase 1: Correlate alerts into incidents ──────────
    print("\n[PHASE 1] Correlating alerts...")
    incidents = build_incidents(alerts)

    # ── Phase 2: Run agent on each alert ─────────────────
    print(f"\n[PHASE 2] Running agent on "
          f"{len(alerts)} alerts...")

    all_results = {}

    for alert in alerts:
        if verbose:
            print(f"\n  Processing {alert.alert_id} "
                  f"[{alert.severity}] {alert.alert_type}")
            print("  " + "─" * 54)

        # Node 1: Triage
        triage = triage_node(alert)

        # Skip investigation if auto-closed
        if triage.get("auto_resolved"):
            all_results[alert.alert_id] = {
                "triage": triage,
                "status": "AUTO_CLOSED"
            }
            continue

        # Node 2: Threat intelligence
        intel = threat_intel_node(alert)

        # Node 3: AI investigation (optional)
        if use_ai:
            investigation = investigation_node(
                alert, triage, intel
            )
        else:
            investigation = {
                "alert_id":        alert.alert_id,
                "analysis":        "AI disabled",
                "is_true_positive":intel.get(
                    "malicious_found", False
                ) or alert.severity == "CRITICAL"
            }

        # Node 4: Severity scoring
        scoring = severity_scoring_node(
            alert, triage, intel, investigation
        )

        # Node 5: Action recommendations (AI)
        if use_ai and investigation.get("is_true_positive"):
            actions = action_recommender_node(
                alert, investigation, scoring
            )
        else:
            actions = {
                "alert_id": alert.alert_id,
                "playbook": (
                    "Standard response procedures apply. "
                    "Enable AI mode for specific playbook."
                )
            }

        all_results[alert.alert_id] = {
            "triage":        triage,
            "intel":         intel,
            "investigation": investigation,
            "scoring":       scoring,
            "actions":       actions,
            "status":        "INVESTIGATED"
        }

    # ── Phase 3: Generate incident narratives ─────────────
    print(f"\n[PHASE 3] Generating incident narratives...")
    for incident in incidents:
        if (use_ai and
                incident["alert_count"] > 1 and
                incident["severity"] in
                ("CRITICAL", "HIGH")):
            print(f"  [*] Narrating "
                  f"{incident['incident_id']}...")
            incident["narrative"] = (
                generate_incident_summary(incident)
            )
        else:
            incident["narrative"] = (
                f"Single alert incident: "
                f"{incident['alerts'][0].description}"
                if incident["alerts"] else ""
            )

    # ── Phase 4: Generate reports ─────────────────────────
    print(f"\n[PHASE 4] Generating reports...")
    os.makedirs("reports", exist_ok=True)

    for incident in incidents:
        inc_id = incident["incident_id"]
        inc_results = {
            aid: res
            for aid, res in all_results.items()
            if aid in incident["alert_ids"]
        }

        if (incident["severity"] in ("CRITICAL", "HIGH")
                or incident["alert_count"] > 1):
            output_name = (
                f"{inc_id}_"
                f"{datetime.now().strftime('%Y%m%d%H%M')}"
                f".txt"
            )
            generate_incident_report(
                incident=incident,
                investigation_results=inc_results,
                output_file=output_name
            )

    # Executive brief
    generate_executive_brief(incidents)

    # ── Final summary ─────────────────────────────────────
    elapsed      = (datetime.now() - start).seconds
    investigated = sum(
        1 for r in all_results.values()
        if r.get("status") == "INVESTIGATED"
    )
    true_pos = sum(
        1 for r in all_results.values()
        if r.get("investigation", {}).get(
            "is_true_positive"
        )
    )

    print("\n" + "=" * 60)
    print("  AGENT RUN COMPLETE")
    print("=" * 60)
    print(f"  Alerts processed : {len(alerts)}")
    print(f"  Investigated     : {investigated}")
    print(f"  True positives   : {true_pos}")
    print(f"  Incidents built  : {len(incidents)}")
    print(f"  Reports saved    : reports/")
    print(f"  Time taken       : {elapsed}s")
    print("=" * 60)

    return {
        "alerts":    alerts,
        "incidents": incidents,
        "results":   all_results
    }


def main():
    parser = argparse.ArgumentParser(
        description="Agentic AI SOC Assistant — PRJ-10",
        epilog=(
            "Examples:\n"
            "  python3 soc_agent.py --demo\n"
            "  python3 soc_agent.py --demo --ai\n"
            "  python3 soc_agent.py --demo --ai --quiet"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--demo", action="store_true",
        help="Run with generated sample alerts"
    )
    parser.add_argument(
        "--ai", action="store_true",
        help="Enable AI investigation (Groq LLM)"
    )
    parser.add_argument(
        "--quiet", action="store_true",
        help="Less verbose output"
    )
    parser.add_argument(
        "--alerts", metavar="FILE",
        help="Load alerts from JSON file"
    )
    args = parser.parse_args()

    if args.demo:
        print("\n[*] Loading sample alerts...")
        alerts = generate_sample_alerts()
        print_alert_summary(alerts)
        run_agent_pipeline(
            alerts,
            use_ai=args.ai,
            verbose=not args.quiet
        )

    elif args.alerts:
        from alert_ingestion import load_alerts_from_json
        alerts = load_alerts_from_json(args.alerts)
        if not alerts:
            print(f"[-] No alerts loaded from {args.alerts}")
            sys.exit(1)
        run_agent_pipeline(
            alerts,
            use_ai=args.ai,
            verbose=not args.quiet
        )

    else:
        print("\n  Usage:")
        print("  python3 soc_agent.py --demo")
        print("  python3 soc_agent.py --demo --ai")
        print("\n  Run --help for all options\n")


if __name__ == "__main__":
    main()
