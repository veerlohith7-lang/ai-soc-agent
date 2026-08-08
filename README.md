# Agentic AI SOC Assistant — PRJ-10

![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?style=flat-square)
![AI](https://img.shields.io/badge/AI-Groq_LLM-purple?style=flat-square)
![Status](https://img.shields.io/badge/Status-Complete-brightgreen?style=flat-square)

> An autonomous AI agent that ingests security alerts,
> investigates each one like a Tier-1 SOC analyst,
> correlates related alerts into incidents, and
> generates professional incident reports with
> response playbooks — automating SOC triage end-to-end.

## Architecture

```
Security Alerts
      ↓
Alert Ingestion (normalise)
      ↓
Correlation Engine (group into incidents)
      ↓
Agent Pipeline (per alert):
  Node 1: Triage — should we investigate?
  Node 2: Threat Intel — is this IP known bad?
  Node 3: AI Investigation — what happened?
  Node 4: Severity Scoring — re-score with evidence
  Node 5: Action Recommender — what do we do?
      ↓
Report Writer (incident reports + executive brief)
      ↓
FastAPI Server (REST API for integration)
```

## Usage

```bash
# Run demo without AI (test pipeline)
python3 soc_agent.py --demo

# Run demo with full AI investigation
python3 soc_agent.py --demo --ai

# Start REST API server
python3 api_server.py

# Analyze via API
curl -X POST http://127.0.0.1:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"alert_id":"001","source":"SIEM",
       "severity":"HIGH","alert_type":"SSH_BRUTE_FORCE",
       "description":"250 failed logins","source_ip":"45.33.32.156"}'
```

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | / | Health and version |
| GET | /health | Agent status |
| GET | /demo | Run on sample alerts |
| POST | /analyze | Analyze single alert |
| POST | /analyze/batch | Analyze + correlate many |
| GET | /alerts | List processed alerts |
| GET | /alerts/{id} | Get analysis result |

## Sample Alerts Included

| Alert | Type | Severity |
|---|---|---|
| ALT-001 | SSH Brute Force | HIGH |
| ALT-002 | Successful Login After 247 Failures | CRITICAL |
| ALT-003 | Lateral Movement After Compromise | HIGH |
| ALT-004 | SQL Injection Detected | HIGH |
| ALT-005 | Data Exfiltration After SQLi | CRITICAL |
| ALT-006 | Ransomware Mass Encryption | CRITICAL |
| ALT-007 | Insider Threat Data Upload | HIGH |

## What I Learned
- Agentic AI architecture — multi-step autonomous reasoning
- Alert correlation — grouping events into incident stories
- Threat intelligence integration
- FastAPI REST API development
- LLM prompt engineering for structured analysis
- SOC analyst workflow — triage, investigation, reporting
- Production AI security tool architecture

## Lab Environment
Kali Linux 2026.1 — PRJ-01 home lab
Groq LLM API — llama-3.3-70b-versatile
