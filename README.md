# IncidentFlow: Automated Security Response Orchestrator

**Part 3: Tested, Evaluated, and Security-Hardened**

IncidentFlow is a locally hosted, simulated Security Orchestration, Automation, and Response (SOAR) platform built with **FastAPI**, **SQLite / SQLAlchemy**, and **React + TypeScript + Vite**.

> **Safety Notice:** All security operations, threat intelligence lookups, and containment actions are strictly simulated using controlled local fixtures. IncidentFlow never targets external systems or modifies host firewalls.

## Problem Statement

IncidentFlow provides a safe, local SOAR environment for university SOC training. It demonstrates alert ingestion, deterministic analysis, playbook execution, human approvals, mock enrichment, simulated containment, rollback, evidence reports, and measured performance without attacking external systems.

## Main Features

- Alert webhook ingestion with strict validation and idempotency
- Versioned, allowlisted declarative playbooks
- Role-based authentication and separation-of-duties approvals
- Local mock enrichment using controlled fixtures
- Case timelines, audit events, simulated containment, and rollback
- Benchmark and live operational metrics with zero-denominator handling
- JSON/CSV reports with secret and spreadsheet-formula sanitization

## Technology Stack

- Backend: Python 3.11+, FastAPI, SQLAlchemy, SQLite, Pydantic, Argon2
- Frontend: React, TypeScript, Vite
- Testing: pytest, Vitest, Testing Library

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Data Flow & Trust Boundaries](docs/data_flow.md)
- [Threat Model (10 Threats & Mitigations)](docs/threat_model.md)
- [API Design](docs/api_design.md)
- [Requirement Verification](docs/requirement_verification.md)
- [Test Plan](docs/test_plan.md)
- [Test Results](docs/test_results.md)
- [Evaluation Methodology](docs/evaluation_methodology.md)
- [Evaluation Results](docs/evaluation_results.json)
- [User Guide](docs/user_guide.md)
- [Administrator Guide](docs/admin_guide.md)
- [Demo Guide](docs/demo_guide.md)
- [Limitations and Ethics](docs/limitations_ethics.md)

## Quick Start (Local Development)

### 1. Backend Setup (Python 3.11+)

```powershell
cd incidentflow\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
python -m app.cli init-db
python -m app.cli create-admin
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

`init-db` creates or safely upgrades SQLite tables and seeds six default playbooks. Existing records are preserved.

### 2. Frontend Setup (Node.js 20+)

```powershell
cd incidentflow\frontend
npm install
npm run dev
```

- Frontend URL: `http://127.0.0.1:5173`
- Backend API URL: `http://127.0.0.1:8000`
- API Docs (dev mode): `http://127.0.0.1:8000/api/docs`

### 3. Running Tests

```powershell
# Backend tests
cd incidentflow\backend
.\.venv\Scripts\python.exe -m pytest -v

# Frontend tests & production build check
cd incidentflow\frontend
npm test
npm run build
```

`npx tsc -b --pretty false` can be used for the standalone TypeScript check.

## Reproducible Evaluation

```powershell
cd incidentflow\backend
.\.venv\Scripts\python.exe scripts\evaluate_part3.py
```

The runner uses a temporary SQLite database and controlled fixtures. It prints and writes [evaluation results](docs/evaluation_results.json). It does not contact external services or perform real containment.

`python -m app.cli init-db` creates or safely upgrades the schema and seeds the safe default playbooks.

## Workflow

The Alert Webhook can automatically execute the latest matching enabled playbook after ingestion. Operators can also inspect a case and explicitly analyze or execute a permitted playbook. Sensitive actions pause for a separate authorized approval; a denial skips the linked action. All reputation lookups and containment/rollback effects are local simulations.

The Playbook Designer uses a fixed action registry and creates immutable versions. Case timelines, approval decisions, enrichment results, simulated containment, rollback state, metrics, and report exports are loaded from backend records. Authorized users can run the labeled fixture benchmark directly from Performance Metrics; the results are persisted and kept separate from live activity.

## Project Structure

```text
backend/app/          FastAPI application, services, models, repositories, engine
backend/tests/        Backend unit and integration tests
backend/scripts/      Reproducible evaluation runner
frontend/src/         React pages, API client, types, tests
docs/                 Architecture and acceptance documentation
```

## Security and Limitations

IncidentFlow uses Argon2id password hashing, hashed server-side sessions, HttpOnly cookies, CSRF validation, RBAC, Pydantic validation, rate limits, append-only audit hooks, and local allowlisted actions. Production startup rejects an insecure session-cookie setting. CSV exports neutralize spreadsheet formula prefixes.

This is a controlled local academic system, not a production SOC platform. It has no external threat-intelligence integration and no real firewall, endpoint, identity, or network actions. Use only `.example` hosts, TEST-NET addresses, and known fixture hashes.
