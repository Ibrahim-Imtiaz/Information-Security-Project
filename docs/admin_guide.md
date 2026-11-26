# IncidentFlow Administrator Guide

## Initialize

From `backend/`:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
.\.venv\Scripts\python.exe -m app.cli init-db
.\.venv\Scripts\python.exe -m app.cli create-admin
```

## Configuration

Set `APP_ENV=development` for local HTTP. Set `COOKIE_SECURE=true` for HTTPS production-style deployment. The application fails startup in production if the secure cookie setting is disabled.

Keep `CORS_ORIGINS` restricted to known local frontend origins. Never put credentials in committed source or documentation.

## Administration

Administrators manage users, view audit logs, create or update playbooks, change separation-of-duties policy, evaluate fixtures, and export audit reports.

## Database

`init-db` performs additive SQLite upgrades and seeds default playbooks. Back up `incidentflow.db` before operational use.
