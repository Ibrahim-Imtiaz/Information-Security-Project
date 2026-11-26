# 10-15 Minute IncidentFlow Demonstration

1. Start backend:
   ```powershell
   cd backend
   .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
   ```
2. Start frontend:
   ```powershell
   cd frontend
   npm run dev
   ```
3. Sign in as administrator.
4. Show the dashboard and healthy database status.
5. Submit the phishing fixture with auto-execution.
6. Open the generated case and show the matching playbook and pending approval.
7. Show mock enrichment and the case timeline.
8. Sign in as a separate operator/administrator and approve the pending action.
9. Show the simulated containment and timeline/audit evidence.
10. Use Rollback to confirm a compensating rollback and show history remains.
11. Submit the approval-denial fixture in a separate case.
12. Deny it using a separate authorized reviewer and show that it remains `DENIED` rather than executed.
13. Open Performance Metrics and the benchmark/live distinction.
14. Run the evaluation script:
   ```powershell
   cd backend
   .\.venv\Scripts\python.exe scripts\evaluate_part3.py
   ```
