# Limitations and Ethical Considerations

IncidentFlow is an academic local simulation. It does not query public threat-intelligence providers, attack systems, modify host firewalls, suspend real accounts, or execute external scripts.

Mock IP addresses are RFC TEST-NET values and mock domains use `.example`. Malware hashes are known test values and never correspond to executable malware supplied to the project.

SQLite and in-process rate limiting are suitable for a local demonstration, not distributed high availability. Metrics on a clean database may contain zero denominators. Live ground truth is not inferred from predicted classifications. Test-fixture labels are the only benchmark ground truth.

Planned production use would require HTTPS, persistent distributed session/rate-limit controls, stronger backup and database protections, key management, external logging, controlled malware samples, and a formal change/approval process.
