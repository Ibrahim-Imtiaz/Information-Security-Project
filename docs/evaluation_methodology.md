# Quantitative Evaluation Methodology

The evaluation runner loads `backend/app/fixtures/samples.py`, creates a temporary SQLite database, seeds default users/playbooks, executes the eight T1-T8 scenarios, and calls the benchmark metric endpoint.

Ground truth is assigned only by benchmark fixture metadata for `malware_hash_match`, `brute_force_login`, `phishing_suspected`, and other explicitly controlled samples. Live alert payload fields are not accepted as ground truth. A regular alert submission cannot set benchmark labels.

Classification formulas:

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- F1 = 2 x Precision x Recall / (Precision + Recall)

Undefined metrics return `null` with an explicit reason when their denominator is zero.

Execution success, failed-step rate, rollback success, retry, approval, and denial metrics are calculated from persisted execution, step, approval, and containment records. The date and playbook filters narrow their source records before calculation.
