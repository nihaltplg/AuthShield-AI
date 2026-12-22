# AuthShield controlled lab model comparison

Run from the project root with `.venv/bin/python experiments/authshield_lab_training/train_lab.py`.
Inputs are read from `experiments/authshield_login_4000/`; all outputs remain in this directory.
The three target classes are mapped from the protocol-derived `scenario_type` in the ledger:
`normal_user` → `normal`, `brute_force_single_source` → `brute_force`, and
`password_spraying` → `password_spraying`. The source `label` is binary and is not used as the
three-class target. Groups are complete `experiment_session_id` values, stratified by scenario.
No production model or database is loaded or changed.
