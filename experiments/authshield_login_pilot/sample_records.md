# Pilot CSV examples

These are generated from this isolated pilot run. The normal example is intentionally failed but remains labeled normal.

## Raw normal failed login

```json
{
  "event_id": "e27d448d-7a35-41d0-b901-aeb79b35767b",
  "application_id": 1,
  "source_type": "controlled_lab",
  "scenario_id": "pilot-normal-001",
  "scenario_type": "normal_user",
  "experiment_session_id": "pilot-session-001",
  "username": "pilot-demo-user",
  "ip_address": "127.0.0.1",
  "timestamp": "2026-12-22T12:06:16.062814Z",
  "received_at": "2026-12-22T12:06:16.092146Z",
  "success": false,
  "label": "normal",
  "label_source": "controlled_protocol_normal_user"
}
```

## Raw brute-force login

```json
{
  "event_id": "a6b18bde-888a-47ae-9046-c63b66371f5b",
  "application_id": 1,
  "source_type": "controlled_lab",
  "scenario_id": "pilot-bruteforce-001",
  "scenario_type": "brute_force_single_source",
  "experiment_session_id": "pilot-session-001",
  "username": "pilot-demo-user",
  "ip_address": "127.0.0.1",
  "timestamp": "2026-12-22T12:06:16.175992Z",
  "received_at": "2026-12-22T12:06:16.197637Z",
  "success": false,
  "label": "brute_force",
  "label_source": "controlled_protocol_brute_force_single_source"
}
```

## Feature row for the normal failed login

```json
{
  "event_id": "e27d448d-7a35-41d0-b901-aeb79b35767b",
  "application_id": 1,
  "source_type": "controlled_lab",
  "scenario_id": "pilot-normal-001",
  "scenario_type": "normal_user",
  "experiment_session_id": "pilot-session-001",
  "label": "normal",
  "label_source": "controlled_protocol_normal_user",
  "ip_30_failed_login_count": 1,
  "ip_30_success_count": 1,
  "ip_30_failure_ratio": 0.5,
  "ip_30_attempts_per_minute": 4.0,
  "ip_30_unique_username_count": 1,
  "ip_30_unique_ip_count": 1,
  "ip_300_failed_login_count": 1,
  "ip_300_success_count": 1,
  "ip_300_failure_ratio": 0.5,
  "ip_300_attempts_per_minute": 0.4,
  "ip_300_unique_username_count": 1,
  "ip_300_unique_ip_count": 1,
  "user_30_failed_login_count": 1,
  "user_30_success_count": 1,
  "user_30_failure_ratio": 0.5,
  "user_30_attempts_per_minute": 4.0,
  "user_30_unique_username_count": 1,
  "user_30_unique_ip_count": 1,
  "user_300_failed_login_count": 1,
  "user_300_success_count": 1,
  "user_300_failure_ratio": 0.5,
  "user_300_attempts_per_minute": 0.4,
  "user_300_unique_username_count": 1,
  "user_300_unique_ip_count": 1
}
```
