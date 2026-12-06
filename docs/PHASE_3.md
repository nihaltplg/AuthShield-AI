# AuthShield AI — Stage 3

## Login event ingestion

`POST /api/v1/events/login` validates the active application's Bearer key, IP address and timestamp before storing an application-scoped event. An identical replay of an existing `event_id` returns `200 duplicate`. A replay with differing fields returns `409`. Invalid requests and replays skip detection.

The event, rule alerts and any eligible automatic IP decision are persisted together. Optional model inference runs after commit. Refer to [detection engine and temporary decisions](DETECTION_ENGINE.md) for the 30-second and 5-minute rules, model schema and signing checks, score formula, grouping and decision policy.

## SOC tools

- **Overview and live events** show real organization data and UTC events rendered in Istanbul time. The pages distinguish no data, expired sessions and service failures.
- **Alerts** show rule evidence and model-class probability. Status changes are audited with the administrator and time.
- **Reports** provide organization-scoped totals, charts and CSV exports over an Istanbul date range. Exports protect spreadsheet formula cells and are capped at 50,000 rows.
- **IP management** supports company watch records and application-scoped temporary login decisions. The customer application is responsible for enforcing a decision.
- **Rules and AI model** show active windows, thresholds, verified model metadata and available explanations. Evaluation metrics use separate labeled synthetic data.
- **Settings** supports profile updates and a password change that requires the current password, CSRF and a fresh session. A password change invalidates existing sessions.

## Database upgrade

A fresh database creates the current schema. For an existing database, bring it to v5 first using the historical migrations, then run the additive v6 migration with an explicit SQLite path:

```bash
.venv/bin/python migrate_v6.py /path/to/test-copy.sqlite3
```

The command backs up the database before making changes and checks schema integrity. The v6 migration was tested on separate copies and applied to the team test database after backup verification.

## Local demo

The demo is restricted to loopback. It checks application-scoped IP decisions before validating demo credentials and reports ordinary login outcomes through the existing API. On a lookup outage it continues with its local credential checks. See the [integration contract](INTEGRATION.md) and [demo setup](../demo_app/README.md).
