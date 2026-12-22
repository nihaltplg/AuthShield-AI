# Controlled pilot protocol

## Isolation and safety

- Use only this runner's temporary SQLite database and runtime-generated synthetic credentials/API key.
- Both demo and AuthShield HTTP traffic bind to loopback; do not configure a remote endpoint.
- Never use real user accounts, real passwords, real application credentials, or systems outside this local pilot.
- A submitted password is only used transiently by the demo request. It is not stored in the experiment ledger, CSVs, or report.
- Record the source IP observed by the demo. Never synthesize an IP value.
- Do not enable or create temporary IP blocks during this pilot.
- Do not train or overwrite any model.

## Scenarios

| scenario_id | scenario_type | Event sequence | Label | label_source |
|---|---|---|---|---|
| `pilot-normal-001` | `normal_user` | Correct login, one incorrect password, correct login | `normal` | `controlled_protocol_normal_user` |
| `pilot-bruteforce-001` | `brute_force_single_source` | Ten incorrect-password submissions for the configured synthetic username from the same observed loopback source | `brute_force` | `controlled_protocol_brute_force_single_source` |

Each request that AuthShield actually records is added to `experiment_ledger.csv` with its returned database `event_id`. The scenario label is assigned from the protocol mapping; `success=false` does not override it.

## Collection and feature timing

After each demo response, the runner queries the isolated AuthShield database for the newly recorded event. It records event fields and protocol metadata, then calculates that event's features using `features_for_login_event()`. This extractor includes only records from that application and matching IP/user scope whose timestamps are within 30/300 seconds and no later than the target event. The output feature CSV contains all 24 schema-version-2 fields in the application-defined order.

## Acceptance checks

- The two scenario groups have the expected labels and label sources.
- The normal group includes at least one failed login, still labeled `normal`.
- The brute-force group has ten failed events, one actual observed source IP, and one target username.
- Every ledger event ID is unique and exists in the isolated database export.
- Raw and feature CSVs have the same event IDs and row count.
- Each feature row has exactly 24 finite numeric feature values matching the existing schema.
- Recomputing features from the database yields the exported feature values.
- No password or API-key field is present in output columns.

## Split policy for a later study

Rows from a single `experiment_session_id` must remain in one split. A future dataset should use independent session/scenario runs and hold out complete runs, preferably with a later-time holdout. This initial pilot has only one run per scenario and is not sufficient to create train/validation/test partitions or to train a model.
