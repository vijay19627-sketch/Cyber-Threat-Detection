# Backend

Spring Boot 3 / Java 21 service using Maven, Spring Web, Spring Data JPA, and
the MySQL Connector/J driver.

## Database configuration

Apply `..\database\schema.sql` to create the `cyber_threat_db` database and its
eight tables. The script does not drop or alter existing tables; table creation
fails if a named table already exists. Then apply the versioned SQL files in
`..\database\migrations` to add feature-owned tables. In particular,
`V1__create_multi_step_attack_results.sql` creates the table needed by multi-step
attack analysis. These migrations are manual SQL scripts; Hibernate remains
configured with `ddl-auto=validate`. Then set credentials through environment
variables; passwords are not stored in this project:

```powershell
$env:MYSQL_HOST = "localhost"
$env:MYSQL_PORT = "3306"
$env:MYSQL_DATABASE = "cyber_threat_db"
$env:MYSQL_USER = "<your-mysql-user>"
$env:MYSQL_PASSWORD = "<your-mysql-password>"
```

`MYSQL_HOST`, `MYSQL_PORT`, and `MYSQL_DATABASE` default to `localhost`, `3306`,
and `cyber_threat_db`. Set `MYSQL_USER` and `MYSQL_PASSWORD` for your MySQL
instance. Hibernate is configured to validate the existing schema and never
create, update, or drop tables. Entity timestamps use `Instant`, the JDBC
timezone is UTC, and MySQL connections set their session timezone to UTC.

## Run and health check

From this directory, run `mvn spring-boot:run`. The server listens on port
`8080`.

`GET http://localhost:8080/api/v1/health` returns JSON with `application` and
`database` values. It returns HTTP 200 only when `SELECT 1` succeeds; otherwise
it returns HTTP 503 with the database reported as `DOWN`.

Build and run the focused tests with `mvn test`.

## Event APIs

| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/api/v1/events` | Ingest a security event. |
| `GET` | `/api/v1/events` | List saved events, newest received first. |
| `GET` | `/api/v1/events/gaps` | List event gaps, newest detected first. |

`GET /api/v1/events` returns a JSON array. Each event contains its database ID,
business event ID, account ID, source ID, sequence number, type, event time,
received time, and status:

```json
[
  {
    "id": 1,
    "eventId": "EVT001",
    "accountId": "ACC001",
    "sourceId": "source-1",
    "sequenceNumber": 1,
    "eventType": "LOGIN",
    "occurredAt": "2026-12-28T10:15:30Z",
    "receivedAt": "2026-12-28T10:15:31Z",
    "eventStatus": "RECEIVED"
  }
]
```

`GET /api/v1/events/gaps` returns a JSON array containing detected, recovered,
and unresolved gaps. `detectedAt` is the event gap record creation time;
`resolvedAt` is `null` until the gap is recovered:

```json
[
  {
    "id": 1,
    "sourceId": "source-1",
    "missingSequence": 2,
    "status": "DETECTED",
    "recoveryAttempts": 0,
    "detectedAt": "2026-12-28T10:15:31Z",
    "resolvedAt": null
  },
  {
    "id": 2,
    "sourceId": "source-2",
    "missingSequence": 8,
    "status": "RECOVERED",
    "recoveryAttempts": 1,
    "detectedAt": "2026-12-28T10:10:00Z",
    "resolvedAt": "2026-12-28T10:20:00Z"
  },
  {
    "id": 3,
    "sourceId": "source-3",
    "missingSequence": 15,
    "status": "UNRESOLVED",
    "recoveryAttempts": 3,
    "detectedAt": "2026-12-28T09:00:00Z",
    "resolvedAt": null
  }
]
```

The API allows browser requests from `http://localhost:5173` for `GET`, `POST`,
`PATCH`, and `OPTIONS`, with JSON request headers.

## Python AI integration

The Java backend calls the Python FastAPI service; Python does not connect to
MySQL. Configure its URL and timeouts with `AI_SERVICE_BASE_URL` (default
`http://localhost:8000`), `AI_SERVICE_CONNECT_TIMEOUT` (default `2s`), and
`AI_SERVICE_READ_TIMEOUT` (default `5s`). `GET /api/v1/ai/health` checks the
Python service's `GET /health` and returns its health JSON under `python`.

`POST /api/v1/transactions/analyze` validates the supplied details against the
stored transaction and accounts, calls Python `POST /ai/fraud/analyze`, and
stores the returned score, risk level, and reasons on that transaction. The
transaction analysis status becomes `COMPLETED` on success and `FAILED` when
Python is unavailable or returns invalid analysis data. The schema's
`DECIMAL(5,4)` score limit is enforced.

Example request:

```json
{
  "transactionId": "TXN001",
  "accountId": "ACC001",
  "amount": 75000.0,
  "timestamp": "2026-12-28T10:30:00Z",
  "deviceId": "DEV101",
  "destinationAccountId": "ACC002",
  "location": "Chennai",
  "transactionFrequency1h": 8
}
```

Example response:

```json
{
  "transactionId": "TXN001",
  "anomalyScore": 0.91,
  "riskLevel": "HIGH",
  "reasons": ["Unusual transaction frequency", "Unusual transaction amount"]
}
```

`POST /api/v1/money-flows/analyze` validates each transfer against the saved
transaction and account relationships, calls Python `POST /ai/mule/analyze`,
and stores the request and response in `mule_analysis_results`. Its unique
`analysisId` is protected by both a pre-check and the existing database
constraint. The table has no analysis-status column, so failures are returned
to the caller and no fabricated or partial MuleSignal result is stored.

Example request:

```json
{
  "analysisId": "MULE001",
  "sourceAccountId": "ACC001",
  "transfers": [
    {
      "transactionId": "TXN001",
      "fromAccountId": "ACC001",
      "toAccountId": "ACC002",
      "amount": 75000.0,
      "timestamp": "2026-12-28T10:30:00Z"
    }
  ]
}
```

Example response:

```json
{
  "analysisId": "MULE001",
  "suspiciousAccounts": [
    {
      "accountId": "ACC002",
      "riskLevel": "HIGH",
      "reasons": ["Multiple suspicious incoming transfers"]
    }
  ]
}
```

Invalid requests return HTTP 400, unknown accounts or transactions return 404,
duplicate Mule analysis IDs return 409, invalid Python responses or Python
HTTP errors return 502, connection failures and timeouts return 503, and
database persistence errors return 500. AI risk assessments are analysis
results and do not, by themselves, establish confirmed fraud.

## Multi-step attack analysis

`POST /api/v1/attacks/analyze` queries persisted security events and source
transactions for one existing account and an inclusive time range. It correlates
`LOGIN`, `PASSWORD_RESET`, and `BENEFICIARY_ADDED` events in chronological order;
high-value transaction evidence comes from saved transaction rows after the
event sequence. Events from other accounts are excluded by account-scoped
queries. The configurable correlation window defaults to one hour through
`ATTACK_CORRELATION_WINDOW`; the high-value threshold defaults to `50000.00`
through `ATTACK_HIGH_VALUE_THRESHOLD`.

An unknown-device login is counted only when the persisted event `payload`
explicitly contains `"deviceKnown": false`. The API reads an optional `deviceId`
from that payload for its timeline. It does not infer that a device is unknown
from an identifier alone. A full ordered event sequence plus a qualifying
transaction is `COMPLETE`; a multi-step partial sequence is `INCOMPLETE`; a
single event or unsupported combination is `NO_SEQUENCE`. `HIGH` is assigned to
a complete sequence with explicit unknown-device login evidence. Complete
sequences without that signal and supported incomplete sequences are `MEDIUM`;
unsupported/single-event evidence is `LOW`. These are review signals, not
confirmed attacks or fraud determinations.

Request contract:

```json
{
  "analysisId": "ATTACK-001",
  "accountId": "ACC001",
  "startTime": "2026-12-29T10:00:00Z",
  "endTime": "2026-12-29T13:00:00Z"
}
```

`analysisId` is a caller-supplied unique persistence key (max 128 characters);
`accountId` is required (max 64 characters). Both timestamps are required ISO
8601 instants, and `endTime` must not precede `startTime`. Unknown accounts
return 404, invalid requests return 400, duplicate analysis IDs return 409,
and persistence failures return 500.

Example complete response:

```json
{
  "analysisId": "ATTACK-001",
  "accountId": "ACC001",
  "startTime": "2026-12-29T10:00:00Z",
  "endTime": "2026-12-29T13:00:00Z",
  "sequenceStatus": "COMPLETE",
  "riskLevel": "HIGH",
  "highValueThreshold": 50000.00,
  "involvedAccounts": ["ACC001", "ACC002"],
  "correlatedEvents": [
    {"eventId":"EVT001","accountId":"ACC001","eventType":"LOGIN","timestamp":"2026-12-29T10:00:10Z","deviceId":"DEV-NEW","unknownDevice":true},
    {"eventId":"EVT002","accountId":"ACC001","eventType":"PASSWORD_RESET","timestamp":"2026-12-29T10:01:00Z","deviceId":null,"unknownDevice":null},
    {"eventId":"EVT003","accountId":"ACC001","eventType":"BENEFICIARY_ADDED","timestamp":"2026-12-29T10:02:00Z","deviceId":null,"unknownDevice":null}
  ],
  "missingEvidence": [],
  "detectionReasons": [
    "Correlated [LOGIN, PASSWORD_RESET, BENEFICIARY_ADDED] for the requested account in chronological order.",
    "The correlated event sequence spans 110 second(s), within the configured PT1H window.",
    "The persisted LOGIN payload explicitly marks deviceKnown as false.",
    "Found 1 persisted transaction(s) at or above the configured high-value threshold after the correlated event evidence.",
    "All required event stages and high-value transaction evidence are present; this is a risk signal, not a confirmed attack."
  ],
  "timeline": [
    {"timestamp":"2026-12-29T10:00:10Z","recordType":"SECURITY_EVENT","recordId":"EVT001","accountId":"ACC001","eventType":"LOGIN","deviceId":"DEV-NEW","unknownDevice":true,"amount":null,"relatedAccountId":null},
    {"timestamp":"2026-12-29T10:01:00Z","recordType":"SECURITY_EVENT","recordId":"EVT002","accountId":"ACC001","eventType":"PASSWORD_RESET","deviceId":null,"unknownDevice":null,"amount":null,"relatedAccountId":null},
    {"timestamp":"2026-12-29T10:02:00Z","recordType":"SECURITY_EVENT","recordId":"EVT003","accountId":"ACC001","eventType":"BENEFICIARY_ADDED","deviceId":null,"unknownDevice":null,"amount":null,"relatedAccountId":"ACC002"},
    {"timestamp":"2026-12-29T10:03:00Z","recordType":"TRANSACTION","recordId":"TXN001","accountId":"ACC001","eventType":"TRANSACTION","deviceId":"DEV-NEW","unknownDevice":null,"amount":75000.00,"relatedAccountId":"ACC002"}
  ],
  "createdAt": "2026-12-29T10:05:00Z"
}
```

Example incomplete response for the same three events with no qualifying
transaction:

```json
{
  "analysisId": "ATTACK-002",
  "accountId": "ACC001",
  "startTime": "2026-12-29T10:00:00Z",
  "endTime": "2026-12-29T13:00:00Z",
  "sequenceStatus": "INCOMPLETE",
  "riskLevel": "MEDIUM",
  "highValueThreshold": 50000.00,
  "involvedAccounts": ["ACC001"],
  "correlatedEvents": [
    {"eventId":"EVT001","accountId":"ACC001","eventType":"LOGIN","timestamp":"2026-12-29T10:00:10Z","deviceId":"DEV-NEW","unknownDevice":true},
    {"eventId":"EVT002","accountId":"ACC001","eventType":"PASSWORD_RESET","timestamp":"2026-12-29T10:01:00Z","deviceId":null,"unknownDevice":null},
    {"eventId":"EVT003","accountId":"ACC001","eventType":"BENEFICIARY_ADDED","timestamp":"2026-12-29T10:02:00Z","deviceId":null,"unknownDevice":null}
  ],
  "missingEvidence": ["TRANSACTION"],
  "detectionReasons": [
    "Correlated [LOGIN, PASSWORD_RESET, BENEFICIARY_ADDED] for the requested account in chronological order.",
    "The correlated event sequence spans 110 second(s), within the configured PT1H window.",
    "The persisted LOGIN payload explicitly marks deviceKnown as false.",
    "No persisted transaction at or above the configured high-value threshold followed the correlated sequence within the correlation window.",
    "The available evidence supports an incomplete sequence; missing stages are listed and were not fabricated."
  ],
  "timeline": [
    {"timestamp":"2026-12-29T10:00:10Z","recordType":"SECURITY_EVENT","recordId":"EVT001","accountId":"ACC001","eventType":"LOGIN","deviceId":"DEV-NEW","unknownDevice":true,"amount":null,"relatedAccountId":null},
    {"timestamp":"2026-12-29T10:01:00Z","recordType":"SECURITY_EVENT","recordId":"EVT002","accountId":"ACC001","eventType":"PASSWORD_RESET","deviceId":null,"unknownDevice":null,"amount":null,"relatedAccountId":null},
    {"timestamp":"2026-12-29T10:02:00Z","recordType":"SECURITY_EVENT","recordId":"EVT003","accountId":"ACC001","eventType":"BENEFICIARY_ADDED","deviceId":null,"unknownDevice":null,"amount":null,"relatedAccountId":"ACC002"}
  ],
  "createdAt": "2026-12-29T10:05:00Z"
}
```

For Postman, apply the base schema and migration, start the backend, and prepare
an existing account plus its security events and transaction in MySQL. The
backend exposes event ingestion, but it has no transaction-create API; insert or
otherwise provision the test transaction before analysis. To record the unknown
device evidence, send the following event through the existing
`POST /api/v1/events` endpoint (also post the password reset and beneficiary
events in timestamp order):

```json
{
  "eventId": "EVT001",
  "accountId": "ACC001",
  "sourceId": "device-source-1",
  "sequenceNumber": 1,
  "eventType": "LOGIN",
  "occurredAt": "2026-12-29T10:00:10Z",
  "payload": {"deviceId": "DEV-NEW", "deviceKnown": false}
}
```

Then send the request JSON above to
`POST http://localhost:8080/api/v1/attacks/analyze` with
`Content-Type: application/json`. Verify persisted analyses with:

```sql
SELECT analysis_id, account_pk, sequence_status, risk_level,
       high_value_threshold, missing_evidence, correlated_events,
       timeline, created_at
FROM cyber_threat_db.multi_step_attack_results
ORDER BY created_at DESC;
```

## Incident investigation and correlation

Incident reads run an idempotent correlation pass before returning data. A
candidate incident requires a transaction with a recorded `MEDIUM` or `HIGH`
`risk_level` and at least one security event on the transaction's source or
destination account within one hour of the transaction timestamp. Transactions
are grouped when their account sets overlap and their timestamps are within one
hour. Events are attached when their account matches a grouped transaction and
their event time is within one hour of it. A `LOW` or missing risk level and an
`anomaly_score` alone do not create an incident. Severity is the highest
recorded risk level among linked transactions. The description and
recommendations present a review lead; correlation does not determine fraud.

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/v1/incidents` | Correlate available records and list incidents. |
| `GET` | `/api/v1/incidents/{id}` | Correlate available records and return one incident by database ID. |
| `GET` | `/api/v1/incidents/{id}/timeline` | Return linked events and transactions in chronological order. |
| `PATCH` | `/api/v1/incidents/{id}/status` | Update the investigation status. |

Status updates accept only `OPEN`, `INVESTIGATING`, or `RESOLVED`:

```json
{
  "status": "INVESTIGATING"
}
```

An invalid status returns HTTP 400 and an unknown database ID returns HTTP 404.
Status updates do not alter incident severity.

Example incident response from `GET /api/v1/incidents/12`:

```json
{
  "id": 12,
  "incidentId": "INC-TX-20",
  "title": "Correlated transaction and security activity",
  "description": "Correlated 1 security event(s) with 1 transaction(s) through shared account relationships and one-hour timestamp windows. Highest recorded transaction risk: HIGH. This correlation is an investigation lead, not a fraud determination.",
  "severity": "HIGH",
  "status": "OPEN",
  "firstDetectedAt": "2026-12-28T10:00:00Z",
  "lastDetectedAt": "2026-12-28T10:15:00Z",
  "investigationRecommendations": [
    "Review the linked security events and transactions in chronological order.",
    "Validate the account activity and recorded transaction risk assessment."
  ]
}
```

Example timeline response from `GET /api/v1/incidents/12/timeline`:

```json
{
  "id": 12,
  "incidentId": "INC-TX-20",
  "entries": [
    {
      "timestamp": "2026-12-28T10:10:00Z",
      "recordType": "TRANSACTION",
      "recordId": "TXN001",
      "accountId": "ACC001",
      "relatedAccountId": "ACC002",
      "eventType": null,
      "sourceId": null,
      "sequenceNumber": null,
      "amount": 125.00,
      "currency": "USD",
      "riskLevel": "HIGH",
      "status": "COMPLETED"
    },
    {
      "timestamp": "2026-12-28T10:15:00Z",
      "recordType": "SECURITY_EVENT",
      "recordId": "EVT001",
      "accountId": "ACC001",
      "relatedAccountId": null,
      "eventType": "LOGIN",
      "sourceId": "source-1",
      "sequenceNumber": 5,
      "amount": null,
      "currency": null,
      "riskLevel": null,
      "status": "RECEIVED"
    }
  ]
}
```
