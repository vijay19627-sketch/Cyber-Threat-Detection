# AI Service

FastAPI service for transaction anomaly analysis. The Isolation Forest is fit
at first analysis on 6,000 deterministic synthetic routine transactions
(NumPy seed `20261228`). The synthetic distribution uses log-normal amounts,
Poisson hourly frequencies, and uniformly sampled UTC hours. This is demo
training data only; production use requires representative, validated data.

## Run

From this directory, create/activate a Python 3.12+ virtual environment, install
`requirements.txt`, then run:

```powershell
python -m uvicorn app.main:app --reload
```

Endpoints: `GET /health`, `POST /ai/fraud/analyze`, `POST /ai/mule/analyze`,
and the standalone prototype `POST /ai/attack/multistep/analyze`.

The MuleSignal endpoint builds a directed NetworkX graph from the supplied
transfers. It flags recipients with distinct-source fan-in and fast onward
flows that retain at least 70% of an incoming transfer within 60 minutes.
Fan-in is HIGH for three or more distinct sources, four or more incoming
transactions, or at least 100,000 total incoming; otherwise it is MEDIUM.
Rapid onward flows are HIGH when the incoming transfer is at least 50,000 and
at least 90% is passed onward; other qualifying flows are MEDIUM. A connected
downstream recipient is also reported at MEDIUM. Single ordinary transfers
are not flagged.

## Multi-step attack prototype

`POST /ai/attack/multistep/analyze` accepts explicitly recorded events with types `LOGIN`, `PASSWORD_RESET`, `BENEFICIARY_ADDED`, `HIGH_VALUE_TRANSACTION`, and `MONEY_TRANSFER`. Each event requires an event ID, account ID, and timezone-aware timestamp. A login is treated as unknown-device evidence only when `deviceKnown` is explicitly `false`. A transfer requires an amount and destination account ID.

The model uses a separate Isolation Forest trained on 6,000 deterministic synthetic normal 24-hour account sequences (NumPy seed `20261229`). Per-account features include daily-normalized login, unknown-device, beneficiary, transaction, and transfer frequencies; reset occurrence; log-scaled maximum and total transaction and transfer amounts; and log-scaled mean and minimum event gaps. The fitted StandardScaler and Isolation Forest (250 trees, contamination 0.04) are cached independently from the fraud model. The bounded anomaly score is the empirical upper-tail rank of the sequence `score_samples` against the synthetic normal baseline; scores at least 0.70 are MEDIUM and at least 0.90 are HIGH. This score is a ranking signal, not an attack probability. The ordered-stage check only annotates supporting chronology and does not set the score or risk. Records are grouped by account and restricted to the configured rolling `windowMinutes` (default 1440). The response retains all submitted records in timestamp order and identifies unobserved stages as missing evidence. An anomaly is not confirmation of an attack.

Run the unit tests from this directory with:

```powershell
python -m unittest discover -s tests -v
```