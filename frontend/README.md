# Sentinel Banking Security Dashboard

React + Vite dashboard prototype for incident monitoring, event completeness,
fraud detection, and MuleSignal. Overview, Fraud Detection, and MuleSignal use
separate demo data by default. Incident Monitoring loads its list, selected
incident, and timeline from `/api/v1/incidents`, `/api/v1/incidents/{id}`, and
`/api/v1/incidents/{id}/timeline`. Event Completeness loads events and gaps
from `/api/v1/events` and `/api/v1/events/gaps`. Requests use the shared Axios
client in `src/services/api.js`. The React app does not call the Python AI
service.

## Run locally

```powershell
npm install
npm run dev
```

Create a production build with `npm run build`.

Incident Monitoring and Event Completeness use `VITE_API_BASE_URL` as the Java
server origin. The fallback origin is `http://localhost:8080`. Override it in
`.env.local` if needed. Set
`VITE_USE_MOCK_DATA=false` only when the other dashboard endpoints are
available on the Java backend as well.
