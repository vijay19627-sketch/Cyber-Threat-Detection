import axios from 'axios';

const api = axios.create({
  baseURL: import.meta.env.DEV
    ? ''
    : import.meta.env.VITE_API_BASE_URL?.replace(/\/+$/, ''),
  timeout: 10000,
  headers: { 'Content-Type': 'application/json' },
});


function firstValue(record, keys) {
  for (const key of keys) {
    const value = record?.[key];
    if (value !== undefined && value !== null && value !== '') return value;
  }
  return null;
}

function displayValue(value, fallback = '—') {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value === 'string') return value;
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

function extractCollection(payload, collectionNames, endpointName) {
  if (Array.isArray(payload)) return payload;
  if (!payload || typeof payload !== 'object') {
    if (payload === null || payload === undefined) return [];
    throw new Error(`Unexpected ${endpointName} response: expected a list of records.`);
  }

  for (const key of collectionNames) {
    if (Array.isArray(payload[key])) return payload[key];
  }
  for (const key of ['data', 'result', 'payload']) {
    if (payload[key] && typeof payload[key] === 'object') {
      try {
        return extractCollection(payload[key], collectionNames, endpointName);
      } catch (error) {
        if (!(error instanceof Error) || !error.message.startsWith(`Unexpected ${endpointName} response`)) throw error;
      }
    }
  }
  throw new Error(`Unexpected ${endpointName} response: expected an array or a named record list.`);
}

function normalizeGapStatus(gap) {
  if (gap?.recovered === true || gap?.isRecovered === true || gap?.resolved === true || gap?.isResolved === true || gap?.recoveredAt || gap?.resolvedAt) return 'RECOVERED';
  if (gap?.unresolved === true || gap?.isUnresolved === true) return 'UNRESOLVED';
  const status = String(firstValue(gap, ['gapStatus', 'recoveryStatus', 'resolutionStatus', 'status', 'state']) || '').trim().toUpperCase();
  if (status.includes('RECOVER') || status === 'RESOLVED' || status === 'CLOSED') return 'RECOVERED';
  if (status.includes('UNRESOLV') || status === 'PENDING' || status === 'OPEN' || status === 'FAILED') return 'UNRESOLVED';
  if (status.includes('DETECT') || status.includes('MISSING') || status === 'NEW') return 'DETECTED';
  return 'DETECTED';
}

function normalizeEvent(event, index) {
  const source = displayValue(firstValue(event, ['sourceId', 'sourceID', 'source', 'producerId', 'eventSourceId']));
  const sequence = displayValue(firstValue(event, ['sequenceNumber', 'sequence', 'sequenceNo', 'eventSequenceNumber', 'sequenceId']));
  return {
    id: displayValue(firstValue(event, ['eventId', 'eventID', 'id']), `event-${index + 1}`),
    source,
    sequence,
    details: displayValue(firstValue(event, ['eventDetails', 'eventDescription', 'details', 'description', 'eventType', 'eventName', 'type', 'message', 'payload', 'eventData']), 'Security event'),
    timestamp: displayValue(firstValue(event, ['eventTimestamp', 'eventTimeStamp', 'eventTime', 'timestamp', 'occurredAt', 'receivedAt', 'createdAt'])),
  };
}

function extractObject(payload, objectNames, endpointName) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error(`Unexpected ${endpointName} response: expected an incident object.`);
  }
  for (const key of objectNames) {
    const value = payload[key];
    if (value && typeof value === 'object' && !Array.isArray(value)) return extractObject(value, objectNames, endpointName);
  }
  return payload;
}

function normalizeIncident(record, index = 0) {
  const backendId = firstValue(record, ['id', 'incidentRecordId']);
  const incidentId = displayValue(firstValue(record, ['incidentId', 'caseId']), backendId === null ? `Incident ${index + 1}` : `Incident ${backendId}`);
  const description = displayValue(firstValue(record, ['description', 'details']), 'No description provided.');
  const recommendations = firstValue(record, ['investigationRecommendations', 'recommendations', 'recommendedActions']);
  return {
    backendId: backendId === null ? null : String(backendId),
    id: incidentId,
    title: displayValue(firstValue(record, ['title', 'name']), incidentId),
    description,
    severity: displayValue(firstValue(record, ['severity', 'riskLevel']), 'UNKNOWN').toUpperCase(),
    status: displayValue(firstValue(record, ['status', 'state']), 'UNKNOWN'),
    timestamp: displayValue(firstValue(record, ['firstDetectedAt', 'detectedAt', 'createdAt', 'timestamp'])),
    lastDetectedAt: displayValue(firstValue(record, ['lastDetectedAt', 'updatedAt'])),
    recommendations: Array.isArray(recommendations) ? recommendations.map((item) => displayValue(item)) : [],
  };
}

function normalizeTimelineEntry(entry, index) {
  const recordType = displayValue(firstValue(entry, ['recordType', 'type']), 'Record');
  const recordId = displayValue(firstValue(entry, ['recordId', 'id', 'transactionId', 'transactionID', 'eventId']));
  const rawAmount = firstValue(entry, ['amount', 'transactionAmount']);
  const amount = rawAmount === null ? null : Number(rawAmount);
  const reasons = firstValue(entry, ['reasons', 'aiReasons', 'detectionReasons', 'findings']);
  return {
    id: `${recordType}-${recordId}-${index}`,
    recordType,
    recordId,
    timestamp: displayValue(firstValue(entry, ['timestamp', 'occurredAt', 'createdAt'])),
    accountId: displayValue(firstValue(entry, ['accountId', 'sourceAccountId', 'fromAccountId'])),
    relatedAccountId: displayValue(firstValue(entry, ['relatedAccountId', 'counterpartyAccountId', 'destinationAccountId', 'toAccountId'])),
    eventType: displayValue(firstValue(entry, ['eventType', 'transactionType', 'typeName'])),
    transactionId: displayValue(firstValue(entry, ['transactionId', 'transactionID', 'transactionReference'])),
    sourceId: displayValue(firstValue(entry, ['sourceId', 'sourceID', 'eventSourceId'])),
    sequenceNumber: displayValue(firstValue(entry, ['sequenceNumber', 'sequence', 'sequenceNo'])),
    description: displayValue(firstValue(entry, ['eventDetails', 'description', 'details', 'message', 'reason'])),
    amount: Number.isFinite(amount) ? amount : null,
    currency: displayValue(firstValue(entry, ['currency', 'currencyCode']), ''),
    riskLevel: displayValue(firstValue(entry, ['riskLevel', 'risk']), ''),
    status: displayValue(firstValue(entry, ['status', 'recordStatus']), ''),
    reasons: Array.isArray(reasons) ? reasons.map((reason) => displayValue(reason)) : [],
  };
}

async function getIncidents() {
  const { data } = await api.get('/api/v1/incidents');
  return extractCollection(data, ['incidents', 'items', 'content', 'results'], '/api/v1/incidents').map(normalizeIncident);
}

async function getIncidentDetails(id) {
  const { data } = await api.get(`/api/v1/incidents/${encodeURIComponent(id)}`);
  return normalizeIncident(extractObject(data, ['data', 'incident', 'result'], `/api/v1/incidents/${id}`));
}

async function getIncidentTimeline(id) {
  const { data } = await api.get(`/api/v1/incidents/${encodeURIComponent(id)}/timeline`);
  const entries = extractCollection(data, ['entries', 'timeline', 'records', 'items', 'content', 'results'], `/api/v1/incidents/${id}/timeline`);
  return entries.map(normalizeTimelineEntry).sort((left, right) => {
    const leftTime = Date.parse(left.timestamp);
    const rightTime = Date.parse(right.timestamp);
    return (Number.isNaN(leftTime) ? 0 : leftTime) - (Number.isNaN(rightTime) ? 0 : rightTime);
  });
}

async function updateIncidentStatus(id, status) {
  const { data } = await api.patch(`/api/v1/incidents/${encodeURIComponent(id)}/status`, { status });
  const record = extractObject(data, ['data', 'incident', 'result'], `/api/v1/incidents/${id}/status`);
  const returnedStatus = firstValue(record, ['status', 'state']);
  if (returnedStatus === null) {
    throw new Error('The status update response did not include the updated incident status.');
  }
  return { status: String(returnedStatus).toUpperCase() };
}

async function analyzeTransaction(transaction) {
  const { data } = await api.post('/api/v1/transactions/analyze', transaction);
  const record = extractObject(data, ['data', 'analysis', 'result'], '/api/v1/transactions/analyze');
  if (record.error) {
    const message = typeof record.error === 'string' ? record.error : firstValue(record.error, ['message', 'detail']) || JSON.stringify(record.error);
    throw new Error(String(message));
  }
  const transactionId = firstValue(record, ['transactionId']);
  const rawScore = firstValue(record, ['anomalyScore', 'score']);
  const anomalyScore = Number(rawScore);
  const riskLevel = firstValue(record, ['riskLevel', 'risk']);
  const reasons = firstValue(record, ['reasons']);
  if (transactionId === null || rawScore === null || !Number.isFinite(anomalyScore) || anomalyScore < 0 || anomalyScore > 1 || riskLevel === null || !Array.isArray(reasons)) {
    throw new Error('The analysis response did not include a valid transaction ID, 0–1 anomaly score, risk level, and reasons list.');
  }
  return { transactionId: String(transactionId), anomalyScore, riskLevel: String(riskLevel).toUpperCase(), reasons: reasons.map((reason) => displayValue(reason)) };
}

async function analyzeMoneyFlow(analysisRequest) {
  const { data } = await api.post('/api/v1/money-flows/analyze', analysisRequest);
  const record = extractObject(data, ['data', 'analysis', 'result'], '/api/v1/money-flows/analyze');
  if (record.error) {
    const message = typeof record.error === 'string' ? record.error : firstValue(record.error, ['message', 'detail']) || JSON.stringify(record.error);
    throw new Error(String(message));
  }
  const analysisId = firstValue(record, ['analysisId']);
  const suspiciousAccounts = firstValue(record, ['suspiciousAccounts']);
  if (analysisId === null || !Array.isArray(suspiciousAccounts)) {
    throw new Error('The money-flow response did not include an analysis ID and suspicious accounts list.');
  }
  const victimResponse = record.victimIdentification;
  let victimIdentification = { status: 'UNKNOWN', accountId: null, evidence: [], source: null };
  if (victimResponse && typeof victimResponse === 'object' && !Array.isArray(victimResponse)) {
    const candidateStatus = String(firstValue(victimResponse, ['status']) || '').toUpperCase();
    const rawEvidence = firstValue(victimResponse, ['evidence', 'supportingEvidence']);
    const evidence = Array.isArray(rawEvidence) ? rawEvidence.map((item) => displayValue(item)).filter(Boolean)
      : typeof rawEvidence === 'string' && rawEvidence.trim() ? [rawEvidence.trim()] : [];
    const source = firstValue(victimResponse, ['source', 'evidenceSource', 'sourceRecordId']);
    const accountId = firstValue(victimResponse, ['accountId']);
    if (['CONFIRMED', 'SUSPECTED'].includes(candidateStatus) && accountId !== null && evidence.length && source !== null) {
      victimIdentification = {
        status: candidateStatus,
        accountId: String(accountId),
        evidence,
        source: displayValue(source),
      };
    }
  }
  return {
    analysisId: String(analysisId),
    victimIdentification,
    suspiciousAccounts: suspiciousAccounts.map((account) => {
      const accountId = firstValue(account, ['accountId']);
      const riskLevel = firstValue(account, ['riskLevel', 'risk']);
      const reasons = firstValue(account, ['reasons']);
      if (accountId === null || riskLevel === null || !Array.isArray(reasons)) {
        throw new Error('A suspicious account in the money-flow response is missing its ID, risk level, or reasons.');
      }
      return { accountId: String(accountId), riskLevel: String(riskLevel).toUpperCase(), reasons: reasons.map((reason) => displayValue(reason)) };
    }),
  };
}

function normalizeGap(gap, index, eventDetailsByKey) {
  const source = displayValue(firstValue(gap, ['sourceId', 'sourceID', 'source', 'producerId', 'eventSourceId']));
  const sequence = displayValue(firstValue(gap, ['missingSequenceNumber', 'missingSequence', 'expectedSequenceNumber', 'expectedSequence', 'sequenceNumber', 'sequence', 'sequenceNo', 'sequenceId']));
  const key = `${source}:${sequence}`;
  const linkedEvent = eventDetailsByKey.get(key);
  return {
    id: displayValue(firstValue(gap, ['gapId', 'gapID', 'id']), `gap-${index + 1}`),
    source,
    sequence,
    missing: displayValue(firstValue(gap, ['missingEventDetails', 'missingDetails', 'missingEventType', 'eventDetails', 'description', 'eventType', 'reason', 'details', 'message']), linkedEvent?.details || `Missing event at sequence ${sequence}`),
    detected: displayValue(firstValue(gap, ['detectedAt', 'createdAt', 'timestamp', 'eventTime', 'receivedAt']), linkedEvent?.timestamp || '—'),
    status: normalizeGapStatus(gap),
  };
}

async function getEventCompletenessData() {
  const [eventsResponse, gapsResponse] = await Promise.all([
    api.get('/api/v1/events'),
    api.get('/api/v1/events/gaps'),
  ]);
  const rawEvents = extractCollection(eventsResponse.data, ['events', 'securityEvents', 'eventList', 'items', 'content', 'results'], '/events');
  const rawGaps = extractCollection(gapsResponse.data, ['gaps', 'eventGaps', 'gapList', 'missingEvents', 'items', 'content', 'results'], '/events/gaps');
  const events = rawEvents.map(normalizeEvent);
  const eventDetailsByKey = new Map(events.map((event) => [`${event.source}:${event.sequence}`, event]));
  const gaps = rawGaps.map((gap, index) => normalizeGap(gap, index, eventDetailsByKey));
  return { events, gaps };
}

async function getOverviewData() {
  const [incidents, eventData] = await Promise.all([getIncidents(), getEventCompletenessData()]);
  return { incidents, events: eventData.events, gaps: eventData.gaps };
}

export const dashboardApi = {
  getOverviewData,
  getIncidents,
  getIncidentDetails,
  getIncidentTimeline,
  updateIncidentStatus,
  analyzeTransaction,
  analyzeMoneyFlow,
  getMissingEvents: getEventCompletenessData,
};

export default api;
