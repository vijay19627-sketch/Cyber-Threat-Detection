import { useRef, useState } from 'react';
import { Activity, AlertTriangle, Check, Clock3, Plus, ShieldAlert, Trash2 } from 'lucide-react';
import { analyzeMultiStepAttack } from '../services/attackPrototypeApi.js';
import './multi-step-attack.css';

const eventTypes = [
  ['LOGIN', 'Login'],
  ['PASSWORD_RESET', 'Password reset'],
  ['BENEFICIARY_ADDED', 'Beneficiary added'],
  ['HIGH_VALUE_TRANSACTION', 'High-value transaction'],
  ['MONEY_TRANSFER', 'Money transfer'],
];

function createEvent(rowKey) {
  return {
    rowKey,
    eventId: '',
    accountId: '',
    eventType: 'LOGIN',
    timestamp: '',
    deviceKnown: '',
    deviceId: '',
    beneficiaryAccountId: '',
    destinationAccountId: '',
    amount: '',
    currency: 'INR',
  };
}

function formatTimestamp(value) {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? value : new Date(parsed).toLocaleString();
}

function AttackBadge({ status, risk, score }) {
  const text = status === 'SUSPICIOUS_PATTERN' ? `${risk} anomaly · ${score.toFixed(3)}` : status === 'INCOMPLETE' ? `Incomplete · ${score.toFixed(3)}` : `No pattern · ${score.toFixed(3)}`;
  return <span className={`attack-badge attack-badge-${status.toLowerCase()}`}>{text}</span>;
}

function FormField({ label, children }) {
  return <label className="attack-field"><span>{label}</span>{children}</label>;
}

export default function MultiStepAttackPage() {
  const nextRowKey = useRef(2);
  const requestLock = useRef(false);
  const [analysisId, setAnalysisId] = useState('');
  const [windowMinutes, setWindowMinutes] = useState('1440');
  const [highValueThreshold, setHighValueThreshold] = useState('50000');
  const [events, setEvents] = useState([createEvent('attack-event-1')]);
  const [state, setState] = useState({ loading: false, result: null, error: '' });

  function updateEvent(rowKey, field, value) {
    setEvents((current) => current.map((event) => event.rowKey === rowKey ? { ...event, [field]: value } : event));
  }

  async function submit(event) {
    event.preventDefault();
    if (requestLock.current) return;
    requestLock.current = true;
    setState({ loading: true, result: null, error: '' });

    try {
      const payload = {
        analysisId: analysisId.trim() || `ATTACK_${Date.now()}`,
        windowMinutes: Number(windowMinutes),
        highValueThreshold: Number(highValueThreshold),
        events: events.map((item) => ({
          eventId: item.eventId.trim(),
          accountId: item.accountId.trim(),
          eventType: item.eventType,
          timestamp: new Date(item.timestamp).toISOString(),
          ...(item.eventType === 'LOGIN' ? {
            ...(item.deviceKnown ? { deviceKnown: item.deviceKnown === 'KNOWN' } : {}),
            ...(item.deviceId.trim() ? { deviceId: item.deviceId.trim() } : {}),
          } : {}),
          ...(item.eventType === 'BENEFICIARY_ADDED' && item.beneficiaryAccountId.trim()
            ? { beneficiaryAccountId: item.beneficiaryAccountId.trim() }
            : {}),
          ...(['HIGH_VALUE_TRANSACTION', 'MONEY_TRANSFER'].includes(item.eventType)
            ? { amount: Number(item.amount), currency: item.currency.trim().toUpperCase() || undefined }
            : {}),
          ...(item.eventType === 'MONEY_TRANSFER'
            ? { destinationAccountId: item.destinationAccountId.trim() }
            : {}),
        })),
      };
      const result = await analyzeMultiStepAttack(payload);
      setAnalysisId(result.analysisId);
      setState({ loading: false, result, error: '' });
    } catch (error) {
      setState({ loading: false, result: null, error: error.message || 'Could not analyze the submitted events.' });
    } finally {
      requestLock.current = false;
    }
  }

  const result = state.result;
  return <>
    <div className="page-heading"><div><div className="eyebrow">SEQUENCE ANALYSIS · LOCAL PROTOTYPE</div><h1>Multi-step attack detection</h1><p>Review ordered account activity for a suspicious coordinated pattern.</p></div></div>
    <div className="attack-prototype-notice"><AlertTriangle size={16} /><span>This standalone prototype sends your submitted evidence through the local Vite proxy to the Python AI service. It is not part of the Java production integration. Use one currency for all amounts; the prototype does not perform currency conversion.</span></div>
    <section className="panel attack-input-panel">
      <div className="panel-heading"><div><h2>Evidence to analyze</h2><p>Enter recorded event details. Only the values submitted here are used.</p></div></div>
      <form className="attack-form" onSubmit={submit}>
        <div className="attack-settings-grid">
          <FormField label="Analysis ID"><input value={analysisId} onChange={(event) => setAnalysisId(event.target.value)} placeholder="Generated when submitted" maxLength={100} /></FormField>
          <FormField label="Correlation window (minutes)"><input type="number" min="1" max="43200" value={windowMinutes} onChange={(event) => setWindowMinutes(event.target.value)} required /></FormField>
          <FormField label="High-value threshold"><input type="number" min="0.01" step="0.01" value={highValueThreshold} onChange={(event) => setHighValueThreshold(event.target.value)} required /></FormField>
        </div>
        <div className="attack-event-heading"><div><strong>Recorded events</strong><span>Events are correlated only within the same account and time window.</span></div><button className="button" type="button" onClick={() => setEvents((current) => [...current, createEvent(`attack-event-${nextRowKey.current++}`)])}><Plus size={14} />Add event</button></div>
        {events.map((item, index) => <article className="attack-event-editor" key={item.rowKey}>
          <div className="attack-event-editor-heading"><strong>Event {index + 1}</strong><button className="attack-remove-button" type="button" disabled={events.length === 1 || state.loading} onClick={() => setEvents((current) => current.filter((event) => event.rowKey !== item.rowKey))} aria-label={`Remove event ${index + 1}`}><Trash2 size={14} />Remove</button></div>
          <div className="attack-event-fields">
            <FormField label="Event ID"><input value={item.eventId} onChange={(event) => updateEvent(item.rowKey, 'eventId', event.target.value)} required maxLength={100} /></FormField>
            <FormField label="Account ID"><input value={item.accountId} onChange={(event) => updateEvent(item.rowKey, 'accountId', event.target.value)} required maxLength={100} /></FormField>
            <FormField label="Event type"><select value={item.eventType} onChange={(event) => updateEvent(item.rowKey, 'eventType', event.target.value)}>{eventTypes.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></FormField>
            <FormField label="Timestamp"><input type="datetime-local" value={item.timestamp} onChange={(event) => updateEvent(item.rowKey, 'timestamp', event.target.value)} required /></FormField>
            {item.eventType === 'LOGIN' && <>
              <FormField label="Device status"><select value={item.deviceKnown} onChange={(event) => updateEvent(item.rowKey, 'deviceKnown', event.target.value)}><option value="">Not provided</option><option value="UNKNOWN">Unknown device</option><option value="KNOWN">Known device</option></select></FormField>
              <FormField label="Device ID (optional)"><input value={item.deviceId} onChange={(event) => updateEvent(item.rowKey, 'deviceId', event.target.value)} maxLength={100} /></FormField>
            </>}
            {item.eventType === 'BENEFICIARY_ADDED' && <FormField label="Beneficiary account ID (optional)"><input value={item.beneficiaryAccountId} onChange={(event) => updateEvent(item.rowKey, 'beneficiaryAccountId', event.target.value)} maxLength={100} /></FormField>}
            {['HIGH_VALUE_TRANSACTION', 'MONEY_TRANSFER'].includes(item.eventType) && <>
              <FormField label="Amount"><input type="number" min="0.01" step="0.01" value={item.amount} onChange={(event) => updateEvent(item.rowKey, 'amount', event.target.value)} required /></FormField>
              <FormField label="Currency"><input value={item.currency} onChange={(event) => updateEvent(item.rowKey, 'currency', event.target.value)} minLength={3} maxLength={3} required /></FormField>
            </>}
            {item.eventType === 'MONEY_TRANSFER' && <FormField label="Destination account ID"><input value={item.destinationAccountId} onChange={(event) => updateEvent(item.rowKey, 'destinationAccountId', event.target.value)} required maxLength={100} /></FormField>}
          </div>
        </article>)}
        <div className="attack-submit-row"><button className="button button-primary" type="submit" disabled={state.loading}>{state.loading ? 'Analyzing events…' : <><Activity size={15} />Analyze sequence</>}</button><span>POST /ai/attack/multistep/analyze</span></div>
      </form>
    </section>
    {state.error && <div className="attack-error" role="alert"><AlertTriangle size={16} /><div><strong>Sequence analysis failed</strong><span>{state.error}</span></div></div>}
    {result && <>
      <div className={`attack-result-banner ${result.detected ? 'attack-result-warning' : 'attack-result-clear'}`} role="status">
        {result.detected ? <AlertTriangle size={17} /> : <Check size={17} />}
        <div><strong>{result.detected ? 'Sequence anomaly indicator' : 'No sequence anomaly detected'}</strong><span>Analysis {result.analysisId} · anomaly score {result.anomalyScore.toFixed(3)} · risk {result.riskLevel}. This is not confirmation of an attack.</span></div>
      </div>
      <section className="panel attack-sequences-panel"><div className="panel-heading"><div><h2>Account sequence findings</h2><p>Matched evidence is grouped by account; absent steps are explicitly identified.</p></div></div>
        {result.sequences.length ? <div className="attack-sequence-list">{result.sequences.map((sequence) => <article className="attack-sequence-card" key={sequence.accountId}>
          <div className="attack-sequence-title"><div><span>Primary account</span><strong className="mono">{sequence.accountId}</strong></div><AttackBadge status={sequence.status} risk={sequence.riskLevel} score={sequence.anomalyScore} /></div>
          <div className="attack-involved-accounts"><span>Involved accounts from submitted records</span><div>{sequence.involvedAccounts.map((accountId) => <b className="mono" key={accountId}>{accountId}</b>)}</div></div>
          <ul>{sequence.reasons.map((reason, index) => <li key={`${sequence.accountId}-${index}`}>{reason}</li>)}</ul>
          {sequence.missingSteps.length > 0 && <p className="attack-missing-steps"><strong>Not present in submitted evidence:</strong> {sequence.missingSteps.map((step) => step.replaceAll('_', ' ').toLowerCase()).join(' · ')}</p>}
        </article>)}</div> : <div className="attack-empty">No account events were returned for this analysis.</div>}
      </section>
      <section className="panel attack-timeline-panel"><div className="panel-heading"><div><h2>Chronological evidence timeline</h2><p>All submitted records in timestamp order. Pattern matches are marked separately from recorded evidence.</p></div><span className="attack-record-count"><Clock3 size={14} />{result.timeline.length} records</span></div>
        {result.timeline.length ? <ol className="attack-timeline">{result.timeline.map((record) => <li className={record.matchedStep ? 'attack-timeline-matched' : ''} key={record.eventId}>
          <span className="attack-timeline-dot" /><div className="attack-timeline-card"><div className="attack-timeline-head"><strong>{record.eventType.replaceAll('_', ' ')}</strong><time>{formatTimestamp(record.timestamp)}</time></div><div className="attack-timeline-meta"><span className="mono">{record.eventId}</span><span className="mono">{record.accountId}</span></div><ul>{record.details.map((detail, index) => <li key={`${record.eventId}-${index}`}>{detail}</li>)}</ul>{record.matchedStep ? <span className="attack-match-label">Matched stage · {record.matchedStep.replaceAll('_', ' ')}</span> : <span className="attack-recorded-label">Recorded event · not matched to the selected pattern</span>}</div>
        </li>)}</ol> : <div className="attack-empty">No timeline records were returned.</div>}
      </section>
      <p className="attack-evidence-caveat"><ShieldAlert size={14} />Detection uses explicit event fields, account IDs, and timestamps. It does not establish attacker identity, account compromise, or whether a transfer was unauthorized.</p>
    </>}
  </>;
}
