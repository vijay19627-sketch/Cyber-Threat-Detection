import { useEffect, useState } from 'react';
import {
  Activity, AlertTriangle, ArrowUpRight, Check, CheckCheck, CircleHelp,
  Clock3, Download, FileText, GitBranch, RefreshCw, Settings2, X,
} from 'lucide-react';
import { overview } from '../data/mockData';
import { StatusBadge, RiskBadge } from './Badges.jsx';
import { dashboardApi } from '../services/api';

const defaults = { includeResolved: true, highRiskOnly: false, compactTables: false };

function Modal({ title, eyebrow, onClose, children, className = '' }) {
  useEffect(() => {
    const onKeyDown = (event) => event.key === 'Escape' && onClose();
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [onClose]);
  return <div className="modal-backdrop action-backdrop" onMouseDown={(event) => event.target === event.currentTarget && onClose()}>
    <section className={`detail-modal action-dialog ${className}`} role="dialog" aria-modal="true" aria-labelledby="action-dialog-title">
      <div className="detail-modal-top"><span className="eyebrow">{eyebrow}</span><button className="icon-button" onClick={onClose} aria-label="Close"><X size={18} /></button></div>
      <h2 id="action-dialog-title" className="action-title">{title}</h2>
      {children}
    </section>
  </div>;
}

function Toggle({ label, description, checked, onChange }) {
  return <label className="setting-toggle"><span><strong>{label}</strong><small>{description}</small></span><input type="checkbox" checked={checked} onChange={(event) => onChange(event.target.checked)} /><i /></label>;
}

function reportValue(value) {
  return value === null || value === undefined || value === '' || value === '—' ? 'Not available in backend evidence' : String(value);
}

function timelineKind(recordType) {
  const type = String(recordType || '').toUpperCase();
  if (type.includes('TRANSACTION')) return 'Transaction';
  if (type.includes('EVENT')) return 'Security event';
  return recordType || 'Not available in backend evidence';
}

function ReportAccountGraph({ timeline }) {
  const isUnavailable = (value) => !value || value === '—';
  const transactionRecords = timeline.filter((entry) => String(entry.recordType).toUpperCase().includes('TRANSACTION'));
  const edges = transactionRecords.filter((entry) => !isUnavailable(entry.accountId) && !isUnavailable(entry.relatedAccountId));
  const accounts = [...new Set(timeline.flatMap((entry) => [entry.accountId, entry.relatedAccountId]).filter((accountId) => !isUnavailable(accountId)))];
  if (!accounts.length) return <p className="investigation-unavailable">Not available in backend evidence.</p>;
  const nodeWidth = 176;
  const nodeHeight = 66;
  const xGap = 350;
  const yGap = 112;
  const outgoing = new Map(accounts.map((accountId) => [accountId, []]));
  const incoming = new Map(accounts.map((accountId) => [accountId, 0]));
  edges.forEach((entry) => {
    outgoing.get(entry.accountId)?.push(entry.relatedAccountId);
    incoming.set(entry.relatedAccountId, (incoming.get(entry.relatedAccountId) || 0) + 1);
  });
  const roots = accounts.filter((accountId) => incoming.get(accountId) === 0);
  const queue = [...(roots.length ? roots : accounts.slice(0, 1))];
  const levels = new Map(queue.map((accountId) => [accountId, 0]));
  for (let index = 0; index < queue.length; index += 1) {
    const source = queue[index];
    for (const destination of outgoing.get(source) || []) {
      if (!levels.has(destination)) {
        levels.set(destination, levels.get(source) + 1);
        queue.push(destination);
      }
    }
  }
  accounts.forEach((accountId) => { if (!levels.has(accountId)) levels.set(accountId, 0); });
  const backwardCount = edges.filter((entry) => levels.get(entry.relatedAccountId) <= levels.get(entry.accountId)).length;
  const topPadding = 28 + backwardCount * 8;
  const rows = new Map();
  accounts.forEach((accountId) => {
    const layer = levels.get(accountId);
    rows.set(layer, [...(rows.get(layer) || []), accountId]);
  });
  const positions = new Map();
  [...rows.entries()].forEach(([layer, accountIds]) => accountIds.forEach((accountId, row) => positions.set(accountId, { x: 28 + layer * xGap, y: topPadding + row * yGap })));
  const accountRisk = new Map();
  const linkedRecordRisk = new Map();
  timeline.filter((entry) => !isUnavailable(entry.riskLevel)).forEach((entry) => {
    const isAccountRecord = String(entry.recordType).toUpperCase().includes('ACCOUNT');
    [entry.accountId, entry.relatedAccountId].filter((accountId) => !isUnavailable(accountId)).forEach((accountId) => {
      if (isAccountRecord) accountRisk.set(accountId, entry.riskLevel);
      else {
        const labels = linkedRecordRisk.get(accountId) || new Set();
        labels.add(`${entry.riskLevel} ${timelineKind(entry.recordType).toUpperCase()}`);
        linkedRecordRisk.set(accountId, labels);
      }
    });
  });
  const width = Math.max(450, 56 + Math.max(...rows.keys(), 0) * xGap + nodeWidth);
  const height = Math.max(130, topPadding + 28 + (Math.max(...[...rows.values()].map((value) => value.length), 1) - 1) * yGap + nodeHeight);
  let backwardIndex = 0;
  const edgePaths = edges.map((entry, index) => {
    const source = positions.get(entry.accountId);
    const destination = positions.get(entry.relatedAccountId);
    const backward = destination.x <= source.x;
    const x1 = backward ? source.x + nodeWidth / 2 : source.x + nodeWidth;
    const y1 = backward ? source.y : source.y + nodeHeight / 2;
    const x2 = backward ? destination.x + nodeWidth / 2 : destination.x;
    const y2 = backward ? destination.y : destination.y + nodeHeight / 2;
    const controlX = (x1 + x2) / 2;
    const routeY = Math.min(y1, y2) - 28 - (backward ? backwardIndex++ : 0) * 8;
    const riskLabel = isUnavailable(entry.riskLevel) ? '' : entry.riskLevel;
    const path = backward
      ? `M ${x1} ${y1} C ${x1} ${routeY}, ${x2} ${routeY}, ${x2} ${y2}`
      : `M ${x1} ${y1} C ${controlX} ${y1}, ${controlX} ${y2}, ${x2} ${y2}`;
    return { entry, index, path, labelX: backward ? (x1 + x2) / 2 : controlX, labelY: backward ? routeY + 17 : (y1 + y2) / 2 - 6, riskLabel };
  });
  return <div className="report-account-graph-wrap">
    {edges.length ? <svg className="report-account-graph" width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={`Recorded transaction graph with ${accounts.length} accounts and ${edges.length} transaction edges`}>
      <defs><marker id="report-arrowhead" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" /></marker></defs>
      {edgePaths.map(({ entry, index, path, labelX, labelY, riskLabel }) => <g key={`${entry.id}-${index}`} className={riskLabel ? 'report-graph-edge report-graph-edge-risk' : 'report-graph-edge'}>
        <path d={path} markerEnd="url(#report-arrowhead)" />
        <rect x={labelX - 84} y={labelY - 15} width="168" height="35" rx="5" />
        <text className="report-edge-id" x={labelX} y={labelY - 2} textAnchor="middle">{entry.transactionId !== '—' ? entry.transactionId : entry.recordId}</text>
        <text className="report-edge-amount" x={labelX} y={labelY + 12} textAnchor="middle">{entry.amount === null ? 'Amount not available' : `${entry.currency ? `${entry.currency} ` : ''}${entry.amount.toLocaleString()}`}{riskLabel ? ` · ${riskLabel} risk` : ''}</text>
      </g>)}
      {accounts.map((accountId) => {
        const position = positions.get(accountId);
        const riskLevel = accountRisk.get(accountId);
        const linkedRisk = linkedRecordRisk.has(accountId);
        const nodeClass = `report-graph-node${riskLevel ? ' report-graph-node-risk' : ''}${!riskLevel && linkedRisk ? ' report-graph-node-linked-risk' : ''}`;
        return <g key={accountId} className={nodeClass} transform={`translate(${position.x},${position.y})`}>
          <rect width={nodeWidth} height={nodeHeight} rx="8" />
          <text className="report-node-account" x={nodeWidth / 2} y="25" textAnchor="middle">{accountId}</text>
          <text className="report-node-risk" x={nodeWidth / 2} y="45" textAnchor="middle">{riskLevel ? `${riskLevel} ACCOUNT RISK` : linkedRisk ? 'LINKED TO RISK-LABELED RECORD' : 'ACCOUNT IN BACKEND RECORD'}</text>
        </g>;
      })}
    </svg> : <p className="investigation-unavailable">Account IDs are present, but no transaction records with both source and destination accounts are available in backend evidence.</p>}
    <p className="report-graph-note">Red nodes have backend account-risk labels; amber nodes appear on risk-labeled backend records. A highlighted node is not proof of compromise. Edges represent recorded transactions only and do not establish that an incoming transfer funded an outgoing transfer.</p>
  </div>;
}

function timelineSentence(entry) {
  const kind = timelineKind(entry.recordType);
  const id = entry.transactionId !== '—' ? entry.transactionId : entry.recordId;
  const timestamp = reportValue(entry.timestamp);
  const hasSource = entry.accountId !== '—';
  const hasDestination = entry.relatedAccountId !== '—';
  const relationship = hasSource && hasDestination
    ? `The record links account ${entry.accountId} to account ${entry.relatedAccountId}.`
    : hasSource ? `The record names account ${entry.accountId}.`
      : hasDestination ? `The record names related account ${entry.relatedAccountId}.`
        : 'Account relationship: Not available in backend evidence.';
  const amount = entry.amount === null ? '' : ` Recorded amount: ${entry.currency ? `${entry.currency} ` : ''}${entry.amount.toLocaleString()}.`;
  const detail = entry.description !== '—' ? entry.description : entry.eventType !== '—' ? entry.eventType : '';
  return `${kind} ${reportValue(id)} was recorded at ${timestamp}. ${relationship}${amount}${detail ? ` Backend detail: ${detail}.` : ''}`;
}

function InvestigationReport({ report }) {
  const { incident, timeline } = report;
  const transactionRecords = timeline.filter((entry) => String(entry.recordType).toUpperCase().includes('TRANSACTION'));
  const eventRecords = timeline.filter((entry) => String(entry.recordType).toUpperCase().includes('EVENT'));
  const riskEntries = timeline.filter((entry) => (entry.riskLevel && entry.riskLevel !== '—') || entry.reasons.length);
  const highRiskTransactions = transactionRecords.filter((entry) => String(entry.riskLevel).toUpperCase() === 'HIGH');
  const accounts = [...new Set(timeline.flatMap((entry) => [entry.accountId, entry.relatedAccountId]).filter((accountId) => accountId && accountId !== '—'))];
  const transactionEdges = transactionRecords.filter((entry) => entry.accountId !== '—' && entry.relatedAccountId !== '—');
  const timestampedRecords = timeline.filter((entry) => !Number.isNaN(Date.parse(entry.timestamp)));
  const firstRecord = timestampedRecords[0] || timeline[0];
  const lastRecord = timestampedRecords[timestampedRecords.length - 1] || timeline[timeline.length - 1];
  const missingEvidence = [];
  if (incident.timestamp === '—') missingEvidence.push('First detected timestamp');
  if (incident.lastDetectedAt === '—') missingEvidence.push('Last detected timestamp');
  if (!timeline.length) missingEvidence.push('Event and transaction timeline');
  if (timeline.some((entry) => Number.isNaN(Date.parse(entry.timestamp)))) missingEvidence.push('Timestamp for one or more timeline records');
  if (timeline.length && !accounts.length) missingEvidence.push('Account relationships');
  if (transactionRecords.some((entry) => entry.amount === null)) missingEvidence.push('Amount for one or more transaction records');
  if (transactionRecords.length > transactionEdges.length) missingEvidence.push('Source and destination account IDs for one or more transaction records');
  if (!riskEntries.length) missingEvidence.push('Backend risk labels and findings');
  const backendRecommendations = incident.recommendations || [];
  const suggestedActions = [];
  if (riskEntries.length) suggestedActions.push('Review the backend risk labels and findings against the original event and transaction records. Treat risk labels as indicators, not confirmation of compromise or theft.');
  if (accounts.length > 1) suggestedActions.push('Verify shared account identifiers against authoritative transaction records; a shared identifier establishes correlation only.');
  if (timeline.length) suggestedActions.push('Reconcile the recorded timestamps with source-system logs to confirm event ordering.');
  if (missingEvidence.length) suggestedActions.push(`Obtain the unavailable evidence (${missingEvidence.join(', ')}) before making attribution or loss conclusions.`);
  if (!suggestedActions.length) suggestedActions.push('Review this incident with the available backend evidence and record any additional evidence gathered during investigation.');

  return <div className="investigation-report">
    <section className="investigation-section investigation-executive-summary">
      <h3>Executive summary</h3>
      <p>The backend incident record reports {incident.severity} severity and {incident.status} status. It was first detected at {reportValue(incident.timestamp)} and last detected at {reportValue(incident.lastDetectedAt)}. The incident-specific timeline contains {timeline.length} records ({eventRecords.length} event-type and {transactionRecords.length} transaction-type).</p>
      {timeline.length ? <p>Chronology begins with {timelineKind(firstRecord.recordType)} {reportValue(firstRecord.transactionId !== '—' ? firstRecord.transactionId : firstRecord.recordId)} at {reportValue(firstRecord.timestamp)} and ends with {timelineKind(lastRecord.recordType)} {reportValue(lastRecord.transactionId !== '—' ? lastRecord.transactionId : lastRecord.recordId)} at {reportValue(lastRecord.timestamp)}.</p> : <p>Chronological narrative: Not available in backend evidence.</p>}
      <p>{accounts.length ? `${accounts.length} distinct account IDs appear in the returned records. These shared identifiers show correlation only, not proof of an attack or that one transfer funded another.` : 'Account relationships: Not available in backend evidence.'}</p>
      {highRiskTransactions.length ? <p className="investigation-summary-indicator">Suspicious indicator: the backend labels {highRiskTransactions.map((entry) => reportValue(entry.transactionId !== '—' ? entry.transactionId : entry.recordId)).join(', ')} as HIGH risk. This label is not proof of stolen funds or account compromise.</p> : <p className="investigation-summary-indicator">HIGH-risk transaction indicator: Not available in backend evidence.</p>}
    </section>

    <section className="investigation-section">
      <h3>Incident overview</h3>
      <div className="investigation-meta-grid">
        <div><span>Incident ID</span><strong className="mono">{incident.id}</strong></div>
        <div><span>Severity</span><RiskBadge level={incident.severity} /></div>
        <div><span>Status</span><StatusBadge status={incident.status} /></div>
        <div><span>First detected</span><strong>{reportValue(incident.timestamp)}</strong></div>
        <div><span>Last detected</span><strong>{reportValue(incident.lastDetectedAt)}</strong></div>
        <div><span>Timeline records</span><strong>{timeline.length}</strong></div>
      </div>
    </section>

    <section className="investigation-section">
      <h3>Chronological investigation timeline</h3>
      {timeline.length ? <div className="investigation-timeline">{timeline.map((entry) => <article className="investigation-timeline-entry" key={entry.id}>
        <div className="investigation-entry-heading"><time>{reportValue(entry.timestamp)}</time><span className="investigation-record-type">{timelineKind(entry.recordType)}</span>{entry.riskLevel !== '—' && entry.riskLevel && <RiskBadge level={entry.riskLevel} />}{entry.status !== '—' && entry.status && <StatusBadge status={entry.status} />}</div>
        <strong className="investigation-record-id">{entry.transactionId !== '—' ? `Transaction ${entry.transactionId}` : `${timelineKind(entry.recordType)} ${reportValue(entry.recordId)}`}</strong>
        <p className="investigation-record-sentence">{timelineSentence(entry)}</p>
        {entry.reasons.length ? <div className="investigation-ai-findings"><strong>Backend AI findings</strong>{entry.reasons.map((reason, index) => <span key={`${index}-${reason}`}>{reason}</span>)}</div> : null}
      </article>)}</div> : <p className="investigation-unavailable">Not available in backend evidence.</p>}
    </section>

    <section className="investigation-section">
      <h3>Connected account graph</h3>
      <p className="investigation-section-intro">The graph uses account IDs and transaction directions recorded in this incident timeline. No unrecorded money movement is inferred.</p>
      <ReportAccountGraph timeline={timeline} />
    </section>

    <section className="investigation-section">
      <h3>Investigation findings</h3>
      <div className="investigation-finding-group investigation-confirmed"><h4>Confirmed backend evidence</h4><p>The selected incident and the records displayed above were returned by the Java incident detail and timeline APIs. Timeline membership confirms backend association with this incident; it does not establish causation.</p></div>
      <div className="investigation-finding-group investigation-suspicious"><h4>Suspicious indicators</h4><p>{riskEntries.length ? `${riskEntries.length} backend timeline record${riskEntries.length === 1 ? '' : 's'} include risk labels or findings. Per-record values appear in the timeline.` : 'Not available in backend evidence.'}</p></div>
      <div className="investigation-finding-group"><h4>Account relationships</h4><p>{accounts.length ? `${accounts.length} unique account IDs appear in returned records, with ${transactionEdges.length} recorded transaction relationship${transactionEdges.length === 1 ? '' : 's'} shown in the graph. Shared account IDs indicate correlation only.` : 'Not available in backend evidence.'}</p></div>
      <div className="investigation-finding-group investigation-missing"><h4>Missing and unconfirmed evidence</h4><p>{missingEvidence.length ? `${missingEvidence.join('; ')}: Not available in backend evidence.` : 'No missing timeline fields were detected in the supported incident and timeline data.'}</p><p>Attacker identity, victim identity, account compromise and stolen-money origin: Not available in backend evidence.</p></div>
    </section>

    <section className="investigation-section">
      <h3>Recommended investigation actions</h3>
      <p className="investigation-recommendation-label">Recommendations only; none are completed actions.</p>
      {backendRecommendations.length ? <><h4 className="investigation-subheading">Backend-provided recommendations</h4><ol className="investigation-recommendations">{backendRecommendations.map((recommendation, index) => <li key={`${index}-${recommendation}`}>{recommendation}</li>)}</ol></> : null}
      <h4 className="investigation-subheading">Evidence-based suggested actions</h4>
      <ol className="investigation-recommendations">{suggestedActions.map((recommendation, index) => <li key={`${index}-${recommendation}`}>{recommendation}</li>)}</ol>
    </section>
    <div className="action-footnote"><FileText size={14} />This report summarizes returned records and does not infer missing attack steps or transaction-level funding links.</div>
  </div>;
}
function ReportView() {
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [reloadKey, setReloadKey] = useState(0);
  const [selectedId, setSelectedId] = useState('');
  const [generatingId, setGeneratingId] = useState('');
  const [report, setReport] = useState(null);
  const [reportError, setReportError] = useState('');
  useEffect(() => {
    let active = true;
    setLoading(true);
    setLoadError('');
    dashboardApi.getIncidents().then((rows) => active && setIncidents(rows)).catch((error) => {
      const apiError = error?.response?.data?.error;
      if (active) setLoadError(String((typeof apiError === 'string' ? apiError : apiError?.message) || error?.response?.data?.message || error?.message || 'Could not load incidents from the Java API.'));
    }).finally(() => active && setLoading(false));
    return () => { active = false; };
  }, [reloadKey]);

  async function generateReport(incident) {
    const id = incident.backendId ?? incident.id;
    setSelectedId(String(id));
    setGeneratingId(String(id));
    setReport(null);
    setReportError('');
    try {
      const [details, timeline] = await Promise.all([dashboardApi.getIncidentDetails(id), dashboardApi.getIncidentTimeline(id)]);
      setReport({ incident: details, timeline: [...timeline].sort((left, right) => {
        const leftTime = Date.parse(left.timestamp);
        const rightTime = Date.parse(right.timestamp);
        const leftOrder = Number.isNaN(leftTime) ? Number.POSITIVE_INFINITY : leftTime;
        const rightOrder = Number.isNaN(rightTime) ? Number.POSITIVE_INFINITY : rightTime;
        return leftOrder - rightOrder;
      }) });
    } catch (error) {
      const apiError = error?.response?.data?.error;
      setReportError((typeof apiError === 'string' ? apiError : apiError?.message) || error?.response?.data?.message || error?.message || 'Could not load incident evidence from the Java API.');
    } finally {
      setGeneratingId('');
    }
  }

  return <div className="investigation-report-view">
    <p className="action-intro">Select an incident to retrieve its backend details and chronological timeline. Reports contain only evidence returned for that incident.</p>
    <div className="investigation-list-heading"><div className="action-section-label">INCIDENTS FROM JAVA · {incidents.length}</div><button type="button" className="button" disabled={loading} onClick={() => setReloadKey((value) => value + 1)}><RefreshCw size={13} />Refresh incidents</button></div>
    {loading ? <div className="investigation-state"><span className="spinner" />Loading incidents from Java...</div> : loadError ? <div className="investigation-error" role="alert"><AlertTriangle size={16} /><span>{loadError}</span><button type="button" className="button" onClick={() => setReloadKey((value) => value + 1)}>Retry</button></div> : incidents.length ? <div className="investigation-incident-list">{incidents.map((incident) => {
      const id = String(incident.backendId ?? incident.id);
      return <article className={`investigation-incident-row ${selectedId === id ? 'investigation-incident-selected' : ''}`} key={id}>
        <div><strong className="mono">{incident.id}</strong><span>{incident.title}</span><small>{incident.status} · {incident.timestamp}</small></div>
        <RiskBadge level={incident.severity} />
        <button type="button" className="button button-primary" disabled={Boolean(generatingId)} onClick={() => generateReport(incident)}>{generatingId === id ? 'Loading evidence…' : 'Generate investigation report'}</button>
      </article>;
    })}</div> : <div className="history-empty">No incidents returned by the Java API.</div>}
    {generatingId && <div className="investigation-state"><span className="spinner" />Loading incident details and timeline...</div>}
    {reportError && <div className="investigation-error" role="alert"><AlertTriangle size={16} /><span>{reportError}</span></div>}
    {report && <InvestigationReport report={report} />}
  </div>;
}
function HistoryView({ events = [], gaps = [] }) {
  return <>
    <p className="action-intro">Records from the Java events and gaps APIs. These endpoints provide their current result sets; no separate historical archive endpoint is configured.</p>
    <div className="action-section-label">EVENTS · {events.length}</div>
    {events.length ? <div className="history-list">{events.map((record) => <article className="history-row" key={record.id}><div className="history-row-top"><strong className="mono">{record.id}</strong><span className="mono">{record.sequence}</span></div><div className="history-event">{record.details}</div><div className="history-meta"><span>{record.source}</span><span>{record.timestamp}</span></div></article>)}</div> : <div className="history-empty">No event records returned by the API.</div>}
    <div className="action-section-label">GAPS · {gaps.length}</div>
    {gaps.length ? <div className="history-list">{gaps.map((record) => <article className="history-row" key={record.id}><div className="history-row-top"><strong className="mono">{record.sequence}</strong><StatusBadge status={record.status} /></div><div className="history-event">{record.missing}</div><div className="history-meta"><span>{record.source}</span><span>{record.detected}</span></div></article>)}</div> : <div className="history-empty">No gap records returned by the API.</div>}
  </>;
}

function LiveView({ onNavigate, onClose }) {
  return <>
    <div className="simulation-banner"><span className="simulation-pulse" /><div><strong>SIMULATED MONITOR</strong><span>Static demo fixtures · no live backend feed</span></div></div>
    <div className="live-status-grid"><div><span>Protection status</span><strong className="live-ok">Operational</strong></div><div><span>Last fixture update</span><strong>Dec 28 · 10:42 AM</strong></div><div><span>Records in this view</span><strong>{overview.activity.length} activity items</strong></div></div>
    <div className="action-section-label">LATEST DEMO ACTIVITY</div>
    <div className="live-activity-list">{overview.activity.slice(0, 4).map((item) => <div key={item.title}><span className={`live-activity-mark tone-${item.tone}`}><Activity size={14} /></span><span><strong>{item.title}</strong><small>{item.detail}</small></span><time>{item.time}</time></div>)}</div>
    <div className="action-dialog-footer"><span className="action-footnote"><Clock3 size={13} />Updates only when you reload the demo.</span><button className="button button-primary" onClick={() => { onClose(); onNavigate('/incidents'); }}>Open incidents<ArrowUpRight size={14} /></button></div>
  </>;
}

function SettingsView({ preferences, setPreferences, onClose }) {
  const update = (key, value) => setPreferences((current) => ({ ...current, [key]: value }));
  return <>
    <p className="action-intro">These preferences apply to this browser session only.</p>
    <div className="settings-group"><div className="action-section-label">DASHBOARD</div>
      <Toggle label="Include resolved incidents" description="Keep resolved items in the incident list." checked={preferences.includeResolved} onChange={(value) => update('includeResolved', value)} />
      <Toggle label="Compact table rows" description="Show more records in each table view." checked={preferences.compactTables} onChange={(value) => update('compactTables', value)} />
    </div>
    <div className="settings-group"><div className="action-section-label">NOTIFICATIONS</div>
      <Toggle label="High-risk items only" description="Prioritize HIGH findings in the notification panel." checked={preferences.highRiskOnly} onChange={(value) => update('highRiskOnly', value)} />
    </div>
    <div className="action-dialog-footer"><button className="button" onClick={() => setPreferences(defaults)}>Reset defaults</button><button className="button button-primary" onClick={onClose}>Done</button></div>
  </>;
}

function NotificationsView({ read, markRead, highRiskOnly }) {
  const eligible = highRiskOnly ? overview.activity.filter((item) => item.tone === 'red' || item.tone === 'amber') : overview.activity;
  const entries = eligible;
  return <>
    <div className="notification-summary"><span>{read ? 'All caught up' : 'Recent activity from the demo feed'}{highRiskOnly && ' · high priority'}</span><button className="text-link" onClick={markRead}><CheckCheck size={14} />Mark all read</button></div>
    <div className="history-list notification-list">{entries.map((item) => <article className={`notification-row ${read ? 'notification-read' : ''}`} key={item.title}><span className={`live-activity-mark tone-${item.tone}`}><Activity size={14} /></span><div><strong>{item.title}</strong><small>{item.detail}</small></div><time>{item.time}</time></article>)}</div>
    {read && <div className="action-footnote"><Check size={14} />Notifications are marked read for this session.</div>}
  </>;
}

function HelpView({ onNavigate, onClose }) {
  return <>
    <p className="action-intro">Quick guidance for the Sentinel demo dashboard.</p>
    <div className="help-topic"><CircleHelp size={17} /><div><strong>Reviewing an incident</strong><span>Open Incidents, filter by severity, then select a row for its details.</span></div></div>
    <div className="help-topic"><GitBranch size={17} /><div><strong>Understanding MuleSignal</strong><span>Follow a suspicious intermediary and connected destinations in the transfer-chain view.</span></div></div>
    <div className="action-dialog-footer"><span className="action-footnote">Demo help · local interface only</span><button className="button button-primary" onClick={() => { onClose(); onNavigate('/incidents'); }}>Go to incidents<ArrowUpRight size={14} /></button></div>
  </>;
}

function ProfileView({ onOpenSettings, onClose }) {
  return <>
    <div className="profile-detail"><div className="profile-avatar large-avatar">AM</div><div><strong>Alex Morgan</strong><span>Security analyst</span><small>Northstar Bank · Demo workspace</small></div></div>
    <p className="action-intro">Profile details are sample content for this prototype.</p>
    <div className="action-dialog-footer"><button className="button button-primary" onClick={() => { onClose(); onOpenSettings(); }}><Settings2 size={14} />Preferences</button></div>
  </>;
}

export default function ActionLayer({ action, onClose, preferences, setPreferences, notificationsRead, markNotificationsRead, onNavigate, onOpenSettings }) {
  if (!action) return null;
  if (action.type === 'settings') return <Modal title="Settings" eyebrow="PREFERENCES" onClose={onClose} className="settings-dialog"><SettingsView preferences={preferences} setPreferences={setPreferences} onClose={onClose} /></Modal>;
  if (action.type === 'report') return <Modal title="Cyber incident investigation" eyebrow="EVIDENCE-BASED REPORT" onClose={onClose} className="investigation-report-dialog"><ReportView /></Modal>;
  if (action.type === 'history') return <Modal title="Event records" eyebrow="JAVA API RESULTS" onClose={onClose}><HistoryView events={action.data?.events} gaps={action.data?.gaps} /></Modal>;
  if (action.type === 'live') return <Modal title="Live monitoring" eyebrow="MONITOR STATUS" onClose={onClose}><LiveView onNavigate={onNavigate} onClose={onClose} /></Modal>;
  if (action.type === 'notifications') return <Modal title="Notifications" eyebrow="ACTIVITY CENTER" onClose={onClose}><NotificationsView read={notificationsRead} markRead={markNotificationsRead} highRiskOnly={preferences.highRiskOnly} /></Modal>;
  if (action.type === 'help') return <Modal title="Help center" eyebrow="QUICK GUIDE" onClose={onClose}><HelpView onNavigate={onNavigate} onClose={onClose} /></Modal>;
  if (action.type === 'profile') return <Modal title="Your profile" eyebrow="ACCOUNT" onClose={onClose}><ProfileView onOpenSettings={onOpenSettings} onClose={onClose} /></Modal>;
  return null;
}

export { defaults as defaultPreferences, Modal };
