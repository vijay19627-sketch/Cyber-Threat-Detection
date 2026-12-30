import { useEffect, useRef, useState } from 'react';
import { NavLink, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity, AlertTriangle, ArrowDownLeft, ArrowUpRight, Bell, Check, ChevronDown,
  ChevronRight, CircleHelp, Clock3, Command, CreditCard, Download, FileWarning,
  GitBranch, LayoutDashboard, Menu, MoreHorizontal, RefreshCw, Search, Settings2,
  Shield, ShieldAlert, ShieldCheck, Sparkles, X,
} from 'lucide-react';
import {
  Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer,
  Tooltip, XAxis, YAxis,
} from 'recharts';
import { dashboardApi } from './services/api';
import MultiStepAttackPage from './components/MultiStepAttackPage.jsx';
import ActionLayer, { defaultPreferences } from './components/ActionLayer.jsx';
import { RiskBadge, StatusBadge } from './components/Badges.jsx';
import './incident-status.css';
import './fraud-analysis.css';
import './mule-analysis.css';
import './mule-graph.css';
import './mule-evidence.css';
import './investigation-report.css';
import './investigation-report-layout.css';

const navigation = [
  { label: 'Overview', to: '/', icon: LayoutDashboard },
  { label: 'Incidents', to: '/incidents', icon: ShieldAlert },
  { label: 'Event completeness', to: '/events', icon: FileWarning },
  { label: 'Fraud detection', to: '/fraud', icon: CreditCard },
  { label: 'MuleSignal', to: '/mule', icon: GitBranch },
  ...(import.meta.env.DEV
    ? [{ label: 'Multi-step attack', to: '/attack-sequence', icon: Activity }]
    : []),
];

function useAsyncData(loader) {
  const [state, setState] = useState({ data: null, loading: true, error: null });
  const [reloadKey, setReloadKey] = useState(0);
  useEffect(() => {
    let active = true;
    Promise.resolve().then(loader).then((data) => active && setState({ data, loading: false, error: null }))
      .catch((error) => active && setState({ data: null, loading: false, error }));
    return () => { active = false; };
  }, [loader, reloadKey]);
  const refresh = () => {
    setState((current) => ({ ...current, loading: true, error: null }));
    setReloadKey((current) => current + 1);
  };
  return { ...state, refresh };
}

function usePageTitle() {
  const location = useLocation();
  return navigation.find((item) => item.to === location.pathname)?.label || 'Overview';
}

function ActionMenu({ trigger, buttonClass = 'icon-button', className = '', children, label }) {
  const [open, setOpen] = useState(false);
  const menuRef = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const onPointerDown = (event) => !menuRef.current?.contains(event.target) && setOpen(false);
    const onKeyDown = (event) => event.key === 'Escape' && setOpen(false);
    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);
  return <div ref={menuRef} className={`menu-wrap ${className}`}>
    <button type="button" className={buttonClass} aria-label={label} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((value) => !value)}>{trigger}</button>
    {open && <div className="menu-popover" role="menu">{typeof children === 'function' ? children(() => setOpen(false)) : children}</div>}
  </div>;
}

function MenuOption({ children, onClick, icon: Icon, selected = false }) {
  return <button type="button" role="menuitem" className={`menu-option ${selected ? 'menu-option-selected' : ''}`} onClick={onClick}>{Icon && <Icon size={15} />}<span>{children}</span>{selected && <Check size={14} />}</button>;
}

function Sidebar({ mobileOpen, close, onAction }) {
  const [workspace, setWorkspace] = useState('Northstar Bank');
  return <>
    {mobileOpen && <button className="mobile-scrim" onClick={close} aria-label="Close navigation" />}
    <aside className={`sidebar ${mobileOpen ? 'sidebar-open' : ''}`}>
      <div className="brand-lockup">
        <div className="brand-mark"><Shield size={21} strokeWidth={2.4} /><span /></div>
        <div className="brand-name">sentinel<span>banking security</span></div>
        <button className="sidebar-close icon-button" onClick={close} aria-label="Close menu"><X size={18} /></button>
      </div>
      <ActionMenu buttonClass="workspace-select" label="Switch workspace" trigger={<><div className="workspace-avatar">{workspace[0]}</div><div><strong>{workspace}</strong><span>Enterprise workspace</span></div><ChevronDown size={15} /></>}>
        {(closeMenu) => <><MenuOption selected={workspace === 'Northstar Bank'} onClick={() => { setWorkspace('Northstar Bank'); closeMenu(); }}>Northstar Bank</MenuOption><MenuOption selected={workspace === 'Northstar Sandbox'} onClick={() => { setWorkspace('Northstar Sandbox'); closeMenu(); }}>Northstar Sandbox</MenuOption></>}
      </ActionMenu>
      <div className="nav-label">SECURITY OPERATIONS</div>
      <nav className="primary-nav" aria-label="Main navigation">
        {navigation.map(({ label, to, icon: Icon, count }) => <NavLink key={to} to={to} end={to === '/'} onClick={close} className={({ isActive }) => `nav-item ${isActive ? 'nav-active' : ''}`}>
          <Icon size={18} strokeWidth={1.8} /><span>{label}</span>{count && <b>{count}</b>}
        </NavLink>)}
      </nav>
      <div className="sidebar-spacer" />
      <div className="system-card">
        <div className="system-card-top"><ShieldCheck size={13} />Security operations</div>
        <div className="system-card-foot"><span>Incident and event data</span><strong>Java APIs</strong></div>
      </div>
      <div className="sidebar-bottom">
        <button className="nav-item" onClick={() => onAction('help')}><CircleHelp size={18} /><span>Help center</span><ChevronRight size={15} className="nav-trailing" /></button>
        <button className="nav-item" onClick={() => onAction('settings')}><Settings2 size={18} /><span>Settings</span></button>
        <button className="profile-row profile-button" onClick={() => onAction('profile')}><div className="profile-avatar">AM</div><div className="profile-copy"><strong>Alex Morgan</strong><span>Security analyst</span></div><MoreHorizontal size={20} /></button>
      </div>
    </aside>
  </>;
}

function buildSearchResults(query, incidentRecords = []) {
  const term = query.trim().toLowerCase();
  if (!term) return [];
  const matches = [];
  incidentRecords.forEach((item) => {
    if (`${item.id} ${item.title} ${item.description} ${item.severity} ${item.status}`.toLowerCase().includes(term)) matches.push({ title: item.id, detail: item.title, type: 'Incident', to: '/incidents' });
  });
  return matches.slice(0, 6);
}

function Topbar({ title, onMenu, onAction, onNavigate, notificationsRead }) {
  const [query, setQuery] = useState('');
  const [searchOpen, setSearchOpen] = useState(false);
  const [incidentSearchRows, setIncidentSearchRows] = useState(null);
  const inputRef = useRef(null);
  const searchRef = useRef(null);
  const results = buildSearchResults(query, incidentSearchRows || []);
  useEffect(() => {
    const onKeyDown = (event) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        inputRef.current?.focus();
        setSearchOpen(true);
      }
      if (event.key === 'Escape') setSearchOpen(false);
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, []);
  useEffect(() => {
    const onPointerDown = (event) => !searchRef.current?.contains(event.target) && setSearchOpen(false);
    document.addEventListener('pointerdown', onPointerDown);
    return () => document.removeEventListener('pointerdown', onPointerDown);
  }, []);
  useEffect(() => {
    if (!searchOpen || incidentSearchRows !== null) return undefined;
    let active = true;
    dashboardApi.getIncidents().then((records) => active && setIncidentSearchRows(records)).catch(() => active && setIncidentSearchRows([]));
    return () => { active = false; };
  }, [searchOpen, incidentSearchRows]);
  return <header className="topbar">
    <button className="mobile-menu icon-button" onClick={onMenu} aria-label="Open menu"><Menu size={21} /></button>
    <div className="breadcrumb"><span>Security operations</span><ChevronRight size={14} /><strong>{title}</strong></div>
    <div className="topbar-actions">
      <div ref={searchRef} className={`search-wrap ${searchOpen ? 'search-open' : ''}`}>
        <div className="search-box" onClick={() => { if (document.activeElement !== inputRef.current) { setSearchOpen(true); requestAnimationFrame(() => inputRef.current?.focus()); } }}><Search size={16} /><input ref={inputRef} value={query} onChange={(event) => setQuery(event.target.value)} onFocus={() => setSearchOpen(true)} placeholder="Search anything..." aria-label="Search" /><kbd><Command size={11} /> K</kbd></div>
        {searchOpen && <div className="search-results">{query.trim() ? incidentSearchRows === null ? <div className="search-empty">Loading incident records...</div> : results.length ? results.map((result) => <button key={`${result.type}-${result.title}`} onClick={() => { onNavigate(result.to); setQuery(''); setSearchOpen(false); }}><span className="search-result-icon"><Search size={13} /></span><span><strong>{result.title}</strong><small>{result.detail}</small></span><em>{result.type}</em></button>) : <div className="search-empty">No matching records.</div> : <div className="search-empty">Search incident records.</div>}</div>}
      </div>
      <button className="icon-button notification-button" aria-label="Notifications" onClick={() => onAction('notifications')}><Bell size={18} />{!notificationsRead && <i />}</button>
      <div className="topbar-divider" />
      <button className="date-select" onClick={() => onAction('live')}><span className="live-dot" />Live monitoring<ChevronDown size={14} /></button>
    </div>
  </header>;
}

function PageHeading({ eyebrow, title, subtitle, action }) {
  return <div className="page-heading"><div><div className="eyebrow">{eyebrow}</div><h1>{title}</h1><p>{subtitle}</p></div>{action}</div>;
}

function Button({ children, variant = 'secondary', ...props }) { return <button className={`button button-${variant}`} {...props}>{children}</button>; }
function Panel({ title, subtitle, action, children, className = '' }) {
  return <section className={`panel ${className}`}><div className="panel-heading"><div><h2>{title}</h2>{subtitle && <p>{subtitle}</p>}</div>{action}</div>{children}</section>;
}
function LoadingState() { return <div className="loading-state"><span className="spinner" />Loading security data...</div>; }
function ErrorState({ onRetry }) { return <div className="empty-state"><AlertTriangle size={21} /><strong>Couldn’t load this data</strong><span>Check the Java service and try again.</span>{onRetry && <button className="button" onClick={onRetry}><RefreshCw size={14} />Retry request</button>}</div>; }
function EmptyState({ title = 'Nothing to show', description = 'There are no records to display right now.' }) { return <div className="empty-state"><ShieldCheck size={22} /><strong>{title}</strong><span>{description}</span></div>; }

function OverviewMetric({ label, value, icon: Icon, index }) {
  return <article className={`metric-card metric-${index}`}><div className="metric-top"><span>{label}</span><span className="metric-icon"><Icon size={17} /></span></div><div className="metric-value">{value}</div><div className="metric-change"><span>From Java API records</span></div></article>;
}

function ActivityFeed({ items }) {
  return <div className="activity-feed">{items.map((item, index) => <div className="activity-item" key={`${item.title}-${index}`}>
    <div className={`activity-icon tone-${item.tone}`}>{item.icon === 'check' ? <Check size={16} /> : item.icon === 'nodes' ? <GitBranch size={16} /> : item.icon === 'device' ? <Shield size={15} /> : item.icon === 'activity' ? <Activity size={15} /> : item.icon === 'alert' ? <AlertTriangle size={15} /> : <ArrowUpRight size={16} />}</div>
    <div className="activity-copy"><strong>{item.title}</strong><span>{item.detail}</span></div><time>{item.time}</time>
  </div>)}</div>;
}

function ChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return <div className="chart-tooltip"><span>{label}</span>{payload.map((item) => <div key={item.dataKey}><i style={{ background: item.color }} />{item.name}<b>{item.value}</b></div>)}</div>;
}

function BackendOverviewPage({ onAction }) {
  const { data, loading, error, refresh } = useAsyncData(dashboardApi.getOverviewData);
  const incidents = data?.incidents || [];
  const events = data?.events || [];
  const gaps = data?.gaps || [];
  const highIncidents = incidents.filter((incident) => incident.severity === 'HIGH').length;
  const recoveredGaps = gaps.filter((gap) => gap.status === 'RECOVERED').length;
  const missingGaps = gaps.length - recoveredGaps;
  const gapStatusCounts = gaps.reduce((counts, gap) => ({ ...counts, [gap.status]: (counts[gap.status] || 0) + 1 }), { DETECTED: 0, UNRESOLVED: 0, RECOVERED: 0 });
  const severityColors = { HIGH: '#f27179', MEDIUM: '#efb65d', LOW: '#40cdb2', UNKNOWN: '#78899b' };
  const severityCounts = incidents.reduce((counts, incident) => {
    const level = ['HIGH', 'MEDIUM', 'LOW'].includes(incident.severity) ? incident.severity : 'UNKNOWN';
    return { ...counts, [level]: (counts[level] || 0) + 1 };
  }, {});
  const severity = Object.entries(severityCounts).map(([name, value]) => ({ name, value, color: severityColors[name] }));
  const buckets = new Map();
  [...incidents.map((record) => ({ kind: 'incidents', timestamp: record.timestamp })), ...events.map((record) => ({ kind: 'events', timestamp: record.timestamp }))].forEach(({ kind, timestamp }) => {
    const parsed = Date.parse(timestamp);
    if (Number.isNaN(parsed)) return;
    const date = new Date(parsed).toISOString().slice(0, 10);
    const bucket = buckets.get(date) || { date, time: new Date(`${date}T00:00:00.000Z`).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }), incidents: 0, events: 0 };
    bucket[kind] += 1;
    buckets.set(date, bucket);
  });
  const chartData = [...buckets.values()].sort((left, right) => left.date.localeCompare(right.date));
  const activity = [
    ...incidents.map((incident) => ({ key: `incident-${incident.backendId || incident.id}`, timestamp: incident.timestamp, title: `${incident.id} · ${incident.title}`, detail: `${incident.severity} severity · ${incident.status}`, tone: incident.severity === 'HIGH' ? 'red' : 'amber', icon: 'alert' })),
    ...events.map((event) => ({ key: `event-${event.id}`, timestamp: event.timestamp, title: `Security event · ${event.id}`, detail: `${event.source} · sequence ${event.sequence} · ${event.details}`, tone: 'blue', icon: 'activity' })),
  ].sort((left, right) => {
    const leftTime = Date.parse(left.timestamp);
    const rightTime = Date.parse(right.timestamp);
    return (Number.isNaN(rightTime) ? 0 : rightTime) - (Number.isNaN(leftTime) ? 0 : leftTime);
  }).slice(0, 8).map((item) => ({ ...item, time: item.timestamp && item.timestamp !== '—' ? formatTimestamp(item.timestamp) : 'Timestamp unavailable' }));

  return <>
    <PageHeading eyebrow="JAVA BACKEND DATA" title="Security overview" subtitle="Incident and event counts from the connected Java APIs." action={<Button variant="primary" onClick={() => onAction('report')}><Sparkles size={15} />Generate report</Button>} />
    {loading ? <LoadingState /> : error ? <ErrorState onRetry={refresh} /> : <>
      <div className="metric-grid">
        <OverviewMetric label="Total incidents" value={incidents.length} icon={ShieldAlert} index={0} />
        <OverviewMetric label="High-risk incidents" value={highIncidents} icon={AlertTriangle} index={1} />
        <OverviewMetric label="Missing event gaps" value={missingGaps} icon={FileWarning} index={2} />
        <OverviewMetric label="Recovered event gaps" value={recoveredGaps} icon={Check} index={3} />
      </div>
      <div className="overview-grid">
        <Panel className="activity-chart-panel" title="Incident and event activity" subtitle="Daily counts grouped from timestamps returned by Java">
          <div className="chart-legend"><span><i className="legend-incidents" />Incidents</span><span><i className="legend-blocked" />Events</span></div>
          {chartData.length >= 2 ? <div className="activity-chart"><ResponsiveContainer width="100%" height="100%"><AreaChart data={chartData} margin={{ top: 7, right: 5, left: -22, bottom: 0 }}>
            <defs><linearGradient id="incidentFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#37cbb0" stopOpacity={0.19} /><stop offset="95%" stopColor="#37cbb0" stopOpacity={0} /></linearGradient><linearGradient id="eventFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#7084ff" stopOpacity={0.12} /><stop offset="95%" stopColor="#7084ff" stopOpacity={0} /></linearGradient></defs>
            <CartesianGrid stroke="#1b2b3a" strokeDasharray="3 5" vertical={false} /><XAxis dataKey="time" axisLine={false} tickLine={false} tick={{ fill: '#718398', fontSize: 11 }} dy={10} interval="preserveStartEnd" /><YAxis axisLine={false} tickLine={false} tick={{ fill: '#718398', fontSize: 11 }} allowDecimals={false} />
            <Tooltip content={<ChartTooltip />} cursor={{ stroke: '#52667a', strokeDasharray: '3 4' }} /><Area type="monotone" dataKey="incidents" name="Incidents" stroke="#37cbb0" strokeWidth={2} fill="url(#incidentFill)" isAnimationActive={false} activeDot={{ r: 4, fill: '#37cbb0', stroke: '#0d1722', strokeWidth: 2 }} /><Area type="monotone" dataKey="events" name="Events" stroke="#7889ff" strokeWidth={2} fill="url(#eventFill)" isAnimationActive={false} activeDot={{ r: 4, fill: '#7889ff', stroke: '#0d1722', strokeWidth: 2 }} />
          </AreaChart></ResponsiveContainer></div> : <div className="activity-chart"><EmptyState title="Activity chart unavailable" description="At least two distinct dates with valid incident or event timestamps are needed to show a trend." /></div>}
        </Panel>
        <Panel title="Incident severity" subtitle={`${incidents.length} incidents returned by Java`}>
          {severity.length ? <div className="severity-body"><div className="severity-chart"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={severity} dataKey="value" nameKey="name" innerRadius="69%" outerRadius="91%" paddingAngle={4} stroke="none" startAngle={90} endAngle={-270} isAnimationActive={false}>{severity.map((entry) => <Cell key={entry.name} fill={entry.color} />)}</Pie><Tooltip content={<ChartTooltip />} /></PieChart></ResponsiveContainer><div className="severity-total"><strong>{incidents.length}</strong><span>incidents</span></div></div><div className="severity-legend">{severity.map((item) => <div key={item.name}><span><i style={{ background: item.color }} />{item.name}</span><strong>{item.value}</strong></div>)}</div></div> : <EmptyState title="No incident severity data" description="The Java incidents API returned no incident records." />}
        </Panel>
        <Panel className="recent-activity-panel" title="Recent security activity" subtitle="Latest incidents and events returned by Java" action={<NavLink className="text-link" to="/incidents">View incidents<ChevronRight size={14} /></NavLink>}>{activity.length ? <ActivityFeed items={activity} /> : <EmptyState title="No recent activity" description="The incidents and events APIs returned no records." />}</Panel>
        <Panel className="posture-panel" title="Event gap status" subtitle="Counts from returned event gap records"><div className="posture-content"><div className="posture-items"><div><span><i className="posture-dot amber" />Detected</span><strong>{gapStatusCounts.DETECTED}</strong></div><div><span><i className="posture-dot blue" />Unresolved</span><strong>{gapStatusCounts.UNRESOLVED}</strong></div><div><span><i className="posture-dot green" />Recovered</span><strong>{gapStatusCounts.RECOVERED}</strong></div></div></div></Panel>
      </div>
    </>}
  </>;
}

function DataTable({ columns, rows, onRowClick, emptyTitle, emptyDescription }) {
  if (!rows.length) return <EmptyState title={emptyTitle} description={emptyDescription} />;
  return <div className="table-scroll"><table><thead><tr>{columns.map((column) => <th key={column.key}>{column.label}</th>)}</tr></thead><tbody>{rows.map((row) => <tr key={row.id || row.transactionId || row.sequence || row.accountId} onClick={() => onRowClick?.(row)} className={onRowClick ? 'clickable-row' : ''}>{columns.map((column) => <td key={column.key}>{column.render ? column.render(row[column.key], row) : row[column.key]}</td>)}</tr>)}</tbody></table></div>;
}

function formatTimestamp(value) {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? value : new Date(parsed).toLocaleString();
}

function IncidentDetails({ incident, detailState, onRetry, onClose, onStatusUpdate, statusUpdateState }) {
  const [nextStatus, setNextStatus] = useState('OPEN');
  const details = detailState.data?.incident || incident || {};
  const timeline = detailState.data?.timeline || [];
  const currentStatus = String(details.status || '').toUpperCase();
  useEffect(() => { setNextStatus(currentStatus); }, [details.backendId, currentStatus]);
  if (!incident) return null;
  const timelineColumns = [
    { key: 'recordType', label: 'Record type' },
    { key: 'recordId', label: 'Record ID', render: (value) => <strong className="mono table-id">{value}</strong> },
    { key: 'timestamp', label: 'Timestamp', render: (value) => <span className="muted-cell">{formatTimestamp(value)}</span> },
    { key: 'accounts', label: 'Account IDs', render: (_, row) => <span className="timeline-accounts">{row.accountId}{row.relatedAccountId && row.relatedAccountId !== '—' ? ` → ${row.relatedAccountId}` : ''}</span> },
    { key: 'eventType', label: 'Event type' },
    { key: 'amount', label: 'Amount', render: (_, row) => row.amount === null ? '—' : `${row.currency ? `${row.currency} ` : ''}${row.amount.toLocaleString()}` },
    { key: 'riskLevel', label: 'Risk', render: (value) => value ? <RiskBadge level={value.toUpperCase()} /> : '—' },
    { key: 'status', label: 'Status', render: (value) => value ? <StatusBadge status={value} /> : '—' },
  ];
  return <div className="modal-backdrop" onMouseDown={(event) => event.target === event.currentTarget && onClose()}><section className="detail-modal incident-detail-modal" role="dialog" aria-modal="true" aria-labelledby="incident-title">
    <div className="detail-modal-top"><span className="eyebrow">INCIDENT DETAILS</span><button className="icon-button" onClick={onClose} aria-label="Close details"><X size={18} /></button></div>
    <div className="detail-title-row"><h2 id="incident-title">{details.id}</h2><RiskBadge level={details.severity} /><StatusBadge status={details.status} /></div>
    <h3 className="incident-detail-heading">{details.title}</h3>
    <p className="detail-description">{details.description}</p>
    <div className="detail-grid"><div><span>Detected</span><strong>{formatTimestamp(details.timestamp)}</strong></div><div><span>Last detected</span><strong>{formatTimestamp(details.lastDetectedAt)}</strong></div></div>
    <div className="incident-status-editor">
      <label htmlFor="incident-status">Update status</label>
      <div className="incident-status-controls">
        <select id="incident-status" value={nextStatus} onChange={(event) => setNextStatus(event.target.value)} disabled={statusUpdateState.loading || detailState.loading}>
          {['OPEN', 'INVESTIGATING', 'RESOLVED'].map((status) => <option key={status} value={status}>{status}</option>)}
        </select>
        <Button variant="primary" onClick={() => onStatusUpdate(nextStatus)} disabled={statusUpdateState.loading || detailState.loading || nextStatus === currentStatus}>
          {statusUpdateState.loading ? 'Updating…' : 'Update status'}
        </Button>
      </div>
      {statusUpdateState.loading && <p className="status-update-feedback" role="status">Saving status to the incident service…</p>}
      {statusUpdateState.success && <p className="status-update-feedback status-update-success" role="status">{statusUpdateState.success}</p>}
      {statusUpdateState.error && <p className="status-update-feedback status-update-error" role="alert">{statusUpdateState.error}</p>}
    </div>
    {detailState.loading ? <LoadingState /> : detailState.error ? <ErrorState onRetry={onRetry} /> : <>
      <div className="action-section-label">INVESTIGATION RECOMMENDATIONS</div>
      {details.recommendations.length ? <ul className="recommendation-list">{details.recommendations.map((recommendation, index) => <li key={`${index}-${recommendation}`}><Check size={14} />{recommendation}</li>)}</ul> : <EmptyState title="No recommendations provided" description="The incident API returned no investigation recommendations." />}
      <div className="action-section-label timeline-section-title">CHRONOLOGICAL TIMELINE · {timeline.length}</div>
      {timeline.length ? <div className="table-scroll timeline-scroll"><table><thead><tr>{timelineColumns.map((column) => <th key={column.key}>{column.label}</th>)}</tr></thead><tbody>{timeline.map((entry) => <tr key={entry.id}>{timelineColumns.map((column) => <td key={column.key}>{column.render ? column.render(entry[column.key], entry) : entry[column.key] || '—'}</td>)}</tr>)}</tbody></table></div> : <EmptyState title="No timeline entries" description="The incident timeline API returned no records." />}
    </>}
    <div className="detail-footer"><Button onClick={onClose}>Close details</Button></div>
  </section></div>;
}

function IncidentsPage({ preferences }) {
  const { data, loading, error, refresh } = useAsyncData(dashboardApi.getIncidents);
  const [selected, setSelected] = useState(null);
  const [detailState, setDetailState] = useState({ data: null, loading: false, error: null });
  const [detailRetry, setDetailRetry] = useState(0);
  const [statusUpdateState, setStatusUpdateState] = useState({ loading: false, success: '', error: '' });
  const [filter, setFilter] = useState('All incidents');
  const [statusFilters, setStatusFilters] = useState([]);
  useEffect(() => {
    if (!selected?.backendId) return undefined;
    let active = true;
    setDetailState({ data: null, loading: true, error: null });
    Promise.all([dashboardApi.getIncidentDetails(selected.backendId), dashboardApi.getIncidentTimeline(selected.backendId)])
      .then(([incident, timeline]) => active && setDetailState({ data: { incident, timeline }, loading: false, error: null }))
      .catch((error) => active && setDetailState({ data: null, loading: false, error }));
    return () => { active = false; };
  }, [selected?.backendId, detailRetry]);
  const allRows = data || [];
  async function handleStatusUpdate(status) {
    if (!selected?.backendId) return;
    setStatusUpdateState({ loading: true, success: '', error: '' });
    try {
      const result = await dashboardApi.updateIncidentStatus(selected.backendId, status);
      setDetailState((current) => current.data ? {
        ...current,
        data: { ...current.data, incident: { ...current.data.incident, status: result.status } },
      } : current);
      setStatusUpdateState({ loading: false, success: `Incident status updated to ${result.status}.`, error: '' });
      refresh();
      setDetailRetry((current) => current + 1);
    } catch (updateError) {
      const httpStatus = updateError?.response?.status;
      const message = httpStatus === 400
        ? 'The server rejected this status. Choose OPEN, INVESTIGATING, or RESOLVED.'
        : httpStatus === 404
          ? 'This incident was not found. Refresh the incident list and select it again.'
          : updateError?.response
            ? `The incident service could not update this status (HTTP ${httpStatus}). Try again.`
            : updateError?.message || 'Could not update incident status. Check the connection and try again.';
      setStatusUpdateState({ loading: false, success: '', error: message });
    }
  }
  const rows = allRows.filter((row) => (preferences.includeResolved || row.status.toUpperCase() !== 'RESOLVED')
    && (filter === 'All incidents' || row.severity === filter.toUpperCase())
    && (!statusFilters.length || statusFilters.some((status) => status.toUpperCase() === row.status.toUpperCase())));
  const columns = [
    { key: 'id', label: 'Incident ID', render: (value) => <strong className="mono table-id">{value}</strong> },
    { key: 'title', label: 'Title', render: (value) => <strong className="incident-title-cell">{value}</strong> },
    { key: 'description', label: 'Description', render: (value) => <span className="incident-description-cell">{value}</span> },
    { key: 'severity', label: 'Severity', render: (value) => <RiskBadge level={value} /> },
    { key: 'status', label: 'Status', render: (value) => <StatusBadge status={value} /> },
    { key: 'timestamp', label: 'Detected at', render: (value) => <span className="muted-cell">{formatTimestamp(value)}</span> },
  ];
  return <><PageHeading eyebrow="THREAT RESPONSE" title="Incident monitoring" subtitle="Investigate, prioritize, and resolve security incidents." action={<Button variant="primary" disabled title="Incident creation is not exposed by the available Java APIs."><FileWarning size={15} />Create incident</Button>} /><div className="page-toolbar"><div className="filter-tabs">{['All incidents', 'High', 'Medium', 'Low'].map((item) => <button key={item} className={filter === item ? 'filter-active' : ''} onClick={() => setFilter(item)}>{item}{item === 'All incidents' && data && <span>{allRows.length}</span>}</button>)}</div><ActionMenu buttonClass="button" trigger={<><Search size={15} />Filter{statusFilters.length > 0 && <span className="filter-count">{statusFilters.length}</span>}</>}>
    {() => <div className="filter-menu"><strong>FILTER BY STATUS</strong>{['Open', 'Investigating', 'Resolved'].map((status) => <label key={status}><input type="checkbox" checked={statusFilters.some((item) => item.toUpperCase() === status.toUpperCase())} onChange={() => setStatusFilters((current) => current.some((item) => item.toUpperCase() === status.toUpperCase()) ? current.filter((item) => item.toUpperCase() !== status.toUpperCase()) : [...current, status])} />{status}</label>)}<button className="text-link" onClick={() => { setStatusFilters([]); setFilter('All incidents'); }}>Clear all filters</button></div>}
    </ActionMenu></div><Panel className="table-panel" title="Security incidents" subtitle={`${rows.length} incidents in the selected view`}>
    {loading ? <LoadingState /> : error ? <ErrorState onRetry={refresh} /> : <DataTable columns={columns} rows={rows} onRowClick={(incident) => { setStatusUpdateState({ loading: false, success: '', error: '' }); setDetailState({ data: null, loading: true, error: null }); setSelected(incident); }} emptyTitle="No incidents returned" emptyDescription="The Java incidents API returned no incidents matching this filter." />}</Panel><IncidentDetails incident={selected} detailState={detailState} statusUpdateState={statusUpdateState} onStatusUpdate={handleStatusUpdate} onRetry={() => setDetailRetry((current) => current + 1)} onClose={() => { setSelected(null); setDetailState({ data: null, loading: false, error: null }); setStatusUpdateState({ loading: false, success: '', error: '' }); }} /></>;
}

function downloadCsv(filename, headers, records) {
  const escapeCell = (value) => `"${String(value ?? '').replaceAll('"', '""')}"`;
  const csv = [headers.map(escapeCell).join(','), ...records.map((record) => headers.map((key) => escapeCell(record[key])).join(','))].join('\r\n');
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function EventsPage({ onAction }) {
  const { data, loading, error, refresh } = useAsyncData(dashboardApi.getMissingEvents);
  const events = data?.events || [];
  const gaps = data?.gaps || [];
  const counts = gaps.reduce((all, item) => ({ ...all, [item.status]: (all[item.status] || 0) + 1 }), {});
  const eventColumns = [
    { key: 'id', label: 'Event ID', render: (value) => <strong className="mono table-id">{value}</strong> },
    { key: 'source', label: 'Source ID', render: (value) => <strong className="mono table-id">{value}</strong> },
    { key: 'sequence', label: 'Sequence number', render: (value) => <span className="mono sequence-pill">{value}</span> },
    { key: 'details', label: 'Event details', render: (value) => <span className="event-detail"><Activity size={15} />{value}</span> },
    { key: 'timestamp', label: 'Timestamp', render: (value) => <span className="muted-cell">{value}</span> },
  ];
  const gapColumns = [
    { key: 'source', label: 'Source ID', render: (value) => <strong className="mono table-id">{value}</strong> },
    { key: 'sequence', label: 'Sequence number', render: (value) => <span className="mono sequence-pill">{value}</span> },
    { key: 'missing', label: 'Missing event details', render: (value) => <span className="event-detail"><FileWarning size={15} />{value}</span> },
    { key: 'detected', label: 'Detected at', render: (value) => <span className="muted-cell">{value}</span> },
    { key: 'status', label: 'Status', render: (value) => <StatusBadge status={value} /> },
  ];
  return <>
    <PageHeading eyebrow="EVENT INTEGRITY" title="Event completeness" subtitle="Track sequence gaps and verify event recovery across sources." action={<div className="page-actions"><Button onClick={() => onAction('history', { events, gaps })}><Clock3 size={15} />View records</Button><Button onClick={refresh} disabled={loading}><RefreshCw size={14} className={loading ? 'refresh-spinning' : ''} />{loading ? 'Refreshing' : 'Refresh'}</Button></div>} />
    <div className="mini-stat-grid">
      <div className="mini-stat"><span className="mini-stat-icon tone-amber"><FileWarning size={17} /></span><div><span>Event gaps</span><strong>{loading ? '—' : gaps.length}</strong></div></div>
      <div className="mini-stat"><span className="mini-stat-icon tone-red"><AlertTriangle size={17} /></span><div><span>Unresolved</span><strong>{loading ? '—' : counts.UNRESOLVED || 0}</strong></div></div>
      <div className="mini-stat"><span className="mini-stat-icon tone-green"><Check size={17} /></span><div><span>Recovered</span><strong>{loading ? '—' : counts.RECOVERED || 0}</strong></div></div>
    </div>
    <Panel className="table-panel" title="Security events" subtitle="Event details returned by the Java events API">
      {loading ? <LoadingState /> : error ? <ErrorState onRetry={refresh} /> : <DataTable columns={eventColumns} rows={events} emptyTitle="No security events returned" emptyDescription="The Java events API returned an empty event list." />}
    </Panel>
    <Panel className="table-panel" title="Event gaps" subtitle="Gap details and current recovery status returned by the Java API" action={<ActionMenu buttonClass="button" trigger={<><MoreHorizontal size={17} />More actions</>}>
      {(closeMenu) => <><MenuOption icon={Download} onClick={() => { downloadCsv('event-gaps.csv', ['source', 'sequence', 'missing', 'detected', 'status'], gaps); closeMenu(); }}>Export gaps</MenuOption><MenuOption icon={Download} onClick={() => { downloadCsv('security-events.csv', ['id', 'source', 'sequence', 'details', 'timestamp'], events); closeMenu(); }}>Export security events</MenuOption></>}
    </ActionMenu>}>
      {loading ? <LoadingState /> : error ? <ErrorState onRetry={refresh} /> : <DataTable columns={gapColumns} rows={gaps} emptyTitle="No event gaps returned" emptyDescription="The Java gaps API returned an empty gap list." />}
    </Panel>
  </>;
}

function ScoreBar({ score }) { return <div className="score-cell"><div className="score-track"><i style={{ width: `${score * 100}%` }} /></div><strong>{score.toFixed(2)}</strong></div>; }
function Money({ amount }) { return <>₹{amount.toLocaleString('en-IN')}</>; }
function FraudAnalysisPage() {
  const requestLock = useRef(false);
  const [transaction, setTransaction] = useState({
    transactionId: 'TXN_TEST_001', accountId: 'ACC001', amount: '75000.00',
    timestamp: '2026-12-28T13:14:39.924Z', deviceId: 'DEV_UNKNOWN_01',
    destinationAccountId: 'ACC002', location: 'Chennai', transactionFrequency1h: '8',
  });
  const [requestState, setRequestState] = useState({ loading: false, result: null, success: false, error: '' });
  const updateField = (event) => setTransaction((current) => ({ ...current, [event.target.name]: event.target.value }));
  async function submitAnalysis(event) {
    event.preventDefault();
    if (requestLock.current) return;
    requestLock.current = true;
    setRequestState({ loading: true, result: null, success: false, error: '' });
    try {
      const result = await dashboardApi.analyzeTransaction({
        ...transaction,
        amount: Number(transaction.amount),
        transactionFrequency1h: Number(transaction.transactionFrequency1h),
      });
      setRequestState({ loading: false, result, success: true, error: '' });
      requestLock.current = false;
    } catch (analysisError) {
      const apiError = analysisError?.response?.data?.error;
      const apiMessage = typeof apiError === 'string' ? apiError : apiError?.message;
      const message = apiMessage || analysisError?.response?.data?.message || analysisError?.message || 'The Java service could not analyze this transaction.';
      setRequestState({ loading: false, result: null, success: false, error: String(message) });
      requestLock.current = false;
    }
  }
  const result = requestState.result;
  const fields = [
    ['transactionId', 'Transaction ID', 'text'], ['accountId', 'Account ID', 'text'], ['amount', 'Amount', 'number'],
    ['timestamp', 'Timestamp (ISO 8601)', 'text'], ['deviceId', 'Device ID', 'text'], ['destinationAccountId', 'Destination account ID', 'text'],
    ['location', 'Location', 'text'], ['transactionFrequency1h', 'Transactions in last hour', 'number'],
  ];
  return <>
    <PageHeading eyebrow="TRANSACTION INTELLIGENCE" title="Fraud detection" subtitle="Submit an existing transaction for Java-backed anomaly analysis." />
    <Panel className="fraud-analysis-panel" title="Analyze a transaction" subtitle="Results are shown only after the Java API returns an analysis.">
      <p className="fraud-existing-note"><AlertTriangle size={15} />The transaction must already exist in MySQL. Enter details that match that transaction exactly or the API may reject the request.</p>
      <form className="fraud-analysis-form" onSubmit={submitAnalysis}>
        {fields.map(([name, label, type]) => <label key={name}><span>{label}</span><input name={name} type={type} value={transaction[name]} onChange={updateField} required min={type === 'number' ? '0' : undefined} step={name === 'amount' ? '0.01' : name === 'transactionFrequency1h' ? '1' : undefined} /></label>)}
        <div className="fraud-submit-row"><Button variant="primary" type="submit" disabled={requestState.loading}>{requestState.loading ? 'Analyzing…' : <><Activity size={15} />Analyze transaction</>}</Button><span>POST /api/v1/transactions/analyze</span></div>
      </form>
    </Panel>
    {requestState.error && <div className="fraud-api-error" role="alert"><AlertTriangle size={16} /><div><strong>Analysis request failed</strong><span>{requestState.error}</span></div></div>}
    {result && <Panel className="fraud-result-panel" title="Analysis response" subtitle="Values below are returned by the Java API.">
      {requestState.success && <div className="fraud-api-success" role="status"><Check size={14} />Analysis completed successfully.</div>}
      <div className="fraud-result-grid"><div><span>Transaction ID</span><strong className="mono">{result.transactionId}</strong></div><div><span>Anomaly score</span><strong>{result.anomalyScore}</strong><ScoreBar score={result.anomalyScore} /></div><div><span>Risk level</span><RiskBadge level={result.riskLevel} /></div></div>
      <div className="action-section-label">AI REASONS</div>
      {result.reasons.length ? <ul className="fraud-result-reasons">{result.reasons.map((reason, index) => <li key={`${index}-${reason}`}>{reason}</li>)}</ul> : <EmptyState title="No reasons returned" description="The API completed analysis without returning reason text." />}
    </Panel>}
  </>;
}

function MuleTransferGraph({ transfers, suspiciousAccounts, sourceAccountId }) {
  const nodeWidth = 178;
  const nodeHeight = 76;
  const xGap = 360;
  const yGap = 126;
  const accountIds = [...new Set(transfers.flatMap((transfer) => [transfer.fromAccountId, transfer.toAccountId]).filter(Boolean))];
  const outgoing = new Map(accountIds.map((accountId) => [accountId, []]));
  const incomingCount = new Map(accountIds.map((accountId) => [accountId, 0]));
  const flowTotals = new Map(accountIds.map((accountId) => [accountId, { incoming: 0, outgoing: 0 }]));
  transfers.forEach((transfer) => {
    outgoing.get(transfer.fromAccountId)?.push(transfer.toAccountId);
    incomingCount.set(transfer.toAccountId, (incomingCount.get(transfer.toAccountId) || 0) + 1);
    const amount = Number(transfer.amount);
    if (Number.isFinite(amount)) {
      flowTotals.get(transfer.fromAccountId).outgoing += amount;
      flowTotals.get(transfer.toAccountId).incoming += amount;
    }
  });
  const roots = [sourceAccountId, ...accountIds.filter((accountId) => incomingCount.get(accountId) === 0)].filter((accountId) => accountIds.includes(accountId));
  const levels = new Map();
  const queue = [...new Set(roots.length ? roots : accountIds.slice(0, 1))];
  queue.forEach((accountId) => levels.set(accountId, 0));
  for (let cursor = 0; cursor < queue.length; cursor += 1) {
    const from = queue[cursor];
    for (const to of outgoing.get(from) || []) {
      if (!levels.has(to)) {
        levels.set(to, levels.get(from) + 1);
        queue.push(to);
      }
    }
  }
  accountIds.forEach((accountId) => { if (!levels.has(accountId)) levels.set(accountId, 0); });
  const layers = new Map();
  accountIds.forEach((accountId) => {
    const layer = levels.get(accountId);
    layers.set(layer, [...(layers.get(layer) || []), accountId]);
  });
  const positions = new Map();
  [...layers.entries()].forEach(([layer, accounts]) => accounts.forEach((accountId, index) => {
    positions.set(accountId, { x: 38 + layer * xGap, y: 38 + index * yGap });
  }));
  const maxLayer = Math.max(...layers.keys(), 0);
  const maxRows = Math.max(...[...layers.values()].map((layer) => layer.length), 1);
  const width = Math.max(460, 76 + maxLayer * xGap + nodeWidth);
  const height = Math.max(160, 76 + (maxRows - 1) * yGap + nodeHeight);
  const riskByAccount = new Map(suspiciousAccounts.map((account) => [account.accountId, account.riskLevel]));
  const edgeCounts = new Map();
  const edges = transfers.map((transfer, index) => {
    const from = positions.get(transfer.fromAccountId);
    const to = positions.get(transfer.toAccountId);
    const pair = `${transfer.fromAccountId}\u0000${transfer.toAccountId}`;
    const lane = edgeCounts.get(pair) || 0;
    edgeCounts.set(pair, lane + 1);
    const sameOrBackward = to.x <= from.x;
    const startX = sameOrBackward ? from.x + nodeWidth / 2 : from.x + nodeWidth;
    const endX = sameOrBackward ? to.x + nodeWidth / 2 : to.x;
    const startY = sameOrBackward ? from.y : from.y + nodeHeight / 2;
    const endY = sameOrBackward ? to.y : to.y + nodeHeight / 2;
    const bend = lane * 17;
    const controlX = sameOrBackward ? Math.max(startX, endX) + 54 + bend : (startX + endX) / 2 + bend;
    const routeY = Math.min(startY, endY) - 30 - bend;
    const path = sameOrBackward
      ? `M ${startX} ${startY} C ${startX} ${routeY}, ${endX} ${routeY}, ${endX} ${endY}`
      : `M ${startX} ${startY} C ${controlX} ${startY}, ${controlX} ${endY}, ${endX} ${endY}`;
    const labelX = sameOrBackward ? (startX + endX) / 2 : (startX + endX + controlX * 2) / 4;
    const labelY = sameOrBackward ? routeY + 16 : (startY + endY) / 2 - 9;
    return { ...transfer, index, path, labelX, labelY };
  });
  return <div className="mule-svg-wrap" role="img" aria-label={`Directed transfer graph with ${accountIds.length} accounts and ${transfers.length} transfers`}>
    <svg className="mule-svg-graph" width={width} height={height} viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="xMinYMin meet">
      <defs><marker id="mule-arrowhead" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto" markerUnits="strokeWidth"><path d="M0,0 L8,4 L0,8 z" className="mule-edge-arrowhead" /></marker></defs>
      {edges.map((edge) => <g key={`${edge.transactionId}-${edge.index}`} className="mule-svg-edge">
        <path d={edge.path} markerEnd="url(#mule-arrowhead)" />
        <rect x={edge.labelX - 73} y={edge.labelY - 22} width="146" height="43" rx="5" />
        <text className="mule-svg-transaction" x={edge.labelX} y={edge.labelY - 9} textAnchor="middle">{edge.transactionId}</text>
        <text className="mule-svg-amount" x={edge.labelX} y={edge.labelY + 3} textAnchor="middle">{Number(edge.amount).toLocaleString('en-IN')}</text>
        <text className="mule-svg-time" x={edge.labelX} y={edge.labelY + 16} textAnchor="middle">{edge.timestamp}</text>
      </g>)}
      {accountIds.map((accountId) => {
        const point = positions.get(accountId);
        const riskLevel = riskByAccount.get(accountId);
        const isAnalysisStart = accountId === sourceAccountId;
        const totals = flowTotals.get(accountId);
        const totalText = (amount) => amount.toLocaleString('en-IN', { maximumFractionDigits: 2 });
        const nodeClass = `mule-svg-node${riskLevel ? ' mule-svg-node-suspicious' : ''}${isAnalysisStart ? ' mule-svg-node-analysis-start' : ''}`;
        return <g key={accountId} className={nodeClass} transform={`translate(${point.x}, ${point.y})`}>
          <rect width={nodeWidth} height={nodeHeight} rx="9" />
          <text className="mule-svg-account" x={nodeWidth / 2} y="23" textAnchor="middle">{accountId}</text>
          <text className="mule-svg-risk" x={nodeWidth / 2} y="40" textAnchor="middle">{riskLevel ? `${riskLevel} RISK${isAnalysisStart ? ' · START' : ''}` : isAnalysisStart ? 'ANALYSIS START' : 'ACCOUNT'}</text>
          <text className="mule-svg-totals" x={nodeWidth / 2} y="61" textAnchor="middle">IN {totalText(totals.incoming)} · OUT {totalText(totals.outgoing)}</text>
        </g>;
      })}
    </svg>
    <div className="mule-graph-legend"><span><i className="mule-legend-neutral" />Account</span><span><i className="mule-legend-suspicious" />Suspicious account · risk from Java</span><span><i className="mule-legend-start" />Analysis starting account</span><span>Edges show submitted transfers; totals do not trace individual funds.</span></div>
  </div>;
}

function createMuleAnalysisId() {
  const randomId = globalThis.crypto?.randomUUID?.();
  return `MULE_${randomId || `${Date.now()}_${Math.random().toString(36).slice(2, 10)}`}`;
}

function createUniqueMuleAnalysisId(usedIds) {
  let analysisId = createMuleAnalysisId();
  while (usedIds.has(analysisId)) analysisId = createMuleAnalysisId();
  return analysisId;
}

function MuleAnalysisPage() {
  const requestLock = useRef(false);
  const nextTransferKey = useRef(4);
  const submittedAnalysisIds = useRef(new Set());
  const [request, setRequest] = useState({
    analysisId: createMuleAnalysisId(),
    sourceAccountId: 'ACC001',
    transfers: [
      { rowKey: 'transfer-1', transactionId: 'TXN_MULE_001', fromAccountId: 'ACC001', toAccountId: 'ACC002', amount: '20000', timestamp: '2026-12-28T14:00:00Z' },
      { rowKey: 'transfer-2', transactionId: 'TXN_MULE_002', fromAccountId: 'ACC003', toAccountId: 'ACC002', amount: '15000', timestamp: '2026-12-28T14:10:00Z' },
      { rowKey: 'transfer-3', transactionId: 'TXN_MULE_003', fromAccountId: 'ACC002', toAccountId: 'ACC004', amount: '25000', timestamp: '2026-12-28T14:20:00Z' },
    ],
  });
  const [state, setState] = useState({ loading: false, result: null, transfers: [], success: false, error: '' });
  const updateRequest = (event) => setRequest((current) => ({ ...current, [event.target.name]: event.target.value }));
  const updateTransfer = (rowKey, event) => setRequest((current) => ({ ...current, transfers: current.transfers.map((transfer) => transfer.rowKey === rowKey ? { ...transfer, [event.target.name]: event.target.value } : transfer) }));
  const addTransfer = () => setRequest((current) => ({ ...current, transfers: [...current.transfers, { rowKey: `transfer-${nextTransferKey.current++}`, transactionId: '', fromAccountId: '', toAccountId: '', amount: '', timestamp: '' }] }));
  const removeTransfer = (rowKey) => setRequest((current) => ({ ...current, transfers: current.transfers.filter((transfer) => transfer.rowKey !== rowKey) }));
  async function submitAnalysis(event) {
    event.preventDefault();
    if (requestLock.current) return;
    requestLock.current = true;
    setState({ loading: true, result: null, success: false, error: '' });
    let analysisId = request.analysisId.trim();
    if (!analysisId || submittedAnalysisIds.current.has(analysisId)) analysisId = createUniqueMuleAnalysisId(submittedAnalysisIds.current);
    submittedAnalysisIds.current.add(analysisId);
    setRequest((current) => ({ ...current, analysisId }));
    try {
      const submittedTransfers = request.transfers.map(({ transactionId, fromAccountId, toAccountId, amount, timestamp }) => ({
        transactionId, fromAccountId, toAccountId, amount: Number(amount), timestamp,
      }));
      const result = await dashboardApi.analyzeMoneyFlow({
        analysisId,
        sourceAccountId: request.sourceAccountId,
        transfers: submittedTransfers,
      });
      setState({ loading: false, result, transfers: submittedTransfers, sourceAccountId: request.sourceAccountId, success: true, error: '' });
    } catch (analysisError) {
      const apiError = analysisError?.response?.data?.error;
      const apiMessage = typeof apiError === 'string' ? apiError : apiError?.message;
      const message = apiMessage || analysisError?.response?.data?.message || analysisError?.message || 'The Java service could not analyze this money flow.';
      setState({ loading: false, result: null, success: false, error: String(message) });
    } finally {
      setRequest((current) => ({ ...current, analysisId: createUniqueMuleAnalysisId(submittedAnalysisIds.current) }));
      requestLock.current = false;
    }
  }
  const result = state.result;
  const victimIdentification = result?.victimIdentification || { status: 'UNKNOWN', accountId: null, evidence: [], source: null };
  const transferFields = [['transactionId', 'Transaction ID', 'text'], ['fromAccountId', 'From account', 'text'], ['toAccountId', 'To account', 'text'], ['amount', 'Amount', 'number'], ['timestamp', 'Timestamp (ISO 8601)', 'text']];
  return <>
    <PageHeading eyebrow="NETWORK ANALYSIS" title="MuleSignal" subtitle="Submit connected transfers for explainable Java-backed money-flow analysis." />
    <Panel className="mule-analysis-panel" title="Analyze money flow" subtitle="Provide the transfer records to evaluate as one directed account graph.">
      <form className="mule-analysis-form" onSubmit={submitAnalysis}>
        <div className="mule-analysis-fields"><label><span>Analysis ID</span><input name="analysisId" value={request.analysisId} onChange={updateRequest} required /></label><label><span>Source account ID</span><input name="sourceAccountId" value={request.sourceAccountId} onChange={updateRequest} required /></label></div>
        <div className="mule-transfer-heading"><strong>Transfers</strong><Button type="button" onClick={addTransfer}><span aria-hidden="true">+</span>Add transfer</Button></div>
        {request.transfers.map((transfer, index) => <div className="mule-transfer-row" key={transfer.rowKey}>
          <div className="mule-transfer-row-heading"><strong>Transfer {index + 1}</strong><button type="button" className="mule-remove-transfer" onClick={() => removeTransfer(transfer.rowKey)} disabled={request.transfers.length === 1 || state.loading} aria-label={`Remove transfer ${index + 1}`}>Remove</button></div>
          <div className="mule-transfer-fields">{transferFields.map(([name, label, type]) => <label key={name}><span>{label}</span><input name={name} type={type} value={transfer[name]} onChange={(event) => updateTransfer(transfer.rowKey, event)} required min={type === 'number' ? '0.01' : undefined} step={type === 'number' ? '0.01' : undefined} /></label>)}</div>
        </div>)}
        <div className="mule-submit-row"><Button variant="primary" type="submit" disabled={state.loading}>{state.loading ? 'Analyzing money flow…' : <><GitBranch size={15} />Run analysis</>}</Button><span>POST /api/v1/money-flows/analyze</span></div>
      </form>
    </Panel>
    {state.error && <div className="fraud-api-error" role="alert"><AlertTriangle size={16} /><div><strong>Money-flow analysis failed</strong><span>{state.error}</span></div></div>}
    {result && <>
      {state.success && <div className="fraud-api-success mule-analysis-success" role="status"><Check size={14} />Analysis {result.analysisId} completed successfully.</div>}
      <Panel className="mule-evidence-panel" title="Victim identification" subtitle="Victim status requires explicit supporting evidence from the Java response.">
        <div className={`mule-victim-status mule-victim-${victimIdentification.status.toLowerCase()}`}><span>Victim status</span><strong>{victimIdentification.status}</strong></div>
        {victimIdentification.status === 'UNKNOWN' ? <div className="mule-victim-unknown"><strong>Not established from available evidence.</strong><span>No explicit victim identity, supporting evidence, and source were returned by the Java analysis.</span></div> : <div className="mule-victim-confirmed"><strong>Account identified by backend evidence: <span className="mono">{victimIdentification.accountId}</span></strong><div><b>Evidence</b>{victimIdentification.evidence.map((evidence, index) => <span key={`${index}-${evidence}`}>{evidence}</span>)}</div><div><b>Source</b><span>{victimIdentification.source}</span></div></div>}
      </Panel>
      <Panel className="table-panel mule-table" title="Mule account detection" subtitle={`Suspicious accounts and risk findings returned by Java · analysis ${result.analysisId}`}>
        {result.suspiciousAccounts.length ? <DataTable columns={[
          { key: 'accountId', label: 'Account ID', render: (value) => <div className="account-cell"><span className="account-avatar"><GitBranch size={15} /></span><strong className="mono table-id">{value}</strong></div> },
          { key: 'riskLevel', label: 'Risk level', render: (value) => <RiskBadge level={value} /> },
          { key: 'reasons', label: 'Detection reasons', render: (value) => <div className="reason-tags">{value.map((reason, index) => <span key={`${index}-${reason}`}>{reason}</span>)}</div> },
        ]} rows={result.suspiciousAccounts} /> : <EmptyState title="No suspicious accounts returned" description="The Java API found no accounts to flag for the submitted transfers." />}
      </Panel>
      <Panel className="chain-panel" title="Money-flow tracing" subtitle="Recorded direction follows each submitted sender → receiver transaction.">
        <div className="mule-origin-context"><span>Analysis starting account <strong className="mono">{state.sourceAccountId}</strong></span><strong>Stolen-money origin not established</strong></div>
        <MuleTransferGraph transfers={state.transfers} suspiciousAccounts={result.suspiciousAccounts} sourceAccountId={state.sourceAccountId} />
        <div className="mule-transfer-evidence"><strong>Submitted transfer records</strong>{state.transfers.map((transfer, index) => <div key={`${transfer.transactionId}-${index}`}><b className="mono">{transfer.transactionId}</b><span className="mono">{transfer.fromAccountId} → {transfer.toAccountId}</span><span>{Number(transfer.amount).toLocaleString('en-IN')}</span><time>{transfer.timestamp}</time></div>)}</div>
      </Panel>
      <Panel className="mule-evidence-panel" title="Evidence and limitations" subtitle="Submitted transfer fields and Java analysis results are shown as separate evidence sources.">
        <div className="mule-evidence-columns"><div><h3>Available evidence</h3><p>The Java response provides the suspicious account list, risk levels, and detection reasons above. Sender, receiver, transaction ID, amount, and timestamp in the graph come from the transfer rows submitted for this analysis.</p></div><div><h3>Not established from available evidence.</h3><p>Victim identity remains {victimIdentification.status}. The source account is an analysis input, not proof of a victim or stolen-money origin. Transfer direction and account connections do not establish which incoming funds funded an outgoing transfer.</p></div></div>
      </Panel>
    </>}
  </>;
}

export default function App() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [action, setAction] = useState(null);
  const [preferences, setPreferences] = useState(defaultPreferences);
  const [notificationsRead, setNotificationsRead] = useState(false);
  const title = usePageTitle();
  const navigate = useNavigate();
  const openAction = (type, data = null) => setAction({ type, data });
  return <div className={`app-shell ${preferences.compactTables ? 'compact-tables' : ''}`}>
    <Sidebar mobileOpen={mobileOpen} close={() => setMobileOpen(false)} onAction={openAction} />
    <div className="main-shell">
      <Topbar title={title} onMenu={() => setMobileOpen(true)} onAction={openAction} onNavigate={navigate} notificationsRead={notificationsRead} />
      <main className="main-content">
        <Routes>
          <Route path="/" element={<BackendOverviewPage onAction={openAction} />} />
          <Route path="/incidents" element={<IncidentsPage preferences={preferences} />} />
          <Route path="/events" element={<EventsPage onAction={openAction} />} />
          <Route path="/fraud" element={<FraudAnalysisPage />} />
          <Route path="/mule" element={<MuleAnalysisPage />} />
          {import.meta.env.DEV && <Route path="/attack-sequence" element={<MultiStepAttackPage />} />}
          <Route path="*" element={<BackendOverviewPage onAction={openAction} />} />
        </Routes>
        <footer className="page-footer"><span>Sentinel Security Platform <i>•</i> Security dashboard</span><span>Incident and event views use Java API data</span></footer>
      </main>
    </div>
    <ActionLayer action={action} onClose={() => setAction(null)} preferences={preferences} setPreferences={setPreferences} notificationsRead={notificationsRead} markNotificationsRead={() => setNotificationsRead(true)} onNavigate={navigate} onOpenSettings={() => openAction('settings')} />
  </div>;
}
