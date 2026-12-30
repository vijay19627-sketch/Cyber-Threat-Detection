export function RiskBadge({ level }) {
  return <span className={`risk-badge risk-${level.toLowerCase()}`}><i />{level}</span>;
}

export function StatusBadge({ status }) {
  return <span className={`status-badge status-${status.toLowerCase().replaceAll(' ', '-')}`}>{status}</span>;
}
