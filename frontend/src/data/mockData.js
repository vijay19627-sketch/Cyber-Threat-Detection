export const overview = {
  metrics: [
    { label: 'Total incidents', value: '128', change: '+12.8%', trend: 'up', icon: 'shield' },
    { label: 'High-risk incidents', value: '08', change: '3 need review', trend: 'alert', icon: 'warning' },
    { label: 'Suspicious transactions', value: '2,481', change: '+6.4%', trend: 'up', icon: 'activity' },
    { label: 'Missing event alerts', value: '14', change: '4 unresolved', trend: 'alert', icon: 'layers' },
  ],
  activity: [
    { title: 'High-value transfer flagged', detail: 'TXN-90428 · ACC-1029', time: '2 min ago', tone: 'red', icon: 'arrow' },
    { title: 'Mule chain detected', detail: '3 accounts · ₹1.45L movement', time: '8 min ago', tone: 'amber', icon: 'nodes' },
    { title: 'Event sequence recovered', detail: 'SRC-881 · Sequence #2391', time: '14 min ago', tone: 'green', icon: 'check' },
    { title: 'New device sign-in', detail: 'ACC-4902 · Bengaluru, IN', time: '26 min ago', tone: 'blue', icon: 'device' },
    { title: 'Velocity rule triggered', detail: 'ACC-2208 · 9 transfers / 1h', time: '41 min ago', tone: 'amber', icon: 'activity' },
  ],
  timeline: [
    { time: '00:00', incidents: 12, blocked: 6 }, { time: '02:00', incidents: 8, blocked: 5 },
    { time: '04:00', incidents: 15, blocked: 9 }, { time: '06:00', incidents: 10, blocked: 7 },
    { time: '08:00', incidents: 22, blocked: 15 }, { time: '10:00', incidents: 17, blocked: 12 },
    { time: '12:00', incidents: 28, blocked: 19 }, { time: '14:00', incidents: 20, blocked: 14 },
    { time: '16:00', incidents: 24, blocked: 18 }, { time: '18:00', incidents: 16, blocked: 11 },
    { time: '20:00', incidents: 19, blocked: 13 }, { time: '22:00', incidents: 11, blocked: 8 },
  ],
  severity: [{ name: 'High', value: 8, color: '#f76d75' }, { name: 'Medium', value: 31, color: '#f6b85d' }, { name: 'Low', value: 89, color: '#41c7ae' }],
};

export const suspiciousTransactions = [
  { transactionId: 'TXN-90428', accountId: 'ACC-1029', amount: 248500, score: 0.97, risk: 'HIGH', reasons: ['Unusual transaction amount', 'New destination account'] },
  { transactionId: 'TXN-90417', accountId: 'ACC-4481', amount: 145000, score: 0.94, risk: 'HIGH', reasons: ['Unusual transaction frequency', 'Rapid onward transfer'] },
  { transactionId: 'TXN-90388', accountId: 'ACC-2290', amount: 18400, score: 0.78, risk: 'MEDIUM', reasons: ['Unusual transaction time'] },
  { transactionId: 'TXN-90372', accountId: 'ACC-7812', amount: 62000, score: 0.73, risk: 'MEDIUM', reasons: ['Unusual transaction amount'] },
  { transactionId: 'TXN-90351', accountId: 'ACC-5510', amount: 42000, score: 0.42, risk: 'LOW', reasons: ['Elevated transaction velocity'] },
];

export const muleAccounts = [
  { accountId: 'ACC-4481', risk: 'HIGH', amount: 145000, incoming: 3, outgoing: 2, reasons: ['Multiple suspicious incoming transfers', 'Rapid onward movement of funds'] },
  { accountId: 'ACC-9027', risk: 'HIGH', amount: 92000, incoming: 2, outgoing: 1, reasons: ['Rapid onward transfer of incoming funds', 'High value pass-through'] },
  { accountId: 'ACC-1184', risk: 'MEDIUM', amount: 38600, incoming: 2, outgoing: 0, reasons: ['Multiple suspicious incoming transfers'] },
  { accountId: 'ACC-6720', risk: 'MEDIUM', amount: 27400, incoming: 1, outgoing: 1, reasons: ['Connected to suspicious transfer chain'] },
];
