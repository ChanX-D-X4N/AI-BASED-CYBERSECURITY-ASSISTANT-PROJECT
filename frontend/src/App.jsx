import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity, ArrowDownRight, ArrowLeft, ArrowRight, ArrowUpRight, Bell,
  Check, CheckCircle2, ChevronDown, ChevronRight, CircleHelp, Clock3,
  CloudUpload, Download, FileSearch, FileText, Fingerprint, Globe2,
  LayoutDashboard, Link2, LockKeyhole, Mail, Menu, MoreHorizontal,
  Plus, Search, Shield, ShieldAlert, ShieldCheck, ShieldHalf, Sparkles,
  X, Zap,
} from 'lucide-react';
import apiClient from './api/client';
import './App.css';

const STORAGE_KEY = 'aegis-scan-history-v1';
const SAMPLE_SCANS = [
  { id: 's-1', type: 'URL', label: 'accounts.google.com', score: 8, verdict: 'Safe', date: 'Today, 10:42 AM', detail: 'Trusted domain · HTTPS enabled', flags: [], suggestions: ['Continue only if you expected this link.'] },
  { id: 's-2', type: 'Email', label: '“Action required: mailbox full”', score: 87, verdict: 'High Risk', date: 'Today, 9:18 AM', detail: 'Urgent language · Credential request', flags: [{ title: 'Credential harvesting language', detail: 'The message asks you to verify your account immediately.' }, { title: 'Unverified sender', detail: 'The sender identity could not be independently confirmed.' }], suggestions: ['Do not click links or reply.', 'Open your mail provider directly in a new tab.', 'Report the message to your security team.'] },
  { id: 's-3', type: 'PDF', label: 'invoice_dec_2026.pdf', score: 42, verdict: 'Suspicious', date: 'Yesterday, 4:06 PM', detail: 'Payment pressure · Link found in attachment', flags: [{ title: 'Unexpected payment request', detail: 'The document contains language requesting immediate payment.' }], suggestions: ['Confirm the invoice with the sender using a known phone number.', 'Avoid opening embedded links until verified.'] },
  { id: 's-4', type: 'URL', label: 'secure-paypaI-support.co', score: 94, verdict: 'High Risk', date: 'Yesterday, 1:32 PM', detail: 'Lookalike domain · Risky top-level domain', flags: [{ title: 'Possible brand impersonation', detail: 'The domain resembles a well-known payment service.' }, { title: 'Unfamiliar domain ending', detail: 'The .co domain is not the expected official domain.' }], suggestions: ['Do not visit this address or enter account details.', 'Navigate to the service using a saved bookmark.', 'Report the message containing this link.'] },
  { id: 's-5', type: 'Email', label: '“Your weekly product digest”', score: 14, verdict: 'Safe', date: 'Mon, 2:14 PM', detail: 'No strong threat indicators detected', flags: [], suggestions: ['No immediate action required.'] },
];

const readHistory = () => {
  try {
    const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) || 'null');
    return Array.isArray(stored) ? stored : SAMPLE_SCANS;
  } catch {
    return SAMPLE_SCANS;
  }
};

function getVerdict(score) {
  if (score >= 70) return 'High Risk';
  if (score >= 35) return 'Suspicious';
  return 'Safe';
}

function localEmailAnalysis({ sender = '', subject = '', body = '' }) {
  const content = `${subject} ${body}`;
  const flags = [];
  const add = (title, detail, points) => flags.push({ title, detail, points });
  if (/\b(urgent|immediately|act now|within 24 hours|final notice|suspended)\b/i.test(content)) add('Urgency and pressure tactics', 'The message uses time pressure to encourage a rushed decision.', 28);
  if (/\b(password|verify your account|confirm your identity|sign in|login|credentials)\b/i.test(content)) add('Credential request language', 'The message refers to account access or asks for identity verification.', 30);
  if (/\b(wire transfer|gift card|payment overdue|invoice attached|bank details)\b/i.test(content)) add('Financial request detected', 'The message contains a payment or financial-information request.', 24);
  if (/(https?:\/\/|www\.)/i.test(body)) add('Link included in message', 'Links in unexpected messages should be checked before opening.', 15);
  if (sender && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(sender)) add('Sender address looks unusual', 'The sender field does not appear to be a valid email address.', 18);
  if (sender && /(gmail|outlook|yahoo)\.com$/i.test(sender.split('@')[1] || '') && /\b(ceo|payroll|security|support|invoice)\b/i.test(content)) add('Sender and message context mismatch', 'A personal mailbox is making an organizational or support-related request.', 16);
  const score = Math.min(98, flags.reduce((sum, flag) => sum + flag.points, 8));
  const suggestions = score >= 70
    ? ['Do not click links, download attachments, or reply.', 'Verify the request using a contact method you already trust.', 'Report the email and remove it from your inbox.']
    : score >= 35
      ? ['Pause before responding or sharing information.', 'Check the sender address and destination of every link.', 'Contact the organization through its official website if unsure.']
      : ['No strong warning signs were detected by this check.', 'Still confirm unexpected requests through a trusted channel.'];
  return { score, verdict: getVerdict(score), flags: flags.map(({ title, detail }) => ({ title, detail })), suggestions, detail: flags.length ? `${flags.length} signal${flags.length === 1 ? '' : 's'} need a closer look` : 'No strong threat indicators detected' };
}

function localUrlAnalysis(input) {
  const values = input.split(/[\s,]+/).map((value) => value.trim()).filter(Boolean);
  const url = values[0] || '';
  const flags = [];
  const add = (title, detail, points) => flags.push({ title, detail, points });
  let parsed;
  try {
    parsed = new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`);
  } catch {
    return { score: 45, verdict: 'Suspicious', flags: [{ title: 'URL format could not be verified', detail: 'Check the address for typos before visiting.' }], suggestions: ['Do not open an address you cannot verify.', 'Copy the domain manually and confirm it with the sender.'], detail: 'Address format could not be verified' };
  }
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol !== 'https:') add('No HTTPS encryption', 'This address does not use a secure HTTPS connection.', 20);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add('Direct IP address', 'A public website is using a raw IP address instead of a recognizable domain.', 35);
  if (host.includes('@') || parsed.username) add('Misleading address structure', 'The address contains an @ symbol or user information that can disguise its real destination.', 40);
  const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'shorturl.at', 'is.gd'];
  if (shorteners.some((domain) => host === domain || host.endsWith(`.${domain}`))) add('URL shortener detected', 'The final destination is hidden behind a shortened link.', 18);
  if (/\.(top|xyz|click|rest|zip|mov)$/i.test(host)) add('Uncommon domain ending', 'This top-level domain is frequently abused, so confirm the destination independently.', 18);
  if (/(paypa[l1i]|g[o0]{2}gle|micr[o0]soft|app[l1i]e|amaz[o0]n)/i.test(host) && !/(paypal\.com|google\.com|microsoft\.com|apple\.com|amazon\.com)$/i.test(host)) add('Possible lookalike domain', 'The domain resembles a well-known brand but does not match its official domain.', 48);
  if (host.split('.').length > 4) add('Unusually nested subdomains', 'Several subdomains can make the actual registered domain hard to recognize.', 15);
  if (url.length > 120) add('Unusually long address', 'Long URLs can conceal their true destination and deserve extra scrutiny.', 12);
  if (/\b(login|verify|account|secure|update|password)\b/i.test(`${host}${parsed.pathname}`)) add('Sensitive account keywords', 'The address references account access or verification.', 12);
  const score = Math.min(99, flags.reduce((sum, flag) => sum + flag.points, 7));
  const suggestions = score >= 70
    ? ['Do not open this link or enter personal information.', 'Visit the service by typing its known official address.', 'Report the message that included this link.']
    : score >= 35
      ? ['Check the registered domain carefully before proceeding.', 'Do not sign in through an unexpected link.', 'Confirm the sender and request using a separate channel.']
      : ['No strong warning signs were detected by this check.', 'Only continue if you expected this link and trust its source.'];
  return { score, verdict: getVerdict(score), flags: flags.map(({ title, detail }) => ({ title, detail })), suggestions, detail: flags.length ? `${flags.length} URL signal${flags.length === 1 ? '' : 's'} detected` : 'No strong URL indicators detected' };
}

function IconButton({ icon: Icon, label, onClick, className = '' }) {
  return <button className={`icon-button ${className}`} aria-label={label} title={label} onClick={onClick}><Icon size={17} strokeWidth={1.8} /></button>;
}

function Verdict({ value, compact = false }) {
  const tone = value === 'High Risk' ? 'danger' : value === 'Safe' ? 'safe' : 'warning';
  return <span className={`verdict verdict-${tone} ${compact ? 'verdict-compact' : ''}`}><span className="verdict-dot" />{value}</span>;
}

function RiskRing({ score, size = 168 }) {
  const radius = 68;
  const circumference = 2 * Math.PI * radius;
  const tone = score >= 70 ? '#fa756b' : score >= 35 ? '#ffbc68' : '#9ee5bf';
  return <div className="risk-ring" style={{ width: size, height: size }}>
    <svg viewBox="0 0 160 160" aria-label={`Risk score ${score} out of 100`}>
      <circle cx="80" cy="80" r={radius} className="risk-track" />
      <motion.circle cx="80" cy="80" r={radius} className="risk-progress" stroke={tone}
        strokeDasharray={circumference} initial={{ strokeDashoffset: circumference }}
        animate={{ strokeDashoffset: circumference * (1 - score / 100) }}
        transition={{ duration: 1.15, ease: [0.22, 1, 0.36, 1], delay: 0.2 }} />
    </svg>
    <div className="risk-number"><strong>{score}</strong><span>risk score</span></div>
  </div>;
}

function App() {
  const [route, setRoute] = useState(window.location.pathname === '/scan' ? 'scan' : window.location.pathname === '/history' ? 'history' : 'overview');
  const [history, setHistory] = useState(readHistory);
  const [mode, setMode] = useState('Email');
  const [email, setEmail] = useState({ sender: '', subject: '', body: '' });
  const [urlText, setUrlText] = useState('');
  const [pdfFile, setPdfFile] = useState(null);
  const [pdfPreview, setPdfPreview] = useState('');
  const [useGemini, setUseGemini] = useState(false);
  const [result, setResult] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [scanStage, setScanStage] = useState(0);
  const [toast, setToast] = useState('');
  const [apiStatus, setApiStatus] = useState('checking');
  const [drawer, setDrawer] = useState(null);
  const [query, setQuery] = useState('');
  const [filterType, setFilterType] = useState('All types');
  const [filterVerdict, setFilterVerdict] = useState('All verdicts');
  const [mobileMenu, setMobileMenu] = useState(false);
  const fileInput = useRef(null);
  const scanTimer = useRef(null);

  const showToast = useCallback((message) => {
    setToast(message);
    window.clearTimeout(scanTimer.current);
    scanTimer.current = window.setTimeout(() => setToast(''), 2800);
  }, []);

  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(history));
  }, [history]);

  useEffect(() => {
    let active = true;
    apiClient.get('/api/history').then(({ data }) => {
      if (!Array.isArray(data)) throw new Error('History API returned an invalid response.');
      if (!active) return;
      setApiStatus('connected');
      if (data.length) {
        setHistory((current) => {
          const remoteIds = new Set(data.map((item) => item.id));
          return [...data, ...current.filter((item) => !remoteIds.has(item.id))];
        });
      }
    }).catch((error) => {
      if (!active) return;
      console.warn('History API unavailable; using browser history:', error.message);
      setApiStatus('local');
    });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    const onPopState = () => setRoute(window.location.pathname === '/scan' ? 'scan' : window.location.pathname === '/history' ? 'history' : 'overview');
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => () => window.clearTimeout(scanTimer.current), []);

  const navigate = (next) => {
    const path = next === 'overview' ? '/' : `/${next}`;
    if (window.location.pathname !== path) window.history.pushState({}, '', path);
    setRoute(next);
    setMobileMenu(false);
    setResult(null);
  };

  const metrics = useMemo(() => {
    const threats = history.filter((item) => item.verdict === 'High Risk').length;
    const suspicious = history.filter((item) => item.verdict === 'Suspicious').length;
    const assessed = history.filter((item) => !item.unverified);
    const safeRate = assessed.length ? Math.round((assessed.filter((item) => item.score < 35).length / assessed.length) * 100) : 0;
    return { total: history.length, threats, suspicious, safeRate };
  }, [history]);

  const filteredHistory = useMemo(() => history.filter((item) => {
    const matchesText = `${item.label} ${item.type} ${item.detail}`.toLowerCase().includes(query.toLowerCase());
    return matchesText && (filterType === 'All types' || item.type === filterType) && (filterVerdict === 'All verdicts' || item.verdict === filterVerdict);
  }), [history, query, filterType, filterVerdict]);

  const startScan = async () => {
    if (scanning) return;
    if (mode === 'Email' && !email.body.trim()) return showToast('Add the email content you want checked.');
    if (mode === 'URL' && !urlText.trim()) return showToast('Paste a URL to begin the scan.');
    if (mode === 'PDF' && !pdfFile) return showToast('Choose a PDF email to scan.');
    setScanning(true);
    setResult(null);
    setScanStage(0);
    const stageTimer = window.setInterval(() => setScanStage((current) => Math.min(current + 1, 3)), 780);
    let analysis;
    let label;
    let type = mode;
    try {
      if (mode === 'Email') {
        label = email.subject.trim() ? `“${email.subject.trim()}”` : email.sender || 'Untitled email';
        try {
          const response = await apiClient.post('/api/scan-email', { ...email, useGemini });
          analysis = response.data;
        } catch {
          analysis = { ...localEmailAnalysis(email), aiStatus: useGemini ? 'unavailable' : 'local', aiNotice: useGemini ? 'The API is unavailable, so Gemini did not receive this content. Browser-based pattern results are shown.' : 'The API is unavailable, so this check used browser-based patterns only.' };
        }
      } else if (mode === 'URL') {
        label = urlText.trim().split(/[\s,]+/)[0];
        try {
          const response = await apiClient.post('/api/scan-url', { url: urlText.trim(), useGemini });
          analysis = response.data;
        } catch {
          analysis = { ...localUrlAnalysis(urlText), aiStatus: useGemini ? 'unavailable' : 'local', aiNotice: useGemini ? 'The API is unavailable, so Gemini did not receive this content. Browser-based pattern results are shown.' : 'The API is unavailable, so this check used browser-based patterns only.' };
        }
      } else {
        label = pdfFile.name;
        type = 'PDF';
        try {
          const data = await pdfFile.arrayBuffer();
          const base64 = btoa(String.fromCharCode(...new Uint8Array(data)));
          const response = await apiClient.post('/api/scan-pdf', { fileName: pdfFile.name, base64, useGemini }, { headers: { 'Content-Type': 'application/json' } });
          analysis = response.data;
          setPdfPreview(analysis.extractedText || '');
        } catch (error) {
          const apiMessage = error.response?.data?.error;
          const unavailableDetail = apiMessage
            ? `PDF text extraction failed: ${apiMessage}`
            : 'The API is unavailable, so the PDF could not be analyzed.';
          analysis = { score: 0, verdict: 'Not assessed', unverified: true, flags: [], detail: unavailableDetail, suggestions: ['Connect the backend with PDF parsing enabled to analyze this document.', 'Do not treat this result as an indication that the PDF is safe.'] };
          setPdfPreview('Sample preview only — no text was extracted. Connect the backend with PDF parsing enabled to analyze this document.');
        }
      }
    } finally {
      window.clearInterval(stageTimer);
      setScanStage(3);
      const scan = {
        ...analysis,
        id: analysis.id || `scan-${Date.now()}`,
        type,
        label: analysis.label || label,
        date: new Intl.DateTimeFormat('en', { weekday: 'short', hour: 'numeric', minute: '2-digit' }).format(new Date()),
        verdict: analysis.verdict || getVerdict(analysis.score || 0),
        unverified: Boolean(analysis.unverified),
        flags: analysis.flags || [],
        suggestions: analysis.suggestions || [],
        detail: analysis.detail || 'Threat analysis complete',
      };
      setHistory((previous) => [scan, ...previous]);
      window.setTimeout(() => {
        setResult(scan);
        setScanning(false);
      }, 380);
    }
  };

  const selectFile = (file) => {
    if (!file) return;
    if (file.type !== 'application/pdf' && !file.name.toLowerCase().endsWith('.pdf')) {
      showToast('Please choose a PDF file.');
      return;
    }
    if (file.size > 3 * 1024 * 1024) {
      showToast('PDFs must be smaller than 3 MB.');
      return;
    }
    setPdfFile(file);
    setPdfPreview('');
  };

  const exportHistory = () => {
    const rows = [['Date', 'Type', 'Item', 'Risk score', 'Verdict'], ...filteredHistory.map((item) => [item.date, item.type, item.label, item.unverified ? 'Not assessed' : item.score, item.verdict])];
    const csv = rows.map((row) => row.map((field) => {
      let text = String(field);
      if (/^[\t\r\n ]*[=+\-@]/.test(text)) text = `'${text}`;
      return `"${text.replaceAll('"', '""')}"`;
    }).join(',')).join('\n');
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    link.download = 'aegis-scan-history.csv';
    link.click();
    URL.revokeObjectURL(link.href);
    showToast('Your report is ready to download.');
  };

  const clearHistory = async () => {
    let message = 'Scan history cleared.';
    try {
      await apiClient.delete('/api/history');
    } catch (error) {
      console.error('Could not clear server scan history:', error.message);
      message = 'This device’s history was cleared, but the server history could not be reached.';
    }
    setHistory([]);
    setDrawer(null);
    showToast(message);
  };

  const openScan = (nextMode = 'Email') => {
    setMode(nextMode);
    setResult(null);
    navigate('scan');
  };

  const navItems = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'scan', label: 'Threat scanner', icon: ScanNavIcon },
    { id: 'history', label: 'Scan history', icon: Clock3 },
  ];

  return <div className="app-shell">
    <aside className={`sidebar ${mobileMenu ? 'sidebar-open' : ''}`}>
      <a className="brand" href="/" onClick={(event) => { event.preventDefault(); navigate('overview'); }}>
        <span className="brand-mark"><Shield size={20} strokeWidth={1.8} /><span /></span>
        <span className="brand-name">aegis<span>.</span></span>
        <span className="brand-label">SECURITY</span>
      </a>
      <div className="workspace-label">WORKSPACE</div>
      <nav className="main-nav" aria-label="Main navigation">
        {navItems.map(({ id, label, icon: Icon }) => <button key={id} className={`nav-link ${route === id ? 'nav-active' : ''}`} onClick={() => navigate(id)}>
          <Icon size={18} strokeWidth={1.8} /><span>{label}</span>{id === 'history' && <span className="nav-count">{history.length}</span>}
        </button>)}
      </nav>
      <div className="sidebar-bottom">
        <div className="protection-card">
          <div className="protection-top"><span className="protection-icon"><LockKeyhole size={15} /></span><span className="live-dot" /> <span className="protection-status">PROTECTION ACTIVE</span></div>
          <strong>Your scan results, in one place.</strong>
          <p>Only scan results and item labels appear in your history.</p>
          <div className="protection-meter"><span /></div>
          <div className="meter-caption"><span>Pattern checks</span><span>Ready</span></div>
        </div>
        <button className="help-link" onClick={() => showToast('Aegis uses pattern-based checks. Always verify sensitive requests independently.')}><CircleHelp size={17} /> Help & safety tips <ArrowUpRight size={14} /></button>
        <div className="profile"><div className="avatar">C</div><div className="profile-copy"><strong>Chandan</strong><span>Personal workspace</span></div><MoreHorizontal size={19} className="profile-more" /></div>
      </div>
    </aside>

    {mobileMenu && <button className="mobile-backdrop" aria-label="Close navigation" onClick={() => setMobileMenu(false)} />}
    <main className="main-area">
      <header className="topbar">
        <button className="mobile-menu-button" onClick={() => setMobileMenu(true)} aria-label="Open menu"><Menu size={20} /></button>
        <div className="breadcrumb"><span>Workspace</span><ChevronRight size={14} /><strong>{route === 'overview' ? 'Overview' : route === 'scan' ? 'Threat scanner' : 'Scan history'}</strong></div>
        <div className="topbar-right"><span className={`system-status ${apiStatus === 'local' ? 'status-local' : ''}`}><span className="live-dot" />{apiStatus === 'checking' ? 'Checking connection' : apiStatus === 'connected' ? 'API connected' : 'Local pattern mode'}</span><span className="topbar-divider" /><IconButton icon={Bell} label="Notifications" onClick={() => showToast('You’re all caught up.')} /><div className="topbar-avatar">C</div></div>
      </header>

      <div className="page-wrap">
        <AnimatePresence mode="wait">
          {route === 'overview' && <motion.div key="overview" className="page-content" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }} transition={{ duration: 0.22 }}>
            <section className="welcome-row">
              <div><div className="eyebrow"><span className="eyebrow-line" /> YOUR QUIETER CORNER OF THE INTERNET</div><h1>Stay one step <span>ahead.</span></h1><p className="welcome-sub">A clear view of your digital safety, without the noise.</p></div>
              <div className="welcome-actions"><span className="last-synced"><span className="sync-dot" /> Updated just now</span><button className="button button-dark" onClick={() => openScan()}><Plus size={16} /> New scan <ArrowRight size={15} /></button></div>
            </section>

            <section className="hero-panel">
              <div className="hero-content">
                <div className="hero-kicker"><span className="hero-kicker-icon"><Sparkles size={14} /></span> YOUR SECURITY PULSE <span className="hero-kicker-date">· TODAY</span></div>
                <div className="hero-title-line"><h2>{metrics.safeRate >= 70 ? 'Looking good.' : 'Stay a little sharper.'}</h2><span className="pulse-badge"><span /> {metrics.safeRate >= 70 ? 'STEADY' : 'REVIEW'}</span></div>
                <p className="hero-description">{metrics.threats + metrics.suspicious ? `${metrics.threats + metrics.suspicious} recent check${metrics.threats + metrics.suspicious === 1 ? '' : 's'} could use a second look. Review the signals, then decide what feels right.` : 'Your recent checks are in the clear. Keep your guard up, and let Aegis watch the details.'}</p>
                <div className="hero-divider" />
                <div className="hero-bottom"><div><span className="hero-stat-label">OVERALL SAFETY SCORE</span><div className="hero-score">{metrics.safeRate}<span>%</span><span className="score-trend">{metrics.threats + metrics.suspicious} TO REVIEW</span></div></div><div className="score-context"><div className="mini-bars">{history.slice(0, 12).reverse().map((item) => <span key={item.id} style={{ height: `${Math.max(7, 100 - item.score)}%`, opacity: 0.45 + (100 - item.score) / 200 }} />)}</div><span>RECENT CHECKS <b>{Math.min(history.length, 12)} TOTAL</b></span></div></div>
              </div>
              <div className="hero-art" aria-hidden="true"><div className="art-glow" /><div className="art-orbit orbit-one" /><div className="art-orbit orbit-two" /><div className="art-orbit orbit-three" /><div className="art-core"><ShieldCheck size={56} strokeWidth={1.1} /><span className="core-spark" /></div><div className="art-tag tag-encrypted"><LockKeyhole size={12} /> ENCRYPTED</div><div className="art-tag tag-scan"><span className="live-dot" /> LIVE MONITOR</div><div className="art-spark art-spark-a" /><div className="art-spark art-spark-b" /></div>
            </section>

            <section className="metric-grid" aria-label="Security metrics">
              <MetricCard icon={Activity} label="Total scans" value={metrics.total} change="All activity" note="saved in scan history" accent="mint" />
              <MetricCard icon={ShieldCheck} label="Threats flagged" value={String(metrics.threats).padStart(2, '0')} change="High risk" note="surfaced for review" accent="violet" />
              <MetricCard icon={ShieldAlert} label="Needs a second look" value={String(metrics.suspicious).padStart(2, '0')} change="Suspicious" note="items to double-check" accent="amber" />
              <MetricCard icon={Fingerprint} label="Safety score" value={`${metrics.safeRate}%`} change={`${metrics.total} scans`} note="safe results in history" accent="blue" />
            </section>

            <section className="lower-grid">
              <div className="panel activity-panel">
                <div className="panel-heading"><div><div className="section-eyebrow">YOUR DIGITAL FOOTPRINT</div><h3>Recent activity</h3></div><button className="text-button" onClick={() => navigate('history')}>View all <ArrowRight size={14} /></button></div>
                <div className="activity-list">{history.slice(0, 4).map((item) => <ActivityRow key={item.id} item={item} onClick={() => setDrawer(item)} />)}</div>
              </div>
              <div className="panel quick-panel">
                <div className="section-eyebrow">READY WHEN YOU ARE</div><h3>What are we checking?</h3><p className="quick-intro">Pick a starting point. Your scan stays private.</p>
                <div className="quick-options">
                  <QuickScan icon={Mail} title="An email" subtitle="Check a message" onClick={() => openScan('Email')} />
                  <QuickScan icon={Link2} title="A web link" subtitle="Inspect a URL" onClick={() => openScan('URL')} />
                  <QuickScan icon={FileText} title="A PDF" subtitle="Review an attachment" onClick={() => openScan('PDF')} />
                </div>
                <div className="privacy-note"><LockKeyhole size={13} /> ONLY SCAN RESULTS ARE SAVED TO HISTORY</div>
              </div>
            </section>
            <footer className="page-footer"><span>© 2027 Aegis Security</span><span><span className="footer-status" /> Built for a safer inbox</span><button onClick={() => showToast('Aegis provides pattern-based guidance, not a guarantee of safety.')}>How Aegis works <ArrowUpRight size={12} /></button></footer>
          </motion.div>}

          {route === 'scan' && <motion.div key="scan" className="page-content scan-page" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }} transition={{ duration: 0.22 }}>
            <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" /> THE QUIET CHECK</div><h1>Let’s take a <span>closer look.</span></h1><p>Share what feels off. We’ll help you read the signals.</p></div><div className="privacy-pill"><LockKeyhole size={14} /> Private by design</div></div>
            <div className="scanner-layout">
              <section className="panel scanner-panel">
                <div className="scanner-top"><div><div className="section-eyebrow">NEW ANALYSIS</div><h3>What would you like to check?</h3></div><span className="step-count">01 <span>/ 02</span></span></div>
                <div className="mode-tabs" role="tablist" aria-label="Analysis type">{['Email', 'URL', 'PDF'].map((item) => <button role="tab" aria-selected={mode === item} key={item} className={`mode-tab ${mode === item ? 'mode-selected' : ''}`} onClick={() => { setMode(item); setResult(null); }}>
                  {item === 'Email' ? <Mail size={16} /> : item === 'URL' ? <Globe2 size={16} /> : <FileText size={16} />}{item}{mode === item && <motion.span className="tab-indicator" layoutId="tab-indicator" transition={{ type: 'spring', stiffness: 420, damping: 34 }} />}
                </button>)}</div>
                {!result && !scanning && <div className="scan-form" key={mode}>
                  {mode === 'Email' && <><label className="field-label">SENDER ADDRESS <span>OPTIONAL</span></label><div className="input-wrap"><Mail size={16} /><input value={email.sender} onChange={(event) => setEmail({ ...email, sender: event.target.value })} placeholder="e.g. support@company.com" /></div><label className="field-label">SUBJECT LINE <span>OPTIONAL</span></label><div className="input-wrap"><input value={email.subject} onChange={(event) => setEmail({ ...email, subject: event.target.value })} placeholder="What does the email say?" /></div><label className="field-label">MESSAGE CONTENT</label><textarea className="message-input" value={email.body} onChange={(event) => setEmail({ ...email, body: event.target.value })} placeholder="Paste the email text here. You can remove names or personal details first." rows={7} /><div className="field-foot"><span>{email.body.length} characters</span><span>Attachments are not opened</span></div></>}
                  {mode === 'URL' && <><label className="field-label">LINK OR WEB ADDRESS</label><div className="input-wrap input-large"><Globe2 size={17} /><input value={urlText} onChange={(event) => setUrlText(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); startScan(); } }} placeholder="Paste a URL — e.g. https://example.com" /></div><div className="url-hint"><ShieldHalf size={16} /><span>You can paste one or more links. We check the address format and common risk signals, not live reputation.</span></div><div className="demo-link"><span>NEED AN EXAMPLE?</span><button onClick={() => setUrlText('http://secure-paypaI-support.co/account/verify')}>Try a lookalike link <ArrowUpRight size={12} /></button></div></>}
                  {mode === 'PDF' && <><label className="field-label">EMAIL ATTACHMENT</label><input ref={fileInput} type="file" accept=".pdf,application/pdf" hidden onChange={(event) => selectFile(event.target.files?.[0])} /><button className={`drop-zone ${pdfFile ? 'drop-zone-ready' : ''}`} onClick={() => fileInput.current?.click()} onDragOver={(event) => event.preventDefault()} onDrop={(event) => { event.preventDefault(); selectFile(event.dataTransfer.files?.[0]); }}><span className="upload-icon">{pdfFile ? <CheckCircle2 size={23} /> : <CloudUpload size={23} />}</span><strong>{pdfFile ? pdfFile.name : 'Drop your PDF here, or browse'}</strong><span>{pdfFile ? `${(pdfFile.size / 1024 / 1024).toFixed(2)} MB · Ready to analyze` : 'Past email, invoice, or message · Up to 3 MB'}</span><span className="upload-browse">{pdfFile ? 'Choose a different file' : 'Choose a file'}</span></button>{pdfFile && <button className="remove-file" onClick={() => { setPdfFile(null); setPdfPreview(''); }}>Remove file <X size={13} /></button>}<div className="pdf-assurance"><LockKeyhole size={14} /><span>Document text is extracted for analysis. File contents aren’t saved in history.</span></div></>}
                  <label className="ai-consent"><input type="checkbox" checked={useGemini} onChange={(event) => setUseGemini(event.target.checked)} /><span className="ai-consent-box"><Check size={12} /></span><span className="ai-consent-copy"><strong>Use Gemini AI for this scan</strong><small>Optional · Sends this content to Google for analysis</small></span><Sparkles size={15} className="ai-consent-spark" /></label>
                  <button className="button button-dark scan-submit" onClick={startScan}><Sparkles size={16} /> Analyze {mode.toLowerCase()} <ArrowRight size={15} /></button>
                  <div className="scan-disclaimer">Pattern-based guidance, not a guarantee of safety.</div>
                </div>}
                {scanning && <div className="scan-progress"><div className="scan-animation"><div className="scan-pulse"><Shield size={30} /><span /></div><div className="scan-wave scan-wave-one" /><div className="scan-wave scan-wave-two" /></div><div className="scan-status"><div className="section-eyebrow">AEGIS IS ON IT</div><h3>Reading between the lines.</h3><p>Taking a moment to check the details.</p></div><div className="scan-stages">{['Parsing content', 'Checking risk signals', 'Evaluating patterns', 'Preparing guidance'].map((stage, index) => <div key={stage} className={`scan-stage ${scanStage >= index ? 'stage-done' : ''} ${scanStage === index ? 'stage-current' : ''}`}>{scanStage > index ? <CheckCircle2 size={15} /> : <span className="stage-indicator">{index + 1}</span>}{stage}{scanStage > index && <Check size={13} className="stage-check" />}</div>)}</div></div>}
                {result && <div className="result-content"><div className="result-topline"><button className="back-link" onClick={() => setResult(null)}><ArrowLeft size={14} /> New scan</button><span className="result-check"><CheckCircle2 size={14} /> {result.unverified ? 'Analysis unavailable' : 'Analysis complete'}</span></div><div className="result-summary">{result.unverified ? <div className="risk-unavailable"><FileSearch size={23} /><span>Not assessed</span></div> : <RiskRing score={result.score} />}<div className="result-overview"><div className="section-eyebrow">SCAN REPORT · {result.type.toUpperCase()}</div><h3>{result.unverified ? 'This PDF wasn’t analyzed.' : result.verdict === 'Safe' ? 'Nothing alarming.' : result.verdict === 'Suspicious' ? 'Worth a closer look.' : 'This needs your attention.'}</h3><Verdict value={result.verdict} /><p>{result.detail}</p><div className="result-label"><span>{result.label}</span><span>{result.date}</span></div></div></div>{result.aiNotice && <div className={`ai-notice ai-${result.aiStatus}`}><Sparkles size={14} /><span>{result.aiNotice}</span></div>}<div className="result-section"><div className="result-section-title"><ShieldAlert size={16} /><h4>Signals we noticed</h4><span>{result.flags.length}</span></div>{result.flags.length ? <div className="flag-list">{result.flags.map((flag, index) => <div className="flag-item" key={`${flag.title}-${index}`}><span className="flag-icon"><ArrowDownRight size={15} /></span><div><strong>{flag.title}</strong><p>{flag.detail}</p></div></div>)}</div> : <div className="empty-flags"><CheckCircle2 size={16} /> {result.unverified ? 'No signals were evaluated because the document could not be read.' : 'No strong warning signs found in this check.'}</div>}</div><div className="result-section advice-section"><div className="result-section-title"><Sparkles size={16} /><h4>A sensible next step</h4></div><ol className="suggestion-list">{result.suggestions.map((suggestion, index) => <li key={suggestion}><span>{String(index + 1).padStart(2, '0')}</span>{suggestion}</li>)}</ol></div>{result.type === 'PDF' && pdfPreview && <details className="pdf-preview"><summary><FileSearch size={15} /> View text preview</summary><p>{pdfPreview.slice(0, 1400)}</p></details>}<div className="result-footer"><span><LockKeyhole size={13} /> Scan result saved to history</span><button onClick={() => { setResult(null); showToast('Ready when you are.'); }}>Scan another <ArrowRight size={14} /></button></div></div>}
              </section>
              <aside className="scanner-aside"><div className="scanner-aside-card"><div className="aside-icon"><Fingerprint size={19} /></div><div className="section-eyebrow">BUILT FOR CLARITY</div><h3>Signals, not scare tactics.</h3><p>Aegis checks common signs of phishing and suspicious requests. You stay in control of what happens next.</p><div className="aside-feature"><span><Check size={13} /></span>Plain-language explanations</div><div className="aside-feature"><span><Check size={13} /></span>Practical next steps</div><div className="aside-feature"><span><Check size={13} /></span>No external reputation lookup</div><div className="aside-astra"><div className="astra-orbit"><ShieldCheck size={20} /></div><span>YOUR PERSONAL<br /><b>SAFETY LAYER</b></span></div></div><div className="scanner-tip"><div className="tip-heading"><Zap size={14} /> A LITTLE REMINDER</div><p>A real company won’t mind if you take a minute to verify an unexpected request.</p><button onClick={() => showToast('Use a saved contact, the official website, or a phone number you already trust.')}>How to verify safely <ArrowUpRight size={12} /></button></div></aside>
            </div>
          </motion.div>}

          {route === 'history' && <motion.div key="history" className="page-content" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }} transition={{ duration: 0.22 }}>
            <section className="history-heading"><div><div className="eyebrow"><span className="eyebrow-line" /> A LITTLE CONTEXT, WHEN YOU NEED IT</div><h1>Your scan <span>history.</span></h1><p>Past checks, all in one place. Only scan results and item labels are included.</p></div><div className="history-actions"><button className="button button-light" onClick={exportHistory}><Download size={15} /> Export report</button><button className="button button-dark" onClick={() => openScan()}><Plus size={15} /> New scan</button></div></section>
            <section className="history-summary"><div className="history-summary-icon"><Activity size={18} /></div><div><strong>{history.length} checks,</strong> keeping a clearer picture.</div><div className="history-summary-spacer" /><span><span className="live-dot" /> History available</span></section>
            <section className="panel history-panel"><div className="history-toolbar"><div className="history-search"><Search size={16} /><input aria-label="Search scan history" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search your scans..." /><kbd>⌘ K</kbd></div><div className="filter-group"><label><span>TYPE</span><select value={filterType} onChange={(event) => setFilterType(event.target.value)}>{['All types', 'Email', 'URL', 'PDF'].map((option) => <option key={option}>{option}</option>)}</select><ChevronDown size={13} /></label><label><span>VERDICT</span><select value={filterVerdict} onChange={(event) => setFilterVerdict(event.target.value)}>{['All verdicts', 'Safe', 'Suspicious', 'High Risk'].map((option) => <option key={option}>{option}</option>)}</select><ChevronDown size={13} /></label></div></div><div className="history-table"><div className="table-header"><span>ITEM</span><span>TYPE</span><span>RISK SCORE</span><span>VERDICT</span><span>DATE</span><span /></div>{filteredHistory.map((item) => <button className="table-row" key={item.id} onClick={() => setDrawer(item)}><span className="table-item"><span className={`type-icon type-${item.type.toLowerCase()}`}>{item.type === 'Email' ? <Mail size={16} /> : item.type === 'URL' ? <Globe2 size={16} /> : <FileText size={16} />}</span><span><strong>{item.label}</strong><small>{item.detail}</small></span></span><span className="table-type">{item.type}</span><span className={`table-score ${item.score >= 70 ? 'score-danger' : item.score >= 35 ? 'score-warning' : ''}`}>{String(item.score).padStart(2, '0')}<small>/100</small></span><span><Verdict value={item.verdict} compact /></span><span className="table-date">{item.date}</span><ChevronRight size={15} className="row-chevron" /></button>)}{filteredHistory.length === 0 && <div className="history-empty"><FileSearch size={22} /><strong>No scans match this view.</strong><span>Try a different search or filter.</span></div>}</div><div className="history-table-footer"><span>Showing <b>{filteredHistory.length}</b> of {history.length} scans</span>{history.length > 0 && <button onClick={clearHistory}>Clear history <X size={13} /></button>}</div></section>
            <footer className="page-footer"><span>© 2027 Aegis Security</span><span><span className="footer-status" /> Stored in your scan history</span><button onClick={() => showToast('You can export a CSV report or clear history at any time.')}>History & privacy <ArrowUpRight size={12} /></button></footer>
          </motion.div>}
        </AnimatePresence>
      </div>
    </main>

    <AnimatePresence>{drawer && <><motion.button className="drawer-backdrop" aria-label="Close scan details" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={() => setDrawer(null)} /><motion.aside className="detail-drawer" initial={{ x: '100%' }} animate={{ x: 0 }} exit={{ x: '100%' }} transition={{ type: 'spring', damping: 30, stiffness: 260 }}><div className="drawer-heading"><div><div className="section-eyebrow">SCAN DETAILS</div><h3>Past analysis</h3></div><IconButton icon={X} label="Close details" onClick={() => setDrawer(null)} /></div><div className="drawer-risk"><RiskRing score={drawer.score} size={146} /><div><Verdict value={drawer.verdict} /><p>{drawer.detail}</p></div></div><div className="drawer-info"><span>SCANNED ITEM</span><strong>{drawer.label}</strong><small>{drawer.type} · {drawer.date}</small></div><div className="drawer-section"><div className="result-section-title"><ShieldAlert size={15} /><h4>Signals we noticed</h4></div>{drawer.flags?.length ? drawer.flags.map((flag) => <div className="drawer-flag" key={flag.title}><strong>{flag.title}</strong><p>{flag.detail}</p></div>) : <div className="empty-flags"><CheckCircle2 size={15} /> No strong warning signs found.</div>}</div><div className="drawer-section advice-section"><div className="result-section-title"><Sparkles size={15} /><h4>Suggested next steps</h4></div>{drawer.suggestions?.map((suggestion, index) => <div className="drawer-suggestion" key={suggestion}><span>{index + 1}</span>{suggestion}</div>)}</div><div className="drawer-disclaimer"><LockKeyhole size={14} /> Pattern-based results can’t guarantee a message is safe.</div></motion.aside></>}</AnimatePresence>
    <AnimatePresence>{toast && <motion.div className="toast" initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: 8 }}><CheckCircle2 size={16} />{toast}</motion.div>}</AnimatePresence>
  </div>;
}

function ScanNavIcon({ size = 18, strokeWidth = 1.8 }) {
  return <span className="scan-nav-icon"><ShieldAlert size={size} strokeWidth={strokeWidth} /></span>;
}

function MetricCard({ icon: Icon, label, value, change, note, accent }) {
  return <motion.div className="metric-card" whileHover={{ y: -3, transition: { duration: 0.18 } }}><div className={`metric-icon metric-${accent}`}><Icon size={17} strokeWidth={1.8} /></div><div className="metric-label">{label}</div><div className="metric-main"><strong>{value}</strong><span className={`metric-change ${accent}`}>{change}</span></div><div className="metric-note">{note}</div><div className={`metric-decoration decoration-${accent}`} /></motion.div>;
}

function ActivityRow({ item, onClick }) {
  return <button className="activity-row" onClick={onClick}><span className={`activity-icon activity-${item.type.toLowerCase()}`}>{item.type === 'Email' ? <Mail size={15} /> : item.type === 'URL' ? <Globe2 size={15} /> : <FileText size={15} />}</span><span className="activity-name"><strong>{item.label}</strong><small>{item.type} <span>·</span> {item.date}</small></span><span className="activity-score"><b>{item.score}</b><small>/100</small></span><Verdict value={item.verdict} compact /><ChevronRight size={15} className="activity-chevron" /></button>;
}

function QuickScan({ icon: Icon, title, subtitle, onClick }) {
  return <motion.button className="quick-option" onClick={onClick} whileHover={{ x: 3 }} transition={{ duration: 0.16 }}><span className="quick-option-icon"><Icon size={16} /></span><span className="quick-option-copy"><strong>{title}</strong><small>{subtitle}</small></span><ArrowUpRight size={15} className="quick-arrow" /></motion.button>;
}

export default App;
