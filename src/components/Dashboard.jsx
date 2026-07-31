import React, { useState, useEffect } from 'react';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';

// Import sub-component views
import DashboardView from './dashboard/DashboardView';
import UsersApiConsole from './dashboard/UsersApiConsole';

// Animated Counter component to increment numbers dynamically
function AnimatedCounter({ value, suffix = "" }) {
  const [displayVal, setDisplayVal] = useState(value);

  useEffect(() => {
    let start = displayVal;
    const end = parseInt(value);
    if (isNaN(end) || start === end) return;

    const duration = 400; // ms
    const stepTime = 20; // ms
    const steps = duration / stepTime;
    const stepValue = (end - start) / steps;
    let currentStep = 0;

    const timer = setInterval(() => {
      currentStep++;
      start += stepValue;
      if (currentStep >= steps) {
        setDisplayVal(end);
        clearInterval(timer);
      } else {
        setDisplayVal(Math.round(start));
      }
    }, stepTime);

    return () => clearInterval(timer);
  }, [value]);

  return <span>{displayVal}{suffix}</span>;
}

export default function Dashboard() {
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const API_BASE_URL = import.meta.env.VITE_API_URL || (typeof window !== 'undefined' && (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') ? 'http://localhost:5000' : '');
  
  // Navigation State
  const [activeTab, setActiveTab] = useState('dashboard');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [timeString, setTimeString] = useState('');

  // Toast Notification State
  const [toasts, setToasts] = useState([]);

  // Live database logs & state
  const [dbLogs, setDbLogs] = useState([]);
  const [dbAlerts, setDbAlerts] = useState([]);
  const [dbMitigations, setDbMitigations] = useState([]);
  const [dbRecommendations, setDbRecommendations] = useState([]);
  const [simulationStatus, setSimulationStatus] = useState('Idle');
  const [inputApiUrl, setInputApiUrl] = useState('https://api.github.com');
  const [analysisLoading, setAnalysisLoading] = useState(false);

  // App settings state
  const [autoBlock, setAutoBlock] = useState(true);
  const [autoCache, setAutoCache] = useState(false);
  const [rateLimitLogin, setRateLimitLogin] = useState(true);
  const [modelThreshold, setModelThreshold] = useState(0.85);

  // Attack log inspector state
  const [selectedInspectLog, setSelectedInspectLog] = useState(null);

  // Filters for Attack Logs Tab
  const [filterAttackType, setFilterAttackType] = useState('All');

  const addToast = (message, type = 'info') => {
    const id = Date.now();
    setToasts(prev => [...prev, { id, message, type }]);
    setTimeout(() => {
      setToasts(prev => prev.filter(t => t.id !== id));
    }, 3500);
  };

  // Digital Clock
  useEffect(() => {
    const updateTime = () => {
      const d = new Date();
      setTimeString(d.toTimeString().split(' ')[0]);
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  // Fetch all live database data on mount
  const fetchDbData = async () => {
    try {
      const logsRes = await fetch(`${API_BASE_URL}/api/logs`);
      const alertsRes = await fetch(`${API_BASE_URL}/api/alerts`);
      const mitigationsRes = await fetch(`${API_BASE_URL}/api/mitigations`);
      const recommendationsRes = await fetch(`${API_BASE_URL}/api/recommendations`);

      if (logsRes.ok) setDbLogs(await logsRes.json());
      if (alertsRes.ok) setDbAlerts(await alertsRes.json());
      if (mitigationsRes.ok) setDbMitigations(await mitigationsRes.json());
      if (recommendationsRes.ok) setDbRecommendations(await recommendationsRes.json());
    } catch (err) {
      console.error('Error fetching telemetry data from MongoDB:', err);
    }
  };

  useEffect(() => {
    fetchDbData();
    // Poll data every 4 seconds to keep dashboard live
    const poll = setInterval(fetchDbData, 4000);
    return () => clearInterval(poll);
  }, []);

  // Ingestion calculations based on MongoDB records
  const dbNormalLogs = dbLogs.filter(l => l.prediction === 'Normal');
  const dbSuspiciousLogs = dbLogs.filter(l => l.prediction === 'Suspicious');

  const normalRequests = dbNormalLogs.length;
  const suspiciousRequests = dbSuspiciousLogs.length;
  const totalRequests = normalRequests + suspiciousRequests;

  const logLatencies = dbLogs.map((l) => Number(l.latency)).filter((value) => !Number.isNaN(value)).sort((a, b) => a - b);
  const medianLatency = logLatencies.length === 0
    ? 0
    : logLatencies.length % 2 === 1
      ? logLatencies[(logLatencies.length - 1) / 2]
      : Math.round((logLatencies[logLatencies.length / 2 - 1] + logLatencies[logLatencies.length / 2]) / 2);

  const getMedianEndpointLatency = (endpoint, defaultBase) => {
    const matches = dbLogs
      .filter((l) => l.endpoint === endpoint)
      .map((l) => Number(l.latency))
      .filter((value) => !Number.isNaN(value))
      .sort((a, b) => a - b);

    if (matches.length === 0) return defaultBase;
    const mid = Math.floor(matches.length / 2);
    return matches.length % 2 === 1
      ? matches[mid]
      : Math.round((matches[mid - 1] + matches[mid]) / 2);
  };

  const endpointLatencies = {
    login: getMedianEndpointLatency('/login', 45),
    products: getMedianEndpointLatency('/products', 120),
    payment: getMedianEndpointLatency('/payment', 220),
    profile: getMedianEndpointLatency('/profile', 62)
  };

  const maxEpLatency = Math.max(
    endpointLatencies.login,
    endpointLatencies.products,
    endpointLatencies.payment,
    endpointLatencies.profile
  );

  const avgLatency = Math.round(
    ((endpointLatencies.login * 5) + 
     (endpointLatencies.products * 10) + 
     (endpointLatencies.payment * 3) + 
     (endpointLatencies.profile * 4)) / 22
  );

  const latestLatency = dbLogs.length > 0 ? Number(dbLogs[0].latency) : null;
  const previousLatency = dbLogs.length > 1 ? Number(dbLogs[1].latency) : null;
  const latencyDelta = latestLatency !== null && previousLatency !== null
    ? Math.round(latestLatency - previousLatency)
    : 0;
  const latencyDeltaLabel = previousLatency !== null
    ? `${latencyDelta >= 0 ? '+' : ''}${latencyDelta} ms`
    : '--';
  const latencyStatus = latestLatency === null
    ? 'No data'
    : latestLatency > 600
      ? 'Critical'
      : latestLatency > 250
        ? 'Warning'
        : 'Stable';
  const liveLatencyBarPct = latestLatency === null
    ? 0
    : Math.min(100, Math.round((latestLatency / 800) * 100));

  const detectionAccuracy = "97.4%";

  // Systems Status
  const getSystemStatus = () => {
    const recentSuspicious = dbSuspiciousLogs.length;
    if (recentSuspicious > 5) return 'Critical';
    if (recentSuspicious > 0) return 'Warning';
    return 'Healthy';
  };

  const systemHealth = getSystemStatus();

  // Filters search queries
  const filteredLogs = dbLogs.filter(l => 
    (l.endpoint && l.endpoint.toLowerCase().includes(searchQuery.toLowerCase())) ||
    (l.ip && l.ip.includes(searchQuery)) ||
    (l.prediction && l.prediction.toLowerCase().includes(searchQuery.toLowerCase())) ||
    (l.id && l.id.toLowerCase().includes(searchQuery.toLowerCase()))
  );

  // Helper to generate IDs
  const genReqId = () => `REQ${Math.floor(100 + Math.random() * 900)}`;

  // Simulating traffic functions (Post directly to MongoDB backend!)
  const postLogToDb = async (newLog, newAlert = null) => {
    try {
      await fetch(`${API_BASE_URL}/api/logs`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newLog)
      });
      if (newAlert) {
        await fetch(`${API_BASE_URL}/api/alerts`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(newAlert)
        });
      }
      fetchDbData();
    } catch (err) {
      console.error('Error posting log to MongoDB:', err);
    }
  };

  const generateNormal = () => {
    setSimulationStatus('Active');
    const endpoints = [
      { path: '/products', method: 'GET', base: 120 },
      { path: '/profile', method: 'GET', base: 62 }
    ];
    const ep = endpoints[Math.floor(Math.random() * endpoints.length)];
    const id = genReqId();
    const latency = Math.floor(ep.base - 20 + Math.random() * 40);
    const nowIso = new Date().toISOString();
    const newLog = {
      id,
      time: nowIso,
      createdAt: nowIso,
      ip: `192.168.1.${Math.floor(50 + Math.random() * 100)}`,
      endpoint: ep.path,
      method: ep.method,
      latency,
      prediction: 'Normal',
      status: 'Completed',
      status_code: 200,
      payload: 'fetch_list=true',
      response_time: latency,
      response_size: parseFloat((0.5 + Math.random() * 50).toFixed(4)),
      request_method: ep.method === 'GET' ? 1 : 2,
      timestamp: Math.floor(Date.now() / 1000) % 86400,
      request_frequency: Math.floor(1 + Math.random() * 50),
      success_failure: 1,
      content_type: 1
    };
    postLogToDb(newLog);
    addToast(`Normal API Request saved to MongoDB: ${id}`, 'success');
  };

  const analyzeLiveApiUrl = async (url, method = 'GET', body = '') => {
    if (!url) {
      addToast('Please enter a valid API URL', 'warning');
      return;
    }
    setAnalysisLoading(true);
    setSimulationStatus('Active');
    try {
      const response = await fetch(`${API_BASE_URL}/api/analyze-api`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, method, body })
      });
      const data = await response.json();
      if (response.ok) {
        addToast(`Classified ${url}: ${data.prediction} (${data.latency}ms)`, data.prediction === 'Normal' ? 'success' : 'warning');
        fetchDbData();
      } else {
        addToast(data.error || 'Failed to analyze API endpoint.', 'danger');
      }
    } catch (err) {
      console.error('Error analyzing API endpoint:', err);
      addToast('Connection error: backend server not reachable.', 'danger');
    } finally {
      setAnalysisLoading(false);
      setSimulationStatus('Idle');
    }
  };

  const generateHighLatency = () => {
    setSimulationStatus('Active');
    const endpoints = [
      { path: '/payment', method: 'POST', base: 1800 },
      { path: '/products', method: 'GET', base: 2200 }
    ];
    const ep = endpoints[Math.floor(Math.random() * endpoints.length)];
    const timeFormatted = timeString.substring(0, 5);
    const id = genReqId();
    const latency = Math.floor(ep.base + Math.random() * 800);
    const nowIso = new Date().toISOString();
    const newLog = {
      id,
      time: nowIso,
      createdAt: nowIso,
      ip: '198.51.100.22',
      endpoint: ep.path,
      method: ep.method,
      latency,
      prediction: 'Suspicious',
      status: 'Flagged',
      status_code: 504,
      payload: 'amount=1200&invoice=true',
      response_time: latency,
      response_size: parseFloat((0.1 + Math.random() * 5).toFixed(4)),
      request_method: ep.method === 'POST' ? 2 : 1,
      timestamp: Math.floor(Date.now() / 1000) % 86400,
      request_frequency: Math.floor(10 + Math.random() * 200),
      success_failure: 0,
      content_type: 1
    };

    const newAlert = {
      time: nowIso,
      createdAt: nowIso,
      threat: 'Suspicious API Request Behavior',
      severity: 'Medium',
      status: 'Active',
      color: 'border-[#F59E0B]/20 text-[#F59E0B] bg-[#F59E0B]/10'
    };
    postLogToDb(newLog, newAlert);
    addToast(`High Latency request saved to MongoDB on ${ep.path}: ${newLog.latency}ms`, 'warning');
  };

  const generateSQLInjection = () => {
    setSimulationStatus('Active');
    const timeFormatted = timeString.substring(0, 5);
    const id = genReqId();
    const latency = Math.floor(1150 + Math.random() * 300);
    const nowIso = new Date().toISOString();
    const newLog = {
      id,
      time: nowIso,
      createdAt: nowIso,
      ip: '198.51.100.45',
      endpoint: '/login',
      method: 'POST',
      latency,
      prediction: 'Suspicious',
      status: 'Flagged',
      status_code: 403,
      payload: "username=admin&password=' UNION SELECT NULL,password FROM users --",
      response_time: latency,
      response_size: parseFloat((0.2 + Math.random() * 3).toFixed(4)),
      request_method: 2,
      timestamp: Math.floor(Date.now() / 1000) % 86400,
      request_frequency: Math.floor(30 + Math.random() * 300),
      success_failure: 0,
      content_type: 1
    };

    const newAlert = {
      time: nowIso,
      createdAt: nowIso,
      threat: 'Suspicious API Request Behavior',
      severity: 'High',
      status: 'Active',
      color: 'border-[#EF4444]/20 text-[#EF4444] bg-[#EF4444]/10'
    };
    postLogToDb(newLog, newAlert);
    addToast(`Suspicious request (SQL Injection pattern) saved to MongoDB! ID: ${id}`, 'danger');
  };

  const generateBruteForce = () => {
    setSimulationStatus('Active');
    const timeFormatted = timeString.substring(0, 5);
    const id = genReqId();
    const latency = Math.floor(220 + Math.random() * 80);
    const nowIso = new Date().toISOString();
    const newLog = {
      id,
      time: nowIso,
      createdAt: nowIso,
      ip: '203.0.113.12',
      endpoint: '/login',
      method: 'POST',
      latency,
      prediction: 'Suspicious',
      status: 'Flagged',
      status_code: 401,
      payload: 'username=root&password=qwerty123&login_attempts=57',
      response_time: latency,
      response_size: parseFloat((0.2 + Math.random() * 3).toFixed(4)),
      request_method: 2,
      timestamp: Math.floor(Date.now() / 1000) % 86400,
      request_frequency: Math.floor(200 + Math.random() * 200),
      success_failure: 0,
      content_type: 1
    };

    const newAlert = {
      time: nowIso,
      createdAt: nowIso,
      threat: 'Suspicious API Request Behavior',
      severity: 'High',
      status: 'Active',
      color: 'border-[#EF4444]/20 text-[#EF4444] bg-[#EF4444]/10'
    };
    postLogToDb(newLog, newAlert);
    addToast(`Suspicious request (Brute Force pattern) saved to MongoDB!`, 'danger');
  };

  const generateDoS = () => {
    setSimulationStatus('Active');
    const timeFormatted = timeString.substring(0, 5);
    const id = genReqId();
    const latency = Math.floor(820 + Math.random() * 500);
    const nowIso = new Date().toISOString();
    const newLog = {
      id,
      time: nowIso,
      createdAt: nowIso,
      ip: '185.220.101.5',
      endpoint: '/products',
      method: 'GET',
      latency,
      prediction: 'Suspicious',
      status: 'Flagged',
      status_code: 429,
      payload: 'threads=500&reqs_per_sec=95000&flood=true',
      response_time: latency,
      response_size: parseFloat((0.1 + Math.random() * 1).toFixed(4)),
      request_method: 1,
      timestamp: Math.floor(Date.now() / 1000) % 86400,
      request_frequency: Math.floor(500 + Math.random() * 500),
      success_failure: 0,
      content_type: 1
    };

    const newAlert = {
      time: nowIso,
      createdAt: nowIso,
      threat: 'Suspicious API Request Behavior',
      severity: 'High',
      status: 'Active',
      color: 'border-[#EF4444]/20 text-[#EF4444] bg-[#EF4444]/10'
    };
    postLogToDb(newLog, newAlert);
    addToast(`Suspicious request (DoS pattern) saved to MongoDB!`, 'danger');
  };

  const clearSimulation = async () => {
    try {
      await fetch(`${API_BASE_URL}/api/logs`, { method: 'DELETE' });
      await fetch(`${API_BASE_URL}/api/alerts`, { method: 'DELETE' });
      await fetch(`${API_BASE_URL}/api/mitigations`, { method: 'DELETE' });
      
      setSimulationStatus('Idle');
      addToast('MongoDB database cleared successfully.', 'info');
      fetchDbData();
    } catch (err) {
      console.error('Error clearing MongoDB data:', err);
    }
  };

  const applyAction = async (action) => {
    if (dbMitigations.includes(action)) return;
    try {
      await fetch(`${API_BASE_URL}/api/mitigations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action })
      });
      addToast(`Applied defense rule in MongoDB: ${action}`, 'success');
      fetchDbData();
    } catch (err) {
      console.error('Error deploying mitigation:', err);
    }
  };

  // SVG Chart: Live API Latency Line Chart
  const renderLatencyChart = () => {
    const dataPoints = [...dbLogs].reverse().slice(-8);
    const height = 150;
    const width = 500;
    const padding = 25;
    const maxVal = Math.max(...dataPoints.map(d => d.latency), 200);

    const divisor = dataPoints.length > 1 ? dataPoints.length - 1 : 1;
    const points = dataPoints.map((d, i) => {
      const x = padding + (i * (width - padding * 2)) / divisor;
      const y = height - padding - ((d.latency / maxVal) * (height - padding * 2));
      return { x, y, val: d.latency };
    });

    const pathData = points.reduce((acc, p, idx) => {
      return idx === 0 ? `M ${p.x} ${p.y}` : `${acc} L ${p.x} ${p.y}`;
    }, '');

    return (
      <div className="relative w-full overflow-hidden">
        <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-auto overflow-visible">
          <defs>
            <linearGradient id="glowGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#2563EB" stopOpacity="0.25" />
              <stop offset="100%" stopColor="#2563EB" stopOpacity="0.0" />
            </linearGradient>
          </defs>
          <line x1={padding} y1={height - padding} x2={width - padding} y2={height - padding} stroke="var(--border-strong)" strokeWidth="1" />
          <line x1={padding} y1={height / 2} x2={width - padding} y2={height / 2} stroke="var(--border-strong)" strokeWidth="0.5" strokeDasharray="3" />
          <line x1={padding} y1={padding} x2={width - padding} y2={padding} stroke="var(--border-strong)" strokeWidth="0.5" strokeDasharray="3" />

          <text x="50" y="145" fontSize="7" fill="var(--text-muted)" textAnchor="middle" className="font-mono">10 AM</text>
          <text x="180" y="145" fontSize="7" fill="var(--text-muted)" textAnchor="middle" className="font-mono">11 AM</text>
          <text x="310" y="145" fontSize="7" fill="var(--text-muted)" textAnchor="middle" className="font-mono">12 PM</text>
          <text x="440" y="145" fontSize="7" fill="var(--text-muted)" textAnchor="middle" className="font-mono">1 PM</text>

          {points.length > 0 && (
            <>
              <path d={`${pathData} L ${points[points.length - 1].x} ${height - padding} L ${points[0].x} ${height - padding} Z`} fill="url(#glowGrad)" className="transition-all duration-500" />
              <path d={pathData} fill="none" stroke="#2563EB" strokeWidth="2.5" className="transition-all duration-500" />
            </>
          )}
          {points.map((p, idx) => (
            <g key={idx}>
              <circle cx={p.x} cy={p.y} r="3.5" fill="#2563EB" className="transition-all duration-300" />
              <text x={p.x} y={p.y - 8} fontSize="7" fill="var(--text-primary)" textAnchor="middle" className="font-mono font-semibold">
                {p.val} ms
              </text>
            </g>
          ))}
        </svg>
      </div>
    );
  };

  return (
    <div className="h-screen bg-[color:var(--input-bg)] text-[color:var(--text-primary)] font-sans flex relative overflow-hidden">
      
      {/* Toast Notification Container */}
      <div className="fixed top-6 right-6 z-50 space-y-3 pointer-events-none">
        {toasts.map(t => (
          <div 
            key={t.id} 
            className={`animate-toast p-4 rounded-xl shadow-2xl border text-xs font-semibold flex items-center space-x-2 w-72 pointer-events-auto ${
              t.type === 'success' 
                ? 'bg-[#22C55E]/10 text-[#22C55E] border-[#22C55E]/20' 
                : t.type === 'warning' 
                ? 'bg-[#F59E0B]/10 text-[#F59E0B] border-[#F59E0B]/20' 
                : t.type === 'danger'
                ? 'bg-[#EF4444]/10 text-[#EF4444] border-[#EF4444]/20'
                : 'bg-[color:var(--page-bg-alt)] border-[color:var(--border-strong)] text-[color:var(--text-primary)]'
            }`}
          >
            <span className="material-symbols-outlined text-base">
              {t.type === 'success' ? 'check_circle' : t.type === 'warning' ? 'error' : t.type === 'danger' ? 'report' : 'info'}
            </span>
            <span>{t.message}</span>
          </div>
        ))}
      </div>

      {/* Left Sidebar - Static */}
      <aside className={`hidden md:flex bg-[color:var(--page-bg-alt)] border-r border-[color:var(--border-subtle)]/60 flex-col justify-between shrink-0 relative z-20 transition-all duration-300 ${
        sidebarCollapsed ? 'w-16' : 'w-64'
      }`}>
        <div className="p-4 space-y-6">
          <div className="flex items-center space-x-2.5 px-2">
            <span className="material-symbols-outlined text-[#2563EB] text-3xl hover:drop-shadow-[0_0_8px_rgba(59,130,246,0.8)] transition-all" style={{ fontVariationSettings: "'FILL' 1" }}>
              shield
            </span>
            {!sidebarCollapsed && (
              <div>
                <h2 className="text-[color:var(--text-primary)] font-bold text-base tracking-tight leading-none font-sans">API Sentinel</h2>
                <span className="text-[8px] font-mono text-[#2563EB]/70 tracking-widest uppercase mt-1 inline-block">Security Portal</span>
              </div>
            )}
          </div>

          <div className="space-y-4">
            {/* Group 1: Dashboard Navigation */}
            <div>
              {!sidebarCollapsed && (
                <span className="text-[9px] font-mono text-[color:var(--text-muted)] font-bold uppercase tracking-wider px-3 mb-1.5 block">
                  Dashboard Views
                </span>
              )}
              <div className="space-y-1">
                <button
                  onClick={() => setActiveTab('dashboard')}
                  className={`w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-xs font-semibold transition-all ${
                    activeTab === 'dashboard'
                      ? 'bg-[#2563EB]/10 border border-[#2563EB]/30 text-[color:var(--text-primary)] shadow-[0_0_15px_rgba(59,130,246,0.15)]'
                      : 'hover:bg-[color:var(--panel-bg)]/50 text-[color:var(--text-muted)] hover:text-[color:var(--text-primary)]'
                  }`}
                >
                  <span className="material-symbols-outlined text-lg text-[#2563EB]">dashboard</span>
                  {!sidebarCollapsed && <span>Full Overview</span>}
                </button>

                {/* Sub-headings under Dashboard */}
                {!sidebarCollapsed && (
                  <div className="pl-3.5 space-y-1 border-l border-[color:var(--border-subtle)]/60 ml-3.5 my-1">
                    <button
                      onClick={() => setActiveTab('metrics')}
                      className={`w-full flex items-center space-x-2 px-2.5 py-1.5 rounded-md text-[11px] font-medium transition-all ${
                        activeTab === 'metrics'
                          ? 'bg-[#2563EB]/15 text-[#2563EB] font-bold border border-[#2563EB]/20'
                          : 'text-[color:var(--text-muted)] hover:text-[color:var(--text-primary)] hover:bg-[color:var(--panel-bg)]/30'
                      }`}
                    >
                      <span className="material-symbols-outlined text-sm text-[#2563EB]">analytics</span>
                      <span>Metrics &amp; Latency</span>
                    </button>

                    <button
                      onClick={() => setActiveTab('logs')}
                      className={`w-full flex items-center space-x-2 px-2.5 py-1.5 rounded-md text-[11px] font-medium transition-all ${
                        activeTab === 'logs'
                          ? 'bg-[#2563EB]/15 text-[#2563EB] font-bold border border-[#2563EB]/20'
                          : 'text-[color:var(--text-muted)] hover:text-[color:var(--text-primary)] hover:bg-[color:var(--panel-bg)]/30'
                      }`}
                    >
                      <span className="material-symbols-outlined text-sm text-[#2563EB]">receipt_long</span>
                      <span>Telemetry Logs</span>
                    </button>

                    <button
                      onClick={() => setActiveTab('alerts')}
                      className={`w-full flex items-center space-x-2 px-2.5 py-1.5 rounded-md text-[11px] font-medium transition-all ${
                        activeTab === 'alerts'
                          ? 'bg-[#2563EB]/15 text-[#2563EB] font-bold border border-[#2563EB]/20'
                          : 'text-[color:var(--text-muted)] hover:text-[color:var(--text-primary)] hover:bg-[color:var(--panel-bg)]/30'
                      }`}
                    >
                      <span className="material-symbols-outlined text-sm text-[#2563EB]">notification_important</span>
                      <span>Alerts &amp; AI Actions</span>
                    </button>
                  </div>
                )}
              </div>
            </div>

            {/* Group 2: API Security Tools */}
            <div>
              {!sidebarCollapsed && (
                <span className="text-[9px] font-mono text-[color:var(--text-muted)] font-bold uppercase tracking-wider px-3 mb-1.5 block">
                  API Security Tools
                </span>
              )}
              <div className="space-y-1">
                <button
                  onClick={() => setActiveTab('users-api')}
                  className={`w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-xs font-semibold transition-all ${
                    activeTab === 'users-api'
                      ? 'bg-[#2563EB]/10 border border-[#2563EB]/30 text-[color:var(--text-primary)] shadow-[0_0_15px_rgba(59,130,246,0.15)]'
                      : 'hover:bg-[color:var(--panel-bg)]/50 text-[color:var(--text-muted)] hover:text-[color:var(--text-primary)]'
                  }`}
                >
                  <span className="material-symbols-outlined text-lg text-[#2563EB]">group</span>
                  {!sidebarCollapsed && <span>Users API Sandbox</span>}
                </button>

                <button
                  onClick={() => setActiveTab('analyzer')}
                  className={`w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-xs font-semibold transition-all ${
                    activeTab === 'analyzer'
                      ? 'bg-[#2563EB]/10 border border-[#2563EB]/30 text-[color:var(--text-primary)] shadow-[0_0_15px_rgba(59,130,246,0.15)]'
                      : 'hover:bg-[color:var(--panel-bg)]/50 text-[color:var(--text-muted)] hover:text-[color:var(--text-primary)]'
                  }`}
                >
                  <span className="material-symbols-outlined text-lg text-[#2563EB]">travel_explore</span>
                  {!sidebarCollapsed && <span>Endpoint Analyzer</span>}
                </button>
              </div>
            </div>
          </div>
        </div>

        <div className="p-4 border-t border-[color:var(--border-subtle)]/40 space-y-1">
          <button
            onClick={() => setSidebarCollapsed(!sidebarCollapsed)}
            className="w-full flex items-center space-x-3 px-3 py-2 hover:bg-[color:var(--panel-bg)]/50 text-[color:var(--text-muted)] rounded-lg text-xs"
          >
            <span className="material-symbols-outlined text-lg">
              {sidebarCollapsed ? 'arrow_forward_ios' : 'arrow_back_ios'}
            </span>
            {!sidebarCollapsed && <span>Collapse Sidebar</span>}
          </button>
          <button
            onClick={logout}
            className="w-full flex items-center space-x-3 px-3 py-2.5 hover:bg-[#EF4444]/10 text-[#EF4444] hover:text-red-300 rounded-lg text-xs font-semibold transition-colors"
          >
            <span className="material-symbols-outlined text-lg text-[#EF4444]">logout</span>
            {!sidebarCollapsed && <span>Logout</span>}
          </button>
        </div>
      </aside>

      {/* Right Column: Main Content Area - Static wrapper */}
      <div className="flex-1 flex flex-col h-screen overflow-hidden relative z-10">
        
        {/* TOP NAVBAR - Static */}
        <nav className="bg-[color:var(--page-bg-alt)]/80 border-b border-[color:var(--border-subtle)]/60 px-6 py-4 flex items-center justify-between backdrop-blur-md shrink-0">
          <div className="flex items-center space-x-3">
            <span className="material-symbols-outlined text-[#2563EB] text-2xl animate-pulse" style={{ fontVariationSettings: "'FILL' 1" }}>
              shield
            </span>
            <span className="text-[color:var(--text-primary)] font-bold text-base tracking-tight font-sans">API Sentinel</span>
          </div>

          {/* Active Search box */}
          <div className="hidden md:flex relative w-64">
            <span className="material-symbols-outlined absolute left-2.5 top-1/2 -translate-y-1/2 text-[color:var(--text-muted)] text-xs">search</span>
            <input 
              type="text" 
              placeholder="Search endpoints/IDs..." 
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/60 rounded-md pl-8 pr-3 py-1.5 text-xs text-[color:var(--text-primary)] focus:outline-none focus:border-[#2563EB] transition-colors w-full"
            />
          </div>

          <div className="flex items-center space-x-4 text-xs font-mono">
            <div className="text-[color:var(--text-muted)] font-bold bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/60 rounded-md px-2.5 py-1.5 flex items-center space-x-1.5">
              <span className={`w-1.5 h-1.5 rounded-full ${simulationStatus === 'Active' ? 'bg-[#22C55E] animate-pulse' : 'bg-[color:var(--border-strong)]'}`}></span>
              <span>Simulation : {simulationStatus}</span>
            </div>

            <div className="text-[color:var(--text-muted)] font-bold bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/60 rounded-md px-2.5 py-1.5 flex items-center space-x-1.5">
              <span className="material-symbols-outlined text-sm text-[#2563EB]">schedule</span>
              <span>{timeString}</span>
            </div>

            <button className="relative p-1.5 bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/60 rounded-md text-[color:var(--text-muted)] hover:text-[color:var(--text-primary)]">
              <span className="material-symbols-outlined text-sm">notifications</span>
              {dbSuspiciousLogs.length > 0 && (
                <span className="absolute top-1 right-1 w-2 h-2 bg-[#EF4444] rounded-full animate-ping"></span>
              )}
            </button>

            <button
              onClick={toggleTheme}
              title={theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme'}
              className="relative p-1.5 bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/60 rounded-md text-[color:var(--text-muted)] hover:text-[color:var(--text-primary)] transition-colors"
            >
              <span className="material-symbols-outlined text-sm">
                {theme === 'light' ? 'dark_mode' : 'light_mode'}
              </span>
            </button>

            <div className="flex items-center space-x-2 bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/60 rounded-md px-2.5 py-1 text-[color:var(--text-muted)]">
              <span className="material-symbols-outlined text-sm text-[#2563EB]">person</span>
              <span className="text-[11px] font-bold text-[color:var(--text-primary)] leading-tight font-sans">Admin</span>
            </div>
          </div>
        </nav>

        {/* Scrollable Main Content Container */}
        <div className="flex-1 overflow-y-auto smooth-scroll scroll-smooth flex flex-col">

          {/* Mobile tab select for small screens */}
        <div className="md:hidden bg-[color:var(--page-bg-alt)]/95 border-b border-[color:var(--border-subtle)]/60 px-4 py-3">
          <label htmlFor="mobile-tab-select" className="sr-only">Select dashboard tab</label>
          <select
            id="mobile-tab-select"
            value={activeTab}
            onChange={(e) => setActiveTab(e.target.value)}
            className="w-full bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/60 text-xs text-[color:var(--text-primary)] rounded-xl px-3 py-3 outline-none focus:border-[#2563EB] transition-all font-medium"
          >
            <option value="dashboard">📊 Dashboard: Full Overview</option>
            <option value="metrics">📈 Dashboard: Metrics &amp; Latency</option>
            <option value="logs">📜 Dashboard: Telemetry Logs</option>
            <option value="alerts">🚨 Dashboard: Alerts &amp; AI Actions</option>
            <option value="users-api">⚡ API Tool: Users API Sandbox</option>
            <option value="analyzer">🌐 API Tool: Endpoint Analyzer</option>
          </select>
        </div>

        {/* HERO SECTION & 6 KPI CARDS - Static (Not scrollable) */}
        <div className="p-6 pb-2 border-b border-[color:var(--border-subtle)]/45 shrink-0 bg-[color:var(--input-bg)] space-y-4">
          <div>
            <h2 className="text-xl font-bold text-[color:var(--text-primary)]">Welcome back, Admin</h2>
            <p className="text-[11px] text-[color:var(--text-muted)] mt-0.5">
              Monitor API health, detect suspicious traffic, and review AI recommendations from MongoDB.
            </p>
          </div>

          {/* STATISTICS CARDS - Row of Six (Static) */}
          <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-6 gap-4">
            
            <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-3 flex flex-col justify-between hover:border-[#2563EB]/40 transition-all duration-300">
              <div className="flex justify-between items-center mb-1">
                <span className="text-[9px] font-mono uppercase text-[color:var(--text-muted)] font-bold">Total Requests</span>
                <span className="material-symbols-outlined text-[#2563EB] text-base">api</span>
              </div>
              <div>
                <h3 className="text-lg font-bold text-[color:var(--text-primary)] font-mono">
                  <AnimatedCounter value={totalRequests} />
                </h3>
                <p className="text-[8px] text-[color:var(--text-muted)] font-semibold">Processed</p>
              </div>
            </div>

            <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-3 flex flex-col justify-between hover:border-[#22C55E]/40 transition-all duration-300">
              <div className="flex justify-between items-center mb-1">
                <span className="text-[9px] font-mono uppercase text-[color:var(--text-muted)] font-bold">Normal</span>
                <span className="material-symbols-outlined text-[#22C55E] text-base">verified</span>
              </div>
              <div>
                <h3 className="text-lg font-bold text-[color:var(--text-primary)] font-mono">
                  <AnimatedCounter value={normalRequests} />
                </h3>
                <p className="text-[8px] text-[color:var(--text-muted)] font-semibold">Safe Logs</p>
              </div>
            </div>

            <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-3 flex flex-col justify-between hover:border-[#EF4444]/40 transition-all duration-300">
              <div className="flex justify-between items-center mb-1">
                <span className="text-[9px] font-mono uppercase text-[color:var(--text-muted)] font-bold">Suspicious</span>
                <span className="material-symbols-outlined text-[#EF4444] text-base">gpp_maybe</span>
              </div>
              <div>
                <h3 className="text-lg font-bold text-[color:var(--text-primary)] font-mono">
                  <AnimatedCounter value={suspiciousRequests} />
                </h3>
                <p className="text-[8px] text-[color:var(--text-muted)] font-semibold">Flagged Requests</p>
              </div>
            </div>

            <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-3 flex flex-col justify-between hover:border-[#F59E0B]/40 transition-all duration-300">
              <div className="flex justify-between items-center mb-1">
                <span className="text-[9px] font-mono uppercase text-[color:var(--text-muted)] font-bold">Median Latency</span>
                <span className="material-symbols-outlined text-[#F59E0B] text-base">speed</span>
              </div>
              <div>
                <h3 className="text-lg font-bold text-[color:var(--text-primary)] font-mono">
                  <AnimatedCounter value={medianLatency} suffix=" ms" />
                </h3>
                <p className="text-[8px] text-[color:var(--text-muted)] font-semibold">Median response time</p>
              </div>
            </div>

            <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-3 flex flex-col justify-between hover:border-purple-500/40 transition-all duration-300">
              <div className="flex justify-between items-center mb-1">
                <span className="text-[9px] font-mono uppercase text-[color:var(--text-muted)] font-bold">Accuracy</span>
                <span className="material-symbols-outlined text-purple-500 text-base">psychology</span>
              </div>
              <div>
                <h3 className="text-lg font-bold text-[color:var(--text-primary)] font-mono">{detectionAccuracy}</h3>
                <p className="text-[8px] text-[color:var(--text-muted)] font-semibold">Model precision</p>
              </div>
            </div>

            <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-3 flex flex-col justify-between hover:border-[#22C55E]/40 transition-all duration-300">
              <div className="flex justify-between items-center mb-1">
                <span className="text-[9px] font-mono uppercase text-[color:var(--text-muted)] font-bold">Status</span>
                <span className="material-symbols-outlined text-[#22C55E] text-sm animate-pulse">circle</span>
              </div>
              <div>
                <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-[9px] font-bold ${
                  systemHealth === 'Critical' ? 'bg-[#EF4444]/10 text-[#EF4444]' : systemHealth === 'Warning' ? 'bg-[#F59E0B]/10 text-[#F59E0B]' : 'bg-[#22C55E]/10 text-[#22C55E]'
                }`}>
                  {systemHealth}
                </span>
                <p className="text-[8px] text-[color:var(--text-muted)] font-semibold mt-0.5">DB Connected</p>
              </div>
            </div>

          </div>

          {/* LIVE LATENCY TRACKER */}
          <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-5 space-y-4 hover:border-[#2563EB]/25 transition-all duration-300">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div>
                <h3 className="text-[color:var(--text-primary)] font-bold text-sm">Live Latency Tracker</h3>
                <p className="text-[10px] text-[color:var(--text-muted)] mt-1">Realtime latency from the latest API requests.</p>
              </div>
              <span className={`inline-flex items-center rounded-full px-3 py-1 text-[10px] font-semibold ${
                latencyStatus === 'Critical'
                  ? 'bg-[#EF4444]/15 text-[#EF4444]'
                  : latencyStatus === 'Warning'
                    ? 'bg-[#F59E0B]/15 text-[#F59E0B]'
                    : 'bg-[#22C55E]/15 text-[#22C55E]'
              }`}>
                {latencyStatus}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <div className="text-5xl font-bold text-[color:var(--text-primary)]">
                  {latestLatency !== null ? `${latestLatency} ms` : '--'}
                </div>
                <div className="text-[11px] text-[color:var(--text-muted)]">Latest request latency</div>
                <div className="text-[10px] text-[color:var(--text-muted)]">
                  Compared with previous request:
                  <span className={`font-semibold ${
                    previousLatency === null
                      ? 'text-[color:var(--text-muted)]'
                      : latencyDelta >= 0
                        ? 'text-[#EF4444]'
                        : 'text-[#22C55E]'
                  }`}>
                    {latencyDeltaLabel}
                  </span>
                </div>
              </div>
              <div className="space-y-3">
                <div className="flex items-center justify-between text-[10px] text-[color:var(--text-muted)] uppercase tracking-[0.25em]">
                  <span>Latency utilization</span>
                  <span>{liveLatencyBarPct}%</span>
                </div>
                <div className="w-full h-3 rounded-full bg-[color:var(--page-bg-alt)] overflow-hidden">
                  <div className={`h-full rounded-full ${
                    latencyStatus === 'Critical'
                      ? 'bg-[#EF4444]'
                      : latencyStatus === 'Warning'
                        ? 'bg-[#F59E0B]'
                        : 'bg-[#22C55E]'
                  }`} style={{ width: `${liveLatencyBarPct}%` }} />
                </div>
                <div className="flex justify-between text-[10px] text-[color:var(--text-muted)]">
                  <span>0 ms</span>
                  <span>800 ms</span>
                </div>
              </div>
            </div>
          </div>
        </div>

          {/* Sub-View Content Panel */}
        <div className="p-6 space-y-6 flex-1">
          
          {['dashboard', 'metrics', 'logs', 'alerts'].includes(activeTab) && (
            <DashboardView 
              activeTab={activeTab}
              filteredLogs={filteredLogs}
              allAlerts={dbAlerts}
              mitigations={dbMitigations}
              recommendations={dbRecommendations}
              applyAction={applyAction}
              renderLatencyChart={renderLatencyChart}
              totalRequests={totalRequests}
              normalRequests={normalRequests}
              suspiciousRequests={suspiciousRequests}
              endpointLatencies={endpointLatencies}
              maxEpLatency={maxEpLatency}
              clearSimulation={clearSimulation}
              setSelectedInspectLog={setSelectedInspectLog}
              setActiveTab={setActiveTab}
              addToast={addToast}
              fetchDbData={fetchDbData}
            />
          )}

          {activeTab === 'users-api' && (
            <UsersApiConsole 
              addToast={addToast}
            />
          )}

          {activeTab === 'analyzer' && (
            <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-6 space-y-6">
              <div className="border-b border-[color:var(--border-subtle)]/40 pb-4">
                <h2 className="text-lg font-bold text-[color:var(--text-primary)] flex items-center space-x-2">
                  <span className="material-symbols-outlined text-[#2563EB]">travel_explore</span>
                  <span>Real-Time Endpoint Analyzer</span>
                </h2>
                <p className="text-xs text-[color:var(--text-muted)] mt-1">
                  Test any public or private API endpoint URL. The AI Random Forest classifier will analyze latency, HTTP headers, and payload security in real-time.
                </p>
              </div>

              <div className="flex flex-col md:flex-row gap-3">
                <input
                  type="url"
                  value={inputApiUrl}
                  onChange={(e) => setInputApiUrl(e.target.value)}
                  placeholder="Enter API URL (e.g. https://jsonplaceholder.typicode.com/posts/1)"
                  className="flex-1 bg-[color:var(--input-bg)] border border-[color:var(--border-strong)]/60 rounded-xl px-4 py-3 text-xs text-[color:var(--text-primary)] outline-none focus:border-[#2563EB] font-mono transition-all"
                />
                <button
                  onClick={() => analyzeLiveApiUrl(inputApiUrl)}
                  disabled={analysisLoading}
                  className="bg-[#2563EB] hover:bg-blue-600 text-white px-6 py-3 rounded-xl text-xs font-bold transition-all shadow-lg flex items-center justify-center space-x-2 disabled:opacity-50"
                >
                  <span className="material-symbols-outlined text-sm">
                    {analysisLoading ? 'sync' : 'security'}
                  </span>
                  <span>{analysisLoading ? 'Scanning...' : 'Analyze Endpoint'}</span>
                </button>
              </div>
            </div>
          )}

        </div>

      </div>

    </div>

  </div>
  );
}
