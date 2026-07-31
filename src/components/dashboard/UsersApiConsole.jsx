import React, { useState } from 'react';

export default function UsersApiConsole({ addToast }) {
  const API_BASE_URL = import.meta.env.VITE_API_URL || (typeof window !== 'undefined' && (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') ? 'http://localhost:5000' : '');

  const [analyzeUrl, setAnalyzeUrl] = useState(`${API_BASE_URL}/api/users`);
  const [analyzeMethod, setAnalyzeMethod] = useState('GET');
  const [analyzeBody, setAnalyzeBody] = useState('');
  const [analyzeLoading, setAnalyzeLoading] = useState(false);
  const [analyzeResult, setAnalyzeResult] = useState(null);

  const presets = [
    {
      label: 'Normal: List Users',
      method: 'GET',
      url: `${API_BASE_URL}/api/users`,
      body: '',
      isAttack: false
    },
    {
      label: 'Normal: Create User',
      method: 'POST',
      url: `${API_BASE_URL}/api/users`,
      body: JSON.stringify({ name: 'Alice', role: 'developer' }, null, 2),
      isAttack: false
    },
    {
      label: 'Normal: Update User',
      method: 'PUT',
      url: `${API_BASE_URL}/api/users/1`,
      body: JSON.stringify({ name: 'Nivesh', role: 'guide' }, null, 2),
      isAttack: false
    },
    {
      label: 'Attack: SQL Injection',
      method: 'GET',
      url: `${API_BASE_URL}/api/users?id=${encodeURIComponent("1' OR '1'='1")}`,
      body: '',
      isAttack: true
    },
    {
      label: 'Attack: Path Traversal',
      method: 'GET',
      url: `${API_BASE_URL}/api/users/${encodeURIComponent('../../../../etc/passwd')}`,
      body: '',
      isAttack: true
    },
    {
      label: 'Attack: XSS payload',
      method: 'POST',
      url: `${API_BASE_URL}/api/users`,
      body: JSON.stringify({ name: '<script>alert("xss")</script>', role: 'student' }, null, 2),
      isAttack: true
    },
    {
      label: 'Attack: Privilege Escalation',
      method: 'PUT',
      url: `${API_BASE_URL}/api/users/1`,
      body: JSON.stringify({ role: "admin' -- " }, null, 2),
      isAttack: true
    }
  ];

  const applyPreset = (preset) => {
    setAnalyzeMethod(preset.method);
    setAnalyzeUrl(preset.url);
    setAnalyzeBody(preset.body);
    setAnalyzeResult(null);
  };

  const runAnalysis = async () => {
    if (!analyzeUrl.trim()) {
      addToast('Enter a URL to send traffic to.', 'warning');
      return;
    }
    setAnalyzeLoading(true);
    setAnalyzeResult(null);
    try {
      const targetUrl = analyzeUrl.trim();
      const isPublicExternalUrl = (targetUrl.startsWith('http://') || targetUrl.startsWith('https://')) && 
        !targetUrl.includes('/api/users') && 
        !targetUrl.includes('localhost:5000/api/') && 
        (typeof window !== 'undefined' ? !targetUrl.includes(window.location.host + '/api/users') : true);

      let res, data;

      if (isPublicExternalUrl) {
        // Public API URL -> Send to serverless backend analyze-api endpoint to bypass CORS and analyze ML metrics
        res = await fetch(`${API_BASE_URL}/api/analyze-api`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            url: targetUrl,
            method: analyzeMethod,
            body: analyzeBody.trim()
          })
        });
        data = await res.json();
      } else {
        // Private Created User API call (/api/users)
        const options = {
          method: analyzeMethod,
          headers: { 'Content-Type': 'application/json' },
        };
        if (analyzeMethod === 'POST' || analyzeMethod === 'PUT') {
          try {
            if (analyzeBody.trim()) {
              JSON.parse(analyzeBody.trim());
            }
            options.body = analyzeBody.trim();
          } catch (e) {
            addToast('Invalid JSON in request body.', 'warning');
            setAnalyzeLoading(false);
            return;
          }
        }
        res = await fetch(targetUrl, options);
        data = await res.json();
      }

      setAnalyzeResult({
        ok: res.ok,
        status: res.status,
        ...data
      });

      const isBlocked = data.prediction === 'Suspicious' || res.status === 403;
      addToast(
        isBlocked 
          ? `Attack Blocked! Model prediction: ${data.prediction || 'Suspicious'}` 
          : `Request Completed. Model prediction: ${data.prediction || 'Normal'}`,
        isBlocked ? 'danger' : 'success'
      );
    } catch (err) {
      setAnalyzeResult({ 
        ok: false, 
        error: `Could not connect to the API. (${err.message})` 
      });
      addToast('Connection error: server not reachable.', 'danger');
    } finally {
      setAnalyzeLoading(false);
    }
  };

  const hasResult = analyzeResult !== null;
  const isSuspicious = hasResult && (analyzeResult.prediction === 'Suspicious' || analyzeResult.status === 403);
  const isNormal = hasResult && !isSuspicious && analyzeResult.prediction === 'Normal';

  return (
    <div className="space-y-6">
      
      {/* Introduction Banner */}
      <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-5 space-y-2">
        <h2 className="text-base font-bold text-[color:var(--text-primary)] flex items-center gap-2">
          <span className="material-symbols-outlined text-[#2563EB]">security</span>
          <span>Unified User API Console & Security Firewall</span>
        </h2>
        <p className="text-xs text-[color:var(--text-muted)] leading-relaxed">
          This unified console allows you to send real HTTP requests to the User API. 
          The backend runs predictions with the trained <strong>Random Forest AI Classifier</strong>. 
          If a threat is detected, it is immediately blocked at the server level and returned as an attack.
        </p>
      </div>

      {/* Main Console Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Input & Preset Panel */}
        <div className="lg:col-span-2 bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-6 space-y-4 shadow-[0_0_20px_rgba(59,130,246,0.03)]">
          <div className="border-b border-[color:var(--border-subtle)]/40 pb-2">
            <h3 className="text-sm font-bold text-[color:var(--text-primary)]">Construct HTTP Request</h3>
            <p className="text-[10px] text-[color:var(--text-muted)]">Configure parameters or select a quick-test preset below.</p>
          </div>

          {/* Quick Presets */}
          <div className="space-y-2">
            <label className="text-[10px] uppercase font-bold text-[color:var(--text-muted)] block">Quick-Test Presets</label>
            <div className="flex flex-wrap gap-2">
              {presets.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  onClick={() => applyPreset(preset)}
                  disabled={analyzeLoading}
                  className={`text-[10px] font-bold px-2.5 py-1.5 rounded-md border transition-all cursor-pointer ${
                    preset.isAttack 
                      ? 'border-[#EF4444]/30 bg-[#EF4444]/5 text-[#EF4444] hover:bg-[#EF4444]/10' 
                      : 'border-[#22C55E]/30 bg-[#22C55E]/5 text-[#22C55E] hover:bg-[#22C55E]/10'
                  } disabled:opacity-50`}
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </div>

          {/* Method & URL inputs */}
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="w-full sm:w-32">
              <label className="text-[10px] uppercase font-bold text-[color:var(--text-muted)] block mb-1">Method</label>
              <select
                value={analyzeMethod}
                onChange={(e) => setAnalyzeMethod(e.target.value)}
                disabled={analyzeLoading}
                className="w-full bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/60 rounded-lg px-3 py-2 text-xs font-bold text-[color:var(--text-primary)] focus:outline-none disabled:opacity-50 cursor-pointer"
              >
                <option value="GET">GET</option>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="DELETE">DELETE</option>
              </select>
            </div>

            <div className="flex-1">
              <label className="text-[10px] uppercase font-bold text-[color:var(--text-muted)] block mb-1">User API Request URL</label>
              <input
                type="text"
                value={analyzeUrl}
                onChange={(e) => setAnalyzeUrl(e.target.value)}
                disabled={analyzeLoading}
                placeholder="http://localhost:5000/api/users"
                className="w-full bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/60 rounded-lg px-4 py-2 text-xs text-[color:var(--text-primary)] font-mono focus:outline-none focus:border-[#2563EB] disabled:opacity-50"
              />
            </div>
          </div>

          {/* JSON Body */}
          {(analyzeMethod === 'POST' || analyzeMethod === 'PUT') && (
            <div className="space-y-1">
              <label className="text-[10px] uppercase font-bold text-[color:var(--text-muted)] block">Request Body (JSON)</label>
              <textarea
                value={analyzeBody}
                onChange={(e) => setAnalyzeBody(e.target.value)}
                disabled={analyzeLoading}
                rows={4}
                placeholder='{ "name": "Alice", "role": "developer" }'
                className="w-full bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/60 rounded-lg px-3 py-2 text-xs font-mono text-[color:var(--text-primary)] focus:outline-none focus:border-[#2563EB] disabled:opacity-50"
              />
            </div>
          )}

          {/* Action button */}
          <button
            onClick={runAnalysis}
            disabled={analyzeLoading}
            className="w-full sm:w-auto bg-[#2563EB] hover:bg-blue-700 disabled:bg-blue-900/40 disabled:text-blue-300 text-white font-semibold text-xs px-6 py-2.5 rounded-lg flex items-center justify-center gap-2 transition-all cursor-pointer hover:shadow-[0_0_12px_rgba(37,99,235,0.3)]"
          >
            {analyzeLoading ? (
              <>
                <span className="material-symbols-outlined text-sm animate-spin">sync</span>
                <span>Processing &amp; Predicting...</span>
              </>
            ) : (
              <>
                <span className="material-symbols-outlined text-sm">bolt</span>
                <span>Send Request &amp; Predict</span>
              </>
            )}
          </button>
        </div>

        {/* Right Output & Classification Banner Panel */}
        <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-6 space-y-4 flex flex-col justify-between">
          <div className="space-y-4">
            <div className="border-b border-[color:var(--border-subtle)]/40 pb-2">
              <h3 className="text-sm font-bold text-[color:var(--text-primary)]">Security Analysis</h3>
              <p className="text-[10px] text-[color:var(--text-muted)]">Classifier decision output will display here.</p>
            </div>

            {/* Empty State */}
            {!hasResult && (
              <div className="flex flex-col items-center justify-center py-10 text-center text-[color:var(--text-muted)] space-y-2">
                <span className="material-symbols-outlined text-3xl opacity-40">shield_lock</span>
                <p className="text-xs">No active analysis. Construct a request and hit execute.</p>
              </div>
            )}

            {/* Error Message */}
            {hasResult && analyzeResult.error && (
              <div className="bg-[#EF4444]/10 border border-[#EF4444]/30 rounded-xl p-4 text-xs text-[#EF4444] space-y-1">
                <p className="font-bold flex items-center gap-1.5">
                  <span className="material-symbols-outlined text-sm">error</span>
                  <span>Execution Failed</span>
                </p>
                <p>{analyzeResult.error}</p>
              </div>
            )}

            {/* SAFE / NORMAL BANNER */}
            {isNormal && (
              <div className="bg-[#22C55E]/10 border border-[#22C55E]/30 rounded-xl p-4 space-y-2">
                <div className="flex items-center gap-2 text-[#22C55E] font-bold text-xs">
                  <span className="material-symbols-outlined text-base">verified</span>
                  <span>MODEL PREDICTION: SAFE</span>
                </div>
                <div className="text-[10px] text-[color:var(--text-muted)] space-y-1 font-mono">
                  <p>Classification: <span className="text-[#22C55E] font-bold">Normal</span></p>
                  <p>Response Latency: <span className="text-[color:var(--text-primary)] font-bold">{analyzeResult.latency} ms</span></p>
                  <p>Log Ingested ID: <span className="text-[color:var(--text-primary)] font-bold">{analyzeResult.log_id}</span></p>
                  <p>HTTP Status: <span className="text-[color:var(--text-primary)] font-bold">{analyzeResult.status}</span></p>
                </div>
              </div>
            )}

            {/* ATTACK / BLOCKED BANNER */}
            {isSuspicious && (
              <div className="bg-[#EF4444]/10 border border-[#EF4444]/30 rounded-xl p-4 space-y-3">
                <div className="flex items-center gap-2 text-[#EF4444] font-bold text-xs">
                  <span className="material-symbols-outlined text-base">gpp_bad</span>
                  <span>MODEL PREDICTION: ATTACK BLOCKED</span>
                </div>
                <div className="text-[10px] text-[color:var(--text-muted)] space-y-1 font-mono">
                  <p>Classification: <span className="text-[#EF4444] font-bold">Suspicious (Attack)</span></p>
                  <p>HTTP Status: <span className="text-[#EF4444] font-bold">403 Forbidden</span></p>
                  <p>Log Ingested ID: <span className="text-[color:var(--text-primary)] font-bold">{analyzeResult.log_id}</span></p>
                  {analyzeResult.reasons && (
                    <div>
                      <p className="mt-1 font-sans font-bold text-[color:var(--text-primary)]">Detection Reasons:</p>
                      <ul className="list-disc list-inside font-sans mt-0.5 space-y-0.5 text-[9px]">
                        {analyzeResult.reasons.map((r, i) => <li key={i}>{r}</li>)}
                      </ul>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>

          {/* Action recommendation */}
          {isSuspicious && analyzeResult.recommended_actions && (
            <div className="bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/40 rounded-xl p-3 text-[10px] text-[color:var(--text-muted)]">
              <span className="font-bold text-[color:var(--text-primary)] block mb-1">Recommended Mitigations:</span>
              <ul className="list-decimal list-inside space-y-0.5">
                {analyzeResult.recommended_actions.map((act, i) => <li key={i}>{act}</li>)}
              </ul>
            </div>
          )}
        </div>
      </div>

      {/* Raw JSON Response View */}
      {hasResult && (
        <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-6 space-y-3 shadow-[0_0_20px_rgba(59,130,246,0.02)]">
          <div className="flex items-center justify-between border-b border-[color:var(--border-subtle)]/40 pb-2">
            <h3 className="text-xs font-bold text-[color:var(--text-primary)]">Raw API JSON Response</h3>
            <span className="text-[9px] font-mono text-[color:var(--text-muted)] font-semibold">
              HTTP {analyzeResult.status || 403} &middot; {analyzeResult.latency || 5}ms
            </span>
          </div>
          <pre className="bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/40 rounded-lg p-4 text-[10px] font-mono text-[color:var(--text-primary)] overflow-x-auto leading-relaxed max-h-96">
            {JSON.stringify(analyzeResult, null, 2)}
          </pre>
        </div>
      )}

    </div>
  );
}
