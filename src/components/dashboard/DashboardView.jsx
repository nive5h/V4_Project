import React, { useState } from 'react';

function formatLogTime(item) {
  if (!item) return '';
  const ts = item.createdAt || item.time;
  if (ts) {
    try {
      const d = new Date(ts);
      if (!isNaN(d.getTime())) {
        return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
      }
    } catch (e) {}
  }
  return item.time || '';
}

export default function DashboardView({
  activeTab = 'dashboard',
  filteredLogs,
  allAlerts,
  mitigations,
  recommendations,
  applyAction,
  renderLatencyChart,
  totalRequests,
  normalRequests,
  suspiciousRequests,
  endpointLatencies,
  maxEpLatency,
  clearSimulation,
  addToast,
  fetchDbData
}) {
  const [inspectedLog, setInspectedLog] = useState(null);

  const showMetrics = activeTab === 'dashboard' || activeTab === 'metrics';
  const showLogs = activeTab === 'dashboard' || activeTab === 'logs';
  const showAlerts = activeTab === 'dashboard' || activeTab === 'alerts';

  const handleClearLogs = async () => {
    if (window.confirm("Are you sure you want to clear all logs, alerts, and metrics from MongoDB?")) {
      await clearSimulation();
      setInspectedLog(null);
    }
  };

  return (
    <div className="space-y-6">
      
      {/* API LATENCY & QUICK ACTIONS */}
      {showMetrics && (
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* API Latency Chart */}
        <div className="lg:col-span-2 bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-5 space-y-4 hover:border-[#2563EB]/25 transition-all duration-300">
          <div className="flex justify-between items-center border-b border-[color:var(--border-subtle)]/40 pb-2">
            <h3 className="text-[color:var(--text-primary)] font-bold text-sm">API Latency Trend</h3>
            <div className="flex items-center space-x-2 text-[10px] text-[color:var(--text-muted)]">
              <span className="w-2.5 h-2.5 bg-[#2563EB] rounded-sm"></span>
              <span>Latency (ms)</span>
            </div>
          </div>
          {renderLatencyChart()}
        </div>

        {/* QUICK ACTIONS PANEL */}
        <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-5 space-y-4 hover:border-[#2563EB]/25 transition-all duration-300 flex flex-col justify-between">
          <div>
            <div className="border-b border-[color:var(--border-subtle)]/40 pb-2">
              <h3 className="text-[color:var(--text-primary)] font-bold text-sm">Security Admin Panel</h3>
              <p className="text-[10px] text-[color:var(--text-muted)]">Manage historical data in MongoDB.</p>
            </div>
            <p className="text-xs text-[color:var(--text-muted)] leading-relaxed mt-2">
              Wiping the database clears the request telemetry, alerts logs, and AI recommendations. 
              This allows you to test attack patterns from a clean slate.
            </p>
          </div>
          
          <div className="mt-4">
            <button 
              onClick={handleClearLogs} 
              className="w-full bg-[#EF4444]/10 hover:bg-[#EF4444] text-[#EF4444] hover:text-white border border-[#EF4444]/30 font-bold py-2.5 px-4 rounded-xl text-xs transition-all duration-300 flex items-center justify-center space-x-2 shadow-sm"
            >
              <span className="material-symbols-outlined text-sm">delete_forever</span>
              <span>Clear Telemetry &amp; Database</span>
            </button>
          </div>
        </div>

      </div>
      )}

      {/* AI CLASSIFICATION, Recommendations & API ENDPOINT PERFORMANCE */}
      {(showMetrics || showAlerts) && (
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Traffic Classification pie */}
        {showMetrics && (
        <div className={`${showAlerts ? 'lg:col-span-1' : 'lg:col-span-3'} bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-5 space-y-4 hover:border-[#2563EB]/25 transition-all duration-300`}>
          <h3 className="text-[color:var(--text-primary)] font-bold text-sm border-b border-[color:var(--border-subtle)]/40 pb-2">Request Classification</h3>
          
          {(() => {
            const normPct = totalRequests > 0 ? Math.round((normalRequests / totalRequests) * 100) : 0;
            const suspPct = totalRequests > 0 ? Math.max(0, 100 - normPct) : 0;

            const r = 35;
            const circ = 2 * Math.PI * r;

            const normDash = (normPct / 100) * circ;
            const suspDash = (suspPct / 100) * circ;

            const normOffset = 0;
            const suspOffset = -normDash;

            return (
              <div className="flex flex-col md:flex-row items-center justify-around gap-4 py-4">
                <div className="relative w-28 h-28">
                  <svg viewBox="0 0 100 100" className="w-full h-full transform -rotate-90">
                    <circle cx="50" cy="50" r={r} fill="transparent" stroke="var(--border-strong)" strokeWidth="12" />
                    <circle cx="50" cy="50" r={r} fill="transparent" stroke="#22C55E" strokeWidth="12" strokeDasharray={`${normDash} ${circ}`} strokeDashoffset={normOffset} className="transition-all duration-500" />
                    <circle cx="50" cy="50" r={r} fill="transparent" stroke="#EF4444" strokeWidth="12" strokeDasharray={`${suspDash} ${circ}`} strokeDashoffset={suspOffset} className="transition-all duration-500" />
                  </svg>
                  <div className="absolute inset-0 flex flex-col items-center justify-center">
                    <span className="text-base font-bold text-[color:var(--text-primary)]">{totalRequests}</span>
                    <span className="text-[8px] uppercase font-mono text-[color:var(--text-muted)]">Requests</span>
                  </div>
                </div>

                <div className="space-y-2 text-xs">
                  <div className="flex items-center space-x-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-[#22C55E]"></span>
                    <span className="text-[color:var(--text-primary)] font-semibold">Safe Traffic ({normPct}%)</span>
                  </div>
                  <div className="flex items-center space-x-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-[#EF4444]"></span>
                    <span className="text-[color:var(--text-primary)] font-semibold">Attacks / Blocked ({suspPct}%)</span>
                  </div>
                </div>
              </div>
            );
          })()}
        </div>
        )}

        {/* Intelligent Recommendations */}
        {showAlerts && (
        <div className={`${showMetrics ? 'lg:col-span-2' : 'lg:col-span-3'} bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-5 space-y-4 hover:border-[#2563EB]/25 transition-all duration-300`}>
          <div className="flex items-center justify-between border-b border-[color:var(--border-subtle)]/40 pb-2">
            <div>
              <h3 className="text-[color:var(--text-primary)] font-bold text-sm">AI Security Recommendations</h3>
              <p className="text-[10px] text-[color:var(--text-muted)]">Real-time suggested mitigations based on ML model predictions</p>
            </div>
            <span className="text-[10px] font-mono text-[#2563EB] bg-[#2563EB]/10 px-2 py-0.5 rounded font-semibold border border-[#2563EB]/20">
              {recommendations.length} Active
            </span>
          </div>

          <div className="space-y-3 max-h-[220px] overflow-y-auto no-scrollbar pr-1">
            {recommendations.length === 0 ? (
              <p className="text-[10px] text-[color:var(--text-muted)] italic py-4 text-center">
                No active threats detected. System performance is optimal.
              </p>
            ) : (
              recommendations.map((rec, idx) => (
                <div key={rec.id || idx} className="bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/60 rounded-lg p-3 space-y-2 text-xs hover:border-[#2563EB]/40 transition-colors">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-[color:var(--text-primary)] flex items-center gap-1.5">
                      <span className="material-symbols-outlined text-sm text-[#F59E0B]">auto_awesome</span>
                      {rec.recommendation_summary || 'Security Recommendation'}
                    </span>
                    <span className="text-[9px] font-mono text-[color:var(--text-muted)]">
                      LOG #{rec.log_id}
                    </span>
                  </div>

                  {rec.recommended_actions && rec.recommended_actions.length > 0 && (
                    <div className="space-y-1">
                      {rec.recommended_actions.map((act, aIdx) => (
                        <div key={aIdx} className="flex items-center justify-between bg-[color:var(--panel-bg)] px-2.5 py-1.5 rounded border border-[color:var(--border-subtle)]/40">
                          <span className="text-[11px] text-[color:var(--text-muted)] flex items-center gap-1">
                            <span className="material-symbols-outlined text-xs text-[#2563EB]">chevron_right</span>
                            {act}
                          </span>
                          <button
                            onClick={() => applyAction(act)}
                            className="text-[9px] font-bold px-2 py-0.5 rounded bg-[#2563EB]/10 text-[#2563EB] hover:bg-[#2563EB] hover:text-white transition-all cursor-pointer"
                          >
                            Apply
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
        )}
      </div>
      )}

      {/* RECENT REQUESTS TABLE & RECENT ALERTS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Requests table */}
        {showLogs && (
        <div className={`${showAlerts ? 'lg:col-span-2' : 'lg:col-span-3'} bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-5 space-y-4 hover:border-[#2563EB]/25 transition-all duration-300`}>
          <div className="flex items-center justify-between pb-3 border-b border-[color:var(--border-subtle)]/60">
            <div>
              <h3 className="text-[color:var(--text-primary)] font-bold text-sm">Recent Requests</h3>
              <p className="text-[10px] text-[color:var(--text-muted)]">Live API classification stream</p>
            </div>
          </div>

          <div className="overflow-x-auto border border-[color:var(--border-subtle)]/40 rounded-lg">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-[color:var(--page-bg-alt)] text-[9px] font-mono uppercase text-[color:var(--text-muted)] border-b border-[color:var(--border-subtle)]/60">
                  <th className="p-3">Timestamp</th>
                  <th className="p-3">Request ID</th>
                  <th className="p-3">API Endpoint</th>
                  <th className="p-3">Method</th>
                  <th className="p-3 text-right">Latency</th>
                  <th className="p-3 text-center">Status</th>
                  <th className="p-3 text-center">AI Prediction</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[color:var(--border-subtle)]/30">
                {filteredLogs.length === 0 ? (
                  <tr>
                    <td colSpan="7" className="p-4 text-center text-xs text-[color:var(--text-muted)] font-semibold">
                      No logs captured. Send requests from the User API tab to generate traffic!
                    </td>
                  </tr>
                ) : (
                  filteredLogs.slice(0, 10).map((log, idx) => (
                    <tr 
                      key={log.id || idx} 
                      className="hover:bg-blue-950/10 transition-colors cursor-pointer"
                      onClick={() => setInspectedLog(log)}
                    >
                      <td className="p-3 text-[color:var(--text-muted)] font-mono text-[10px]">{formatLogTime(log)}</td>
                      <td className="p-3 text-[color:var(--text-primary)] font-semibold font-mono">{log.id}</td>
                      <td className="p-3 text-[color:var(--text-primary)] font-medium truncate max-w-[150px]" title={log.endpoint}>
                        {log.endpoint}
                      </td>
                      <td className="p-3 font-mono">
                        <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${
                          log.method === 'GET' ? 'bg-blue-950/40 text-[#2563EB]' : 'bg-purple-950/40 text-purple-400'
                        }`}>{log.method}</span>
                      </td>
                      <td className="p-3 text-right font-mono font-bold text-[color:var(--text-primary)]">{log.latency} ms</td>
                      <td className="p-3 text-center font-mono font-semibold text-[color:var(--text-primary)]">
                        {log.status_code || 200}
                      </td>
                      <td className="p-3 text-center">
                        <span className={`inline-block px-2.5 py-0.5 rounded text-[9px] font-bold ${
                          log.prediction === 'Normal' 
                            ? 'bg-[#22C55E]/10 text-[#22C55E] border border-[#22C55E]/20' 
                            : 'bg-[#EF4444]/10 text-[#EF4444] border border-[#EF4444]/20'
                        }`}>
                          {log.prediction === 'Normal' ? 'Safe / Normal' : 'Attack / Blocked'}
                        </span>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
        )}

        {/* Alerts Timeline */}
        {showAlerts && (
        <div className={`${showLogs ? 'lg:col-span-1' : 'lg:col-span-3'} bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/60 rounded-xl p-5 space-y-4 hover:border-[#2563EB]/25 transition-all duration-300`}>
          <h3 className="text-[color:var(--text-primary)] font-bold text-sm border-b border-[color:var(--border-subtle)]/40 pb-2">Recent Security Alerts</h3>
          
          <div className="relative border-l border-[color:var(--border-strong)] pl-4 ml-2 space-y-4 max-h-[300px] overflow-y-auto no-scrollbar">
            {allAlerts.length === 0 ? (
              <p className="text-[10px] text-[color:var(--text-muted)] italic">No security alerts triggered.</p>
            ) : (
              allAlerts.map((alert, idx) => (
                <div key={idx} className="relative text-xs">
                  <span className={`absolute -left-[21px] top-1 w-2.5 h-2.5 rounded-full border-2 border-[color:var(--input-bg)] bg-[#EF4444]`}></span>
                  
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[10px] text-[color:var(--text-muted)]">{formatLogTime(alert)}</span>
                    <span className={`px-2 py-0.5 rounded text-[8px] font-bold bg-[#EF4444]/15 text-[#EF4444] border border-[#EF4444]/20`}>
                      High
                    </span>
                  </div>
                  
                  <div className="flex justify-between items-center mt-1">
                    <span className="font-bold text-[color:var(--text-primary)]">{alert.threat}</span>
                    <span className="text-[10px] text-[color:var(--text-muted)] italic">Blocked</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
        )}

      </div>

      {/* Floating Log Inspector Overlay */}
      {inspectedLog && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[color:var(--panel-bg)] border border-[color:var(--border-subtle)]/80 rounded-2xl w-full max-w-xl overflow-hidden shadow-2xl animate-scaleIn">
            <div className="bg-[color:var(--page-bg-alt)] px-6 py-4 flex items-center justify-between border-b border-[color:var(--border-subtle)]/60">
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-[#2563EB]">manage_search</span>
                <span className="font-bold text-sm text-[color:var(--text-primary)]">Request Inspector: {inspectedLog.id}</span>
              </div>
              <button 
                onClick={() => setInspectedLog(null)} 
                className="text-[color:var(--text-muted)] hover:text-[color:var(--text-primary)] transition-colors cursor-pointer"
              >
                <span className="material-symbols-outlined text-lg">close</span>
              </button>
            </div>
            
            <div className="p-6 space-y-4 text-xs overflow-y-auto max-h-[75vh]">
              {/* Top Banner Status */}
              <div className={`rounded-xl p-3 border ${
                inspectedLog.prediction === 'Normal' 
                  ? 'bg-[#22C55E]/10 border-[#22C55E]/30 text-[#22C55E]' 
                  : 'bg-[#EF4444]/10 border-[#EF4444]/30 text-[#EF4444]'
              }`}>
                <div className="flex items-center justify-between font-bold">
                  <span className="flex items-center gap-1.5">
                    <span className="material-symbols-outlined text-sm">
                      {inspectedLog.prediction === 'Normal' ? 'verified' : 'gpp_bad'}
                    </span>
                    Prediction: {inspectedLog.prediction === 'Normal' ? 'SAFE / NORMAL' : 'ATTACK / BLOCKED'}
                  </span>
                  <span>HTTP {inspectedLog.status_code || 200}</span>
                </div>
              </div>

              {/* Grid Metadata */}
              <div className="grid grid-cols-2 gap-3 font-mono text-[10px] text-[color:var(--text-muted)] bg-[color:var(--input-bg)] p-3.5 rounded-xl border border-[color:var(--border-subtle)]/40">
                <div>Method: <span className="text-[color:var(--text-primary)] font-bold">{inspectedLog.method}</span></div>
                <div>Latency: <span className="text-[color:var(--text-primary)] font-bold">{inspectedLog.latency} ms</span></div>
                <div>Timestamp: <span className="text-[color:var(--text-primary)] font-bold">{formatLogTime(inspectedLog)}</span></div>
                <div>Client IP: <span className="text-[color:var(--text-primary)] font-bold">{inspectedLog.ip}</span></div>
                <div className="col-span-2 truncate">Endpoint: <span className="text-[color:var(--text-primary)] font-bold">{inspectedLog.endpoint}</span></div>
              </div>

              {/* Payload details */}
              <div className="space-y-1">
                <span className="font-bold text-[color:var(--text-primary)] block">Request Payload / Parameters:</span>
                <pre className="bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/40 rounded-xl p-3 font-mono text-[10px] text-[color:var(--text-primary)] overflow-x-auto max-h-24">
                  {inspectedLog.payload || 'No parameters passed.'}
                </pre>
              </div>

              {/* AI Recommendations */}
              <div className="space-y-2 bg-[color:var(--input-bg)] border border-[color:var(--border-subtle)]/40 rounded-xl p-4">
                <span className="font-bold text-[color:var(--text-primary)] flex items-center gap-1.5">
                  <span className="material-symbols-outlined text-sm text-[#2563EB]">analytics</span>
                  AI Security Threat Analysis
                </span>
                <p className="text-[11px] text-[color:var(--text-primary)] mt-1">{inspectedLog.recommendation_summary}</p>
                {inspectedLog.recommended_actions && inspectedLog.recommended_actions.length > 0 && (
                  <div className="mt-2 space-y-1.5">
                    <span className="text-[9px] font-bold uppercase text-[color:var(--text-muted)] tracking-wider">Suggested Mitigations:</span>
                    <ul className="list-disc list-inside space-y-1 text-[10px] text-[color:var(--text-muted)]">
                      {inspectedLog.recommended_actions.map((act, i) => <li key={i}>{act}</li>)}
                    </ul>
                  </div>
                )}
              </div>
            </div>
            
            <div className="bg-[color:var(--page-bg-alt)] px-6 py-3 flex justify-end border-t border-[color:var(--border-subtle)]/60">
              <button 
                onClick={() => setInspectedLog(null)} 
                className="bg-[#2563EB] hover:bg-blue-700 text-white font-semibold text-xs px-4 py-2 rounded-lg cursor-pointer transition-colors"
              >
                Close Inspector
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
