import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { ShieldAlert, RefreshCw, Terminal, Cpu, AlertTriangle, CheckCircle2, Ban } from 'lucide-react';

export default function App() {
  const [logs, setLogs] = useState([]);
  const [stats, setStats] = useState({ total_logs: 0, high_threats: 0, medium_threats: 0 });
  const [blockedIps, setBlockedIps] = useState([]);
  const [selectedLog, setSelectedLog] = useState(null);
  const [aiExplanation, setAiExplanation] = useState(null);
  const [loadingAi, setLoadingAi] = useState(false);

  const fetchLogs = async () => {
    try {
      const res = await axios.get('http://127.0.0.1:8001/api/logs');
      setLogs(res.data.logs.reverse());
      setStats({
        total_logs: res.data.total_logs,
        high_threats: res.data.high_threats,
        medium_threats: res.data.medium_threats,
      });
      const blockedRes = await axios.get('http://127.0.0.1:8001/api/blocked');
      setBlockedIps(blockedRes.data.blocked_ips);
    } catch (err) {
      console.error("Backend error:", err);
    }
  };

  useEffect(() => {
    fetchLogs();
  }, []);

  const handleExplain = async (log) => {
    setSelectedLog(log);
    setLoadingAi(true);
    setAiExplanation(null);
    try {
      const res = await axios.post('http://127.0.0.1:8001/api/explain', {
        ip: log.ip, attack_type: log.attack_type, path: log.path, status: log.status
      });
      setAiExplanation(res.data);
    } catch (err) {
      console.error("AI error:", err);
    }
    setLoadingAi(false);
  };

  const handleBlockIp = async (ip) => {
    try {
      await axios.post('http://127.0.0.1:8001/api/block', { ip });
      fetchLogs();
    } catch (err) {
      console.error("Block error:", err);
    }
  };

  return (
    <div style={{ backgroundColor: '#0f172a', color: '#f8fafc', minHeight: '100vh', fontFamily: 'sans-serif', padding: '24px' }}>
      
      {/* HEADER */}
      <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px', borderBottom: '1px solid #334155', paddingBottom: '16px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <ShieldAlert size={32} color="#38bdf8" />
          <div>
            <h1 style={{ fontSize: '24px', margin: 0, fontWeight: 'bold' }}>AI SIEM Security Dashboard</h1>
            <p style={{ margin: 0, fontSize: '14px', color: '#94a3b8' }}>Real-time Log Parsing, ML Classification & Active Response</p>
          </div>
        </div>
        <button onClick={fetchLogs} style={{ display: 'flex', alignItems: 'center', gap: '8px', backgroundColor: '#0284c7', color: '#fff', border: 'none', padding: '10px 16px', borderRadius: '6px', cursor: 'pointer', fontWeight: 'bold' }}>
          <RefreshCw size={16} /> Refresh Logs
        </button>
      </header>

      {/* METRICS */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '16px', marginBottom: '24px' }}>
        <div style={{ backgroundColor: '#1e293b', padding: '16px', borderRadius: '8px', borderLeft: '4px solid #38bdf8' }}>
          <span style={{ color: '#94a3b8', fontSize: '14px' }}>Total Ingested Logs</span>
          <h2 style={{ fontSize: '28px', margin: '8px 0 0 0' }}>{stats.total_logs}</h2>
        </div>
        <div style={{ backgroundColor: '#1e293b', padding: '16px', borderRadius: '8px', borderLeft: '4px solid #f87171' }}>
          <span style={{ color: '#94a3b8', fontSize: '14px' }}>High Level Threats</span>
          <h2 style={{ fontSize: '28px', margin: '8px 0 0 0', color: '#f87171' }}>{stats.high_threats}</h2>
        </div>
        <div style={{ backgroundColor: '#1e293b', padding: '16px', borderRadius: '8px', borderLeft: '4px solid #fbbf24' }}>
          <span style={{ color: '#94a3b8', fontSize: '14px' }}>Medium Level Threats</span>
          <h2 style={{ fontSize: '28px', margin: '8px 0 0 0', color: '#fbbf24' }}>{stats.medium_threats}</h2>
        </div>
        <div style={{ backgroundColor: '#1e293b', padding: '16px', borderRadius: '8px', borderLeft: '4px solid #ef4444' }}>
          <span style={{ color: '#94a3b8', fontSize: '14px' }}>Active Firewalled IPs</span>
          <h2 style={{ fontSize: '28px', margin: '8px 0 0 0', color: '#ef4444' }}>{blockedIps.length}</h2>
        </div>
      </div>

      {/* MAIN GRID */}
      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '24px' }}>
        
        {/* LOG TABLE */}
        <div style={{ backgroundColor: '#1e293b', borderRadius: '8px', padding: '16px' }}>
          <h2 style={{ fontSize: '18px', marginTop: 0, marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Terminal size={20} color="#38bdf8" /> Live Threat Stream
          </h2>
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '14px', textAlign: 'left' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid #334155', color: '#94a3b8' }}>
                  <th style={{ padding: '10px' }}>IP Address</th>
                  <th style={{ padding: '10px' }}>Path</th>
                  <th style={{ padding: '10px' }}>Threat Level</th>
                  <th style={{ padding: '10px' }}>ML Confidence</th>
                  <th style={{ padding: '10px' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((log, index) => {
                  const isBlocked = blockedIps.includes(log.ip);
                  return (
                    <tr key={index} style={{ borderBottom: '1px solid #334155' }}>
                      <td style={{ padding: '10px', fontFamily: 'monospace' }}>
                        {log.ip} {isBlocked && <span style={{ color: '#f87171', fontSize: '11px', fontWeight: 'bold' }}>[BLOCKED]</span>}
                      </td>
                      <td style={{ padding: '10px', fontFamily: 'monospace', maxWidth: '180px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{log.path}</td>
                      <td style={{ padding: '10px' }}>
                        <span style={{
                          padding: '4px 8px', borderRadius: '4px', fontSize: '12px', fontWeight: 'bold',
                          backgroundColor: log.threat_level === 'HIGH' ? '#7f1d1d' : log.threat_level === 'MEDIUM' ? '#78350f' : '#064e3b',
                          color: log.threat_level === 'HIGH' ? '#fca5a5' : log.threat_level === 'MEDIUM' ? '#fde68a' : '#6ee7b7'
                        }}>
                          {log.attack_type}
                        </span>
                      </td>
                      <td style={{ padding: '10px' }}>{log.ml_confidence}%</td>
                      <td style={{ padding: '10px', display: 'flex', gap: '6px' }}>
                        <button onClick={() => handleExplain(log)} style={{ backgroundColor: '#334155', color: '#f8fafc', border: 'none', padding: '6px 10px', borderRadius: '4px', cursor: 'pointer', fontSize: '12px', display: 'flex', alignItems: 'center', gap: '4px' }}>
                          <Cpu size={14} color="#38bdf8" /> AI
                        </button>
                        <button 
                          disabled={isBlocked}
                          onClick={() => handleBlockIp(log.ip)} 
                          style={{ backgroundColor: isBlocked ? '#475569' : '#dc2626', color: '#fff', border: 'none', padding: '6px 10px', borderRadius: '4px', cursor: isBlocked ? 'not-allowed' : 'pointer', fontSize: '12px', display: 'flex', alignItems: 'center', gap: '4px' }}>
                          <Ban size={14} /> {isBlocked ? 'Blocked' : 'Block'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* AI ANALYSIS PANEL */}
        <div style={{ backgroundColor: '#1e293b', borderRadius: '8px', padding: '16px' }}>
          <h2 style={{ fontSize: '18px', marginTop: 0, marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Cpu size={20} color="#a855f7" /> AI Incident Explanation
          </h2>
          
          {!selectedLog ? (
            <p style={{ color: '#94a3b8', fontSize: '14px' }}>Select any log entry from the table and click <strong>"AI"</strong> to analyze the attack in plain English.</p>
          ) : loadingAi ? (
            <p style={{ color: '#38bdf8', fontSize: '14px' }}>Generating security analysis...</p>
          ) : aiExplanation ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div style={{ backgroundColor: '#0f172a', padding: '12px', borderRadius: '6px' }}>
                <span style={{ color: '#94a3b8', fontSize: '12px' }}>Target IP & Path:</span>
                <p style={{ margin: '4px 0 0 0', fontFamily: 'monospace', fontSize: '13px' }}>{selectedLog.ip} — {selectedLog.path}</p>
              </div>

              <div>
                <strong style={{ color: '#f87171', fontSize: '14px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <AlertTriangle size={16} /> Incident Summary
                </strong>
                <p style={{ fontSize: '13px', color: '#cbd5e1', marginTop: '4px' }}>{aiExplanation.summary}</p>
              </div>

              <div>
                <strong style={{ color: '#fbbf24', fontSize: '14px' }}>Potential Impact:</strong>
                <p style={{ fontSize: '13px', color: '#cbd5e1', marginTop: '4px' }}>{aiExplanation.impact}</p>
              </div>

              <div style={{ backgroundColor: '#064e3b', padding: '12px', borderRadius: '6px', borderLeft: '4px solid #10b981' }}>
                <strong style={{ color: '#6ee7b7', fontSize: '14px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <CheckCircle2 size={16} /> Recommended Remediation
                </strong>
                <p style={{ fontSize: '13px', color: '#ecfdf5', marginTop: '4px' }}>{aiExplanation.recommended_action}</p>
              </div>
            </div>
          ) : null}
        </div>

      </div>
    </div>
  );
}