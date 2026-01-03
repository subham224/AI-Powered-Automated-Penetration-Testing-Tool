import React, { useState, useEffect } from 'react';
import './App.css';
import ScanResults from './ScanResults';
import { v4 as uuidv4 } from 'uuid';

export default function App() {
  const [targetUrl, setTargetUrl] = useState('');
  const [scanType, setScanType] = useState('deep');
  const [scanLoading, setScanLoading] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [scanError, setScanError] = useState(null);
  const [scanSummaryForAI, setScanSummaryForAI] = useState([]);
  const [aiResponse, setAiResponse] = useState('');
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState('');
  const [scanProgress, setScanProgress] = useState(0);
  const [progressStep, setProgressStep] = useState('Initializing');
  const [websocket, setWebsocket] = useState(null);

  const connectWebSocket = (scanId) => {
    const ws = new WebSocket('ws://localhost:8000/ws/scan_progress');
    let retryCount = 0;
    const maxRetries = 3;

    ws.onopen = () => {
      console.log('WebSocket connected');
      // Delay sending scan_id to ensure connection stability
      setTimeout(() => {
        ws.send(JSON.stringify({ scan_id: scanId }));
        console.log(`Sent scan_id: ${scanId}`);
      }, 500);
      setWebsocket(ws);
    };

    ws.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        console.log('WebSocket message received:', data);
        if (data.scan_id === scanId) {
          setScanProgress(data.progress || 0);
          setProgressStep(data.step || 'Initializing');
          if (data.status === 'failed') {
            setScanError(data.error || 'Scan failed');
            setScanLoading(false);
            ws.close();
          } else if (data.status === 'completed') {
            ws.close();
          }
        }
      } catch (err) {
        console.error('Error parsing WebSocket message:', err);
      }
    };

    ws.onclose = () => {
      console.log('WebSocket closed');
      setWebsocket(null);
      if (scanLoading && retryCount < maxRetries) {
        retryCount++;
        console.log(`Retrying WebSocket connection (${retryCount}/${maxRetries})...`);
        setTimeout(() => connectWebSocket(scanId), 1000 * retryCount);
      } else if (retryCount >= maxRetries) {
        setScanError('Failed to maintain WebSocket connection after retries');
        setScanLoading(false);
      }
    };

    ws.onerror = (error) => {
      console.error('WebSocket error:', error);
      setScanError('WebSocket connection failed');
      ws.close();
    };

    return ws;
  };

  const handleScanSubmit = async () => {
    setScanLoading(true);
    setScanError(null);
    setScanResult(null);
    setScanSummaryForAI([]);
    setAiResponse('');
    setAiError('');
    setScanProgress(0);
    setProgressStep('Initializing');

    const scanId = uuidv4();
    console.log('Generated scan_id:', scanId);

    const ws = connectWebSocket(scanId);

    try {
      const response = await fetch('http://localhost:8000/api/v1/scan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
  target: targetUrl,
  scan_type: scanType === 'deep' ? 'deep_scan' : 'light_scan',
  scan_id: scanId
}),

      });

      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.detail || `HTTP error! status: ${response.status}`);
      }

      const data = await response.json();

      console.log("🔍 SCAN API RESPONSE:", data);
      setScanResult(data);

      let summaryList = [];

      if (data.whatweb_info && data.whatweb_info.length > 0) {
        summaryList.push({
          results: data.whatweb_info.map(item => ({
            HTTPServer: item.HTTPServer,
            IP: item.IP,
            UncommonHeaders: item.UncommonHeaders,
            MetaGenerator: item.MetaGenerator,
            Title: item.Title,
            X_Frame_Options: item.X_Frame_Options,
            X_Powered_By: item.X_Powered_By,
            X_XSS_Protection: item.X_XSS_Protection,
          }))
        });
      }

      if (data.nmap_info && Object.keys(data.nmap_info).length > 0) {
        const consolidatedNmapHosts = {};
        for (const scanTypeKey in data.nmap_info) {
          const scanResult = data.nmap_info[scanTypeKey];
          if (scanResult.hosts) {
            scanResult.hosts.forEach(host => {
              const hostAddress = host.address;
              if (!consolidatedNmapHosts[hostAddress]) {
                consolidatedNmapHosts[hostAddress] = {
                  host: hostAddress,
                  hostname: host.hostname || 'N/A',
                  os_details: host.os_details || 'N/A',
                  os_classes: host.os_classes || [],
                  open_ports: {},
                  host_scripts: {}
                };
              }
              const currentHostData = consolidatedNmapHosts[hostAddress];
              if (host.os_details && host.os_details !== 'N/A') { currentHostData.os_details = host.os_details; }
              if (host.os_classes && host.os_classes.length > 0) {
                currentHostData.os_classes = [...new Set([...currentHostData.os_classes, ...host.os_classes].map(JSON.stringify))].map(JSON.parse);
              }
              if (host.ports && host.ports.length > 0) {
                host.ports.forEach(port => {
                  const portKey = `${port.portid}/${port.protocol}`;
                  if (!currentHostData.open_ports[portKey]) {
                    currentHostData.open_ports[portKey] = {
                      portid: port.portid,
                      protocol: port.protocol,
                      state: port.state,
                      service: port.service || 'unknown',
                      reason: port.reason || '',
                      cipher_details: []
                    };
                  }
                  if (port.cipher_details && port.cipher_details.length > 0) {
                    currentHostData.open_ports[portKey].cipher_details = [...new Set([...currentHostData.open_ports[portKey].cipher_details, ...port.cipher_details].map(JSON.stringify))].map(JSON.parse);
                  }
                  if (port.service && port.service !== 'unknown') currentHostData.open_ports[portKey].service = port.service;
                  if (port.product) currentHostData.open_ports[portKey].product = port.product;
                  if (port.version) currentHostData.open_ports[portKey].version = port.version;
                  if (port.reason) currentHostData.open_ports[portKey].reason = port.reason;
                });
              }
            });
          }
        }
        const finalNmapSummary = Object.values(consolidatedNmapHosts).map(hostData => {
          hostData.open_ports = Object.values(hostData.open_ports);
          return hostData;
        });
        summaryList.push(...finalNmapSummary);
      }

      if (data.wapiti_info?.vulnerabilities?.length > 0) {
        const seenInfos = new Set();
        const uniqueWapitiVulnerabilities = [];
        data.wapiti_info.vulnerabilities.forEach(vul => {
          const info = vul.info || "No additional info";
          if (!seenInfos.has(info)) {
            seenInfos.add(info);
            uniqueWapitiVulnerabilities.push({ info });
          }
        });
        summaryList.push({ vulnerabilities: uniqueWapitiVulnerabilities });
      }

      if (data.skipfish_info && data.skipfish_info.issue_samples && data.skipfish_info.issue_samples.length > 0) {
        const issuesResp = await fetch('http://localhost:8000/api/v1/issues');
        const issuesData = await issuesResp.json();
        const descriptions = issuesData.content || {};
        const seenSkipfishIssues = new Set();
        const uniqueSkipfishIssues = [];
        data.skipfish_info.issue_samples.forEach(issue => {
          const typeDescription = descriptions[issue.type] || 'Unknown';
          const severity = issue.severity;
          const uniqueKey = `${typeDescription}-${severity}`;
          if (!seenSkipfishIssues.has(uniqueKey)) {
            seenSkipfishIssues.add(uniqueKey);
            uniqueSkipfishIssues.push({
              type: typeDescription,
              severity: severity
            });
          }
        });
        summaryList.push({ issues: uniqueSkipfishIssues });
      }
      setScanSummaryForAI(summaryList);
    } catch (err) {
      console.error('Scan Error:', err);
      setScanError(err.message || 'Failed to connect to backend.');
      setScanLoading(false);
      if (ws) {
        ws.close();
      }
    }
  };

  

  useEffect(() => {
    return () => {
      if (websocket) {
        websocket.close();
        console.log('WebSocket cleaned up on unmount');
      }
    };
  }, [websocket]);


  return (
    <div className="App">
      <header className="App-header">
        
        <h1>Automated Pentesting Tool</h1>
      <p style={{ fontSize: "18px", fontWeight: "bold", background: "linear-gradient(90deg, #ec7effff, #75bfffff, #00ffbfff)",
      WebkitBackgroundClip: "text"}}>
      <span style={{
        display: "inline-block",
        animation: "sparkle 2s infinite"
      }}>
        ✨
      </span>{" "}
      AI Powered
      <style>
        {`
          @keyframes sparkle {
            0% { transform: scale(1) rotate(0deg); opacity: 1; }
            25% { transform: scale(1.2) rotate(15deg); opacity: 0.8; }
            50% { transform: scale(1) rotate(0deg); opacity: 1; }
            75% { transform: scale(1.2) rotate(-15deg); opacity: 0.8; }
            100% { transform: scale(1) rotate(0deg); opacity: 1; }
          }
        `}
      </style>
    </p>


      </header>
      <main>
        <section className="scan-form">
          <h2>Perform a Scan</h2>
          <label htmlFor="targetUrl">Target URL:</label>
          <input
            type="text"
            id="targetUrl"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            placeholder="http://example.com"
            required
            disabled={scanLoading}
          />
         
          {scanLoading && (
  <div className="progress-bar-container">
    <div
      className="progress-bar"
      style={{
        width: `${scanProgress}%`,
         boxShadow: `
        0 0 ${Math.max(scanProgress / 4, 8)}px #8A2BE2,
        0 0 ${Math.max(scanProgress / 2, 15)}px #8A2BE2,
        0 0 ${Math.max(scanProgress * 0.7, 25)}px #4B0082,
        0 0 ${Math.max(scanProgress, 35)}px #4B0082
      `
      }}
    ></div>
   
  </div>
  
)}

<div className="progress-text">
      {Math.round(scanProgress)}% Complete
    </div>

          <div className="radio-group">
            <label>
              <input
                type="radio"
                name="scanType"
                value="light"
                checked={scanType === 'light'}
                onChange={() => setScanType('light')}
                disabled={scanLoading}
              />
              <span>Light Scan</span>
            </label>
            <label>
              <input
                type="radio"
                name="scanType"
                value="deep"
                checked={scanType === 'deep'}
                onChange={() => setScanType('deep')}
                disabled={scanLoading}
              />
              <span>Deep Scan</span>
            </label>
          </div>
          <button
            onClick={handleScanSubmit}
            disabled={scanLoading || !targetUrl.trim()}
          style={{width: '90%', padding: '10px', backgroundColor: '#630f9eff', color: '#fff', border: 'none', borderRadius: '5px', cursor: scanLoading ? 'not-allowed' : 'pointer'}}>
            {scanLoading ? (
              <>
                
                Scanning... 
              </>
            ) : (
              'Start'
            )}
          </button>
        </section>
            {scanError && <div className="error-message">{scanError}</div>}
        {scanResult && <ScanResults results={scanResult} />}
        
      </main>
        <footer className="App-footer">
          <p>   © {new Date().getFullYear()} Automated Pentool App. All rights reserved</p>
        </footer>
      </div>
  );
}


