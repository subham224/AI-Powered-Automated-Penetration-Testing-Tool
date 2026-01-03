// src/ScanResults.js

import React, { useState, useEffect } from 'react';
import WhatWebResults from './WhatWebResults';
import HarvesterGobusterResults from './HarvesterGobusterResults';
import NmapResults from './NmapResults';
import WapitiResults from './WapitiResults';
import SkipfishResults from './SkipfishResults';
import AiResponseAccordion from './AiResponseAccordion';

/**
 * Renders a complete scan results report by aggregating all tool results.
 * @param {Object} props - Component props.
 * @param {Object} props.results - The aggregated scan result object from the backend.
 */
function ScanResults({ results }) {
  const [aiData, setAiData] = useState({});
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState(null);

  useEffect(() => {
    if (!results || !results.ai_output_files) {
      return;
    }

    const fetchAiData = async () => {
      setAiLoading(true);
      setAiError(null);
      const fetchedData = {};
      const filePaths = results.ai_output_files;

      try {
        for (const tool in filePaths) {
          if (filePaths[tool] && filePaths[tool].length > 0) {
            const filePath = filePaths[tool][0];
            const response = await fetch(`http://localhost:8000/${filePath}`);

            if (!response.ok) {
              throw new Error(`Failed to fetch AI data for ${tool}. Status: ${response.status}`);
            }

            const data = await response.json();
            fetchedData[tool] = data;
          }
        }
        setAiData(fetchedData);
      } catch (err) {
        console.error("Error fetching AI data:", err);
        setAiError("Failed to load AI analysis. Please check the backend connection.");
      } finally {
        setAiLoading(false);
      }
    };

    fetchAiData();
  }, [results]);

  // Helper function to get AI response for a specific tool
  const getAiResponse = (toolName) => {
    // Check if the aiData is loaded and contains the tool's data
    return aiData[toolName]?.threats;
  };

  if (!results) {
    return <div className="card no-results-message"><p>No scan results available.</p></div>;
  }

  return (
    <>
      <div className="card">
        
        <WhatWebResults data={results.whatweb_info} />
        {aiLoading && <p>Loading AI analysis...</p>}
        {aiError && <p className="error-message">{aiError}</p>}
        {!aiLoading && !aiError && <AiResponseAccordion
          title="WhatWeb"
          vulnerabilities={getAiResponse('whatweb')}
        />}
        <HarvesterGobusterResults
          harvesterData={results.harvester_info}
          gobusterData={results.gobuster_info}
        />
        {!aiLoading && !aiError && <AiResponseAccordion
          title="Harvester & Gobuster"
          vulnerabilities={getAiResponse('harvester')}
        />}
      </div>

      <div className="card">
        {/*<h3>Nmap Scan Results</h3>*/}
         <NmapResults data={results.nmap_info} />
        {!aiLoading && !aiError && <AiResponseAccordion
          title="Nmap"
          vulnerabilities={getAiResponse('nmap')}
        />}
      </div>

      <div className="card">
        <WapitiResults data={results.wapiti_info} />
        {!aiLoading && !aiError && <AiResponseAccordion
          title="Wapiti"
          vulnerabilities={getAiResponse('wapiti')}
        />}
        <SkipfishResults data={results.skipfish_info} />
        {!aiLoading && !aiError && <AiResponseAccordion
          title="Skipfish"
          vulnerabilities={getAiResponse('skipfish')}
        />}
      </div>
    </>
  );
}

export default ScanResults;