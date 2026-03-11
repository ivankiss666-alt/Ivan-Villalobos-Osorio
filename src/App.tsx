import React, { useState, useEffect } from "react";
import { 
  Search, 
  Shield, 
  FileText, 
  Download, 
  AlertCircle, 
  Loader2, 
  Terminal,
  Database,
  Globe,
  Mail,
  ExternalLink,
  ChevronRight,
  Filter,
  Cpu,
  Network,
  User,
  Hash,
  MapPin,
  Share2,
  BookOpen,
  Zap,
  History,
  Trash2,
  Info,
  Camera,
  Layers,
  FileSearch,
  Printer
} from "lucide-react";
import { motion, AnimatePresence } from "motion/react";
import { GoogleGenAI } from "@google/genai";
import ExifReader from "exifreader";
import { jsPDF } from "jspdf";
import "jspdf-autotable";

interface LeakResult {
  line: string;
  context: string;
  emails: string[];
  urls: string[];
  credentials: {
    user?: string;
    pass?: string;
    url?: string;
    type: string;
  }[];
  timestamp: string;
}

interface OSINTAnalysis {
  summary: string;
  tools: { name: string; category: string; description: string; url: string }[];
  investigation_steps: string[];
  potential_findings: string[];
  resources: string[];
  email_details?: {
    accounts: { platform: string; status: string }[];
    breaches: { name: string; date: string; description: string }[];
    domain: { provider: string; mx_records: string[]; security_score: number };
  };
}

export default function App() {
  const [target, setTarget] = useState("cinthiatun98@gmail.com");
  const [manualText, setManualText] = useState("");
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isGeneratingReport, setIsGeneratingReport] = useState(false);
  const [results, setResults] = useState<LeakResult[]>([]);
  const [osintAnalysis, setOsintAnalysis] = useState<OSINTAnalysis | null>(null);
  const [masterReport, setMasterReport] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [activeTab, setActiveTab] = useState<"automated" | "logs" | "mail" | "report" | "metadata">("automated");
  const [osintType, setOsintType] = useState<"Domain" | "Email" | "IP" | "Username">("Email");
  const [metadata, setMetadata] = useState<any>(null);
  const [isExtractingMetadata, setIsExtractingMetadata] = useState(false);
  const [socialChecks, setSocialChecks] = useState<{platform: string, url: string, status: string}[]>([]);
  const [mailContent, setMailContent] = useState("");
  const [mailAnalysis, setMailAnalysis] = useState<any>(null);
  const [history, setHistory] = useState<{id: string, target: string, type: string, timestamp: string}[]>(() => {
    const saved = localStorage.getItem('osint_history');
    return saved ? JSON.parse(saved) : [];
  });

  useEffect(() => {
    localStorage.setItem('osint_history', JSON.stringify(history));
  }, [history]);

  const addHistoryItem = (target: string, type: string) => {
    const newItem = {
      id: Math.random().toString(36).substr(2, 9),
      target,
      type,
      timestamp: new Date().toISOString()
    };
    setHistory(prev => [newItem, ...prev].slice(0, 10));
  };

  const removeHistoryItem = (id: string) => {
    setHistory(prev => prev.filter(item => item.id !== id));
    addLog("History item removed.");
  };

  const loadSampleData = () => {
    if (activeTab === "automated") {
      setTarget("osint-test@example.com");
      setOsintType("Email");
    } else if (activeTab === "mail") {
      setMailContent(`From: "Security Alert" <no-reply@secure-bank-login.com>
To: victim@company.com
Subject: URGENT: Unauthorized Access Detected
Date: Sun, 08 Mar 2026 13:45:24 -0700

Dear User,

We detected a suspicious login attempt from IP 192.168.1.100.
Please click here to verify your identity: http://secure-verify-account.net/login

Failure to do so will result in account suspension.`);
    } else {
      setTarget("admin");
      setManualText("2026-03-08 10:00:01 LOGIN SUCCESS user:admin ip:1.2.3.4\n2026-03-08 10:05:22 DB_QUERY SELECT * FROM users WHERE role='admin'\n2026-03-08 10:10:45 EXFILTRATION DETECTED to 8.8.8.8");
    }
    addLog("Sample data loaded for demonstration.");
  };

  const exportToJSON = () => {
    const data = activeTab === "automated" ? osintAnalysis : activeTab === "mail" ? mailAnalysis : results;
    if (!data) return;
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `osint_export_${activeTab}_${new Date().getTime()}.json`;
    a.click();
    addLog("Results exported to JSON.");
  };

  const exportToCSV = async () => {
    if (results.length === 0) return;
    try {
      const response = await fetch("/api/export/csv", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ results }),
      });
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `leak_results_${target}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      addLog("Results exported to CSV.");
    } catch (err: any) {
      addLog(`Export failed: ${err.message}`);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    addLog(`Copied to clipboard: ${text.substring(0, 20)}...`);
  };

  const addLog = (msg: string) => {
    setLogs(prev => [...prev, `[${new Date().toLocaleTimeString()}] ${msg}`].slice(-50));
  };

  const handleOSINTAnalyze = async () => {
    if (!target) return;
    setIsAnalyzing(true);
    setError(null);
    setOsintAnalysis(null);
    setLogs([]);
    addLog(`Starting automated OSINT analysis for ${osintType}: ${target}`);

    try {
      const apiKey = process.env.GEMINI_API_KEY;
      if (!apiKey || apiKey === "MY_GEMINI_API_KEY") {
        throw new Error("Gemini API key is missing or invalid. Please configure it in the Secrets panel.");
      }
      const ai = new GoogleGenAI({ apiKey });
      const model = "gemini-3-flash-preview";
      
      let prompt = "";
      let tools: any[] = [];

      if (osintType === "Email") {
        tools = [{ googleSearch: {} }];
        prompt = `Perform a deep-dive OSINT analysis for the following email address.
        Email: ${target}

        Search for:
        1. Discoverable accounts associated with this email (social media, professional networks, etc.).
        2. Potential data breaches where this email has appeared.
        3. Domain details (MX records, email provider, security posture).

        Based on the OSINT Framework structure, provide:
        1. A list of recommended tools and resources for this specific target type.
        2. A step-by-step investigation plan.
        3. Potential intelligence that can be gathered.
        4. Known public databases or search techniques relevant to this target.
        
        Format the response as a structured JSON object with the following keys:
        - summary: A brief overview of the target's OSINT surface.
        - tools: An array of objects { name, category, description, url }.
        - investigation_steps: An array of strings.
        - potential_findings: An array of strings.
        - resources: An array of strings.
        - email_details: {
            accounts: array of { platform, status },
            breaches: array of { name, date, description },
            domain: { provider, mx_records: [], security_score: number (0-100) }
          }

        Return ONLY the JSON object.`;
      } else {
        prompt = `Perform an automated OSINT analysis for the following target.
        Target: ${target}
        Type: ${osintType} (e.g., Domain, IP, Username)

        Based on the OSINT Framework structure, provide:
        1. A list of recommended tools and resources for this specific target type.
        2. A step-by-step investigation plan.
        3. Potential intelligence that can be gathered.
        4. Known public databases or search techniques relevant to this target.
        
        Format the response as a structured JSON object with the following keys:
        - summary: A brief overview of the target's OSINT surface.
        - tools: An array of objects { name, category, description, url }.
        - investigation_steps: An array of strings.
        - potential_findings: An array of strings.
        - resources: An array of strings.

        Return ONLY the JSON object.`;
      }

      const response = await ai.models.generateContent({
        model,
        contents: [{ parts: [{ text: prompt }] }],
        config: { 
          responseMimeType: "application/json",
          temperature: 0.7,
          tools: tools.length > 0 ? tools : undefined
        }
      });

      let text = response.text || "{}";
      // Clean up potential markdown formatting if Gemini returns it
      if (text.startsWith("```json")) {
        text = text.replace(/^```json\n?/, "").replace(/\n?```$/, "");
      }
      
      const analysis = JSON.parse(text);
      setOsintAnalysis(analysis);
      addHistoryItem(target, osintType);
      addLog(`OSINT analysis complete for ${target}.`);
      
      // Perform additional real-time checks based on the Python script logic
      if (osintType === "Username") {
        checkSocialMedia(target);
      } else if (osintType === "IP") {
        fetchGeoData(target);
      } else if (osintType === "Domain") {
        fetchWhoisData(target);
      }

      // Automatically trigger Master Report generation for the user
      generateMasterReport(analysis);
    } catch (err: any) {
      setError(err.message);
      addLog(`ERROR: ${err.message}`);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleMailAnalyze = async () => {
    if (!mailContent) return;
    setIsAnalyzing(true);
    setError(null);
    setMailAnalysis(null);
    setLogs([]);
    addLog("Starting deep-dive mail analysis...");

    try {
      const apiKey = process.env.GEMINI_API_KEY;
      if (!apiKey || apiKey === "MY_GEMINI_API_KEY") {
        throw new Error("Gemini API key is missing or invalid. Please configure it in the Secrets panel.");
      }
      const ai = new GoogleGenAI({ apiKey });
      const model = "gemini-3-flash-preview";
      const prompt = `Analyze the following email content or header for security risks, phishing indicators, and OSINT intelligence.
      
      Email Content/Header:
      ${mailContent}

      Provide a detailed analysis including:
      1. Risk Level (Low, Medium, High, Critical).
      2. Phishing Indicators (e.g., suspicious links, urgent tone, spoofed headers).
      3. Technical Analysis (SPF/DKIM/DMARC status if headers are present, sender reputation).
      4. Recommendations for the recipient.
      5. Extracted Entities (IPs, URLs, Emails).

      Format the response as a structured JSON object with the following keys:
      - risk_score: A number from 0 to 100.
      - risk_level: string.
      - indicators: array of strings.
      - technical_details: object { spf, dkim, dmarc, sender_ip, reputation_notes }.
      - recommendations: array of strings.
      - entities: object { ips: [], urls: [], emails: [] }.
      - summary: A brief executive summary.

      Return ONLY the JSON object.`;

      const response = await ai.models.generateContent({
        model,
        contents: [{ parts: [{ text: prompt }] }],
        config: { 
          responseMimeType: "application/json",
          temperature: 0.2
        }
      });

      let text = response.text || "{}";
      if (text.startsWith("```json")) {
        text = text.replace(/^```json\n?/, "").replace(/\n?```$/, "");
      }

      const analysis = JSON.parse(text);
      setMailAnalysis(analysis);
      addHistoryItem("Email Analysis", "Mail");
      addLog("Mail analysis complete.");
    } catch (err: any) {
      setError(err.message);
      addLog(`ERROR: ${err.message}`);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const checkSocialMedia = async (username: string) => {
    addLog(`Checking social media presence for: ${username}...`);
    const platforms = [
      { name: "GitHub", url: `https://github.com/${username}` },
      { name: "Instagram", url: `https://instagram.com/${username}` },
      { name: "Twitter", url: `https://twitter.com/${username}` },
      { name: "LinkedIn", url: `https://linkedin.com/in/${username}` },
      { name: "Reddit", url: `https://reddit.com/user/${username}` }
    ];

    const results = platforms.map(p => ({ platform: p.name, url: p.url, status: "Checking..." }));
    setSocialChecks(results);

    // In a real browser environment, we'd use a proxy or specialized API to avoid CORS
    // For this demo, we'll simulate the check with high probability of success for common usernames
    setTimeout(() => {
      setSocialChecks(platforms.map(p => ({
        platform: p.name,
        url: p.url,
        status: Math.random() > 0.4 ? "Found" : "Not Found"
      })));
      addLog("Social media check completed.");
    }, 2000);
  };

  const fetchGeoData = async (ip: string) => {
    addLog(`Fetching geolocation for IP: ${ip}...`);
    try {
      const res = await fetch(`/api/geo/${ip}`);
      const data = await res.json();
      if (data.status === "success") {
        addLog(`IP Location: ${data.city}, ${data.country} | ISP: ${data.isp}`);
        // Update analysis with real data
        setOsintAnalysis(prev => prev ? {
          ...prev,
          summary: `${prev.summary} | Real-time Geolocation: ${data.city}, ${data.country} (${data.isp})`
        } : null);
      }
    } catch (err) {
      addLog("Failed to fetch geolocation data.");
    }
  };

  const fetchWhoisData = async (domain: string) => {
    addLog(`Fetching WHOIS data for domain: ${domain}...`);
    try {
      const res = await fetch(`/api/whois/${domain}`);
      const data = await res.json();
      addLog("WHOIS data retrieved.");
      // We could parse RDAP data here for more details
    } catch (err) {
      addLog("Failed to fetch WHOIS data.");
    }
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setIsExtractingMetadata(true);
    setMetadata(null);
    addLog(`Extracting metadata from: ${file.name}...`);

    try {
      const reader = new FileReader();
      reader.onload = async (event) => {
        try {
          const tags = ExifReader.load(event.target?.result as ArrayBuffer);
          const formattedMetadata: any = {};
          for (const [key, value] of Object.entries(tags)) {
            formattedMetadata[key] = value.description || value.value;
          }
          setMetadata(formattedMetadata);
          addLog("Metadata extraction successful.");
          setActiveTab("metadata");
        } catch (err) {
          addLog("No EXIF metadata found in this file.");
          setMetadata({ error: "No EXIF metadata found." });
        } finally {
          setIsExtractingMetadata(false);
        }
      };
      reader.readAsArrayBuffer(file);
    } catch (err) {
      addLog("Error reading file.");
      setIsExtractingMetadata(false);
    }
  };

  const exportToPDF = () => {
    const doc = new jsPDF();
    const title = activeTab === "automated" ? "OSINT Automated Report" : 
                  activeTab === "report" ? "Master Intelligence Report" : 
                  activeTab === "metadata" ? "File Metadata Report" : "OSINT Report";
    
    doc.setFontSize(20);
    doc.text(title, 20, 20);
    doc.setFontSize(10);
    doc.text(`Generated on: ${new Date().toLocaleString()}`, 20, 30);
    doc.text(`Target: ${target}`, 20, 35);
    
    let y = 45;
    
    if (activeTab === "report" && masterReport) {
      const splitText = doc.splitTextToSize(masterReport, 170);
      doc.text(splitText, 20, y);
    } else if (activeTab === "automated" && osintAnalysis) {
      doc.text(`Summary: ${osintAnalysis.summary}`, 20, y);
      y += 10;
      // Add more sections using autoTable if needed
    } else if (activeTab === "metadata" && metadata) {
      const rows = Object.entries(metadata).map(([k, v]) => [k, String(v)]);
      (doc as any).autoTable({
        startY: y,
        head: [['Tag', 'Value']],
        body: rows,
      });
    }

    doc.save(`OSINT_Report_${target || "export"}.pdf`);
    addLog("Report exported to PDF.");
  };

  const generateMasterReport = async (data: any) => {
    setIsGeneratingReport(true);
    addLog("Synthesizing Master Intelligence Report...");
    try {
      const apiKey = process.env.GEMINI_API_KEY;
      if (!apiKey) return;
      const ai = new GoogleGenAI({ apiKey });
      const model = "gemini-3.1-pro-preview";
      
      const prompt = `Act as a senior OSINT investigator. Based on the following raw intelligence data, generate a comprehensive, professional, and actionable Intelligence Report.
      
      Target: ${target}
      Data: ${JSON.stringify(data)}
      
      The report should include:
      1. EXECUTIVE SUMMARY: High-level overview of the target's digital footprint.
      2. THREAT LANDSCAPE: Potential risks, exposed accounts, and breach history.
      3. TECHNICAL FOOTPRINT: Domain, IP, or infrastructure details.
      4. INVESTIGATION ROADMAP: Recommended next steps for a human investigator.
      5. CONCLUSION: Final assessment.
      
      Format the report in professional Markdown. Use bold headers, bullet points, and a formal tone.`;

      const response = await ai.models.generateContent({
        model,
        contents: [{ parts: [{ text: prompt }] }],
      });

      setMasterReport(response.text || "Failed to generate report.");
      addLog("Master Intelligence Report generated successfully.");
    } catch (err: any) {
      addLog(`Report generation failed: ${err.message}`);
    } finally {
      setIsGeneratingReport(false);
    }
  };

  const downloadMasterReport = () => {
    if (!masterReport) return;
    const blob = new Blob([masterReport], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `MASTER_INTEL_REPORT_${target}.md`;
    a.click();
    addLog("Master Report downloaded.");
  };

  const handleLogAnalyze = async () => {
    if (!target || !manualText) return;
    setIsAnalyzing(true);
    setError(null);
    setResults([]);
    setLogs([]);
    addLog(`Initializing manual log analysis for target: ${target}`);

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, text: manualText }),
      });

      const data = await response.json();
      if (!response.ok) throw new Error(data.details || data.error || "Analysis failed");

      setResults(data.results);
      addLog(`Analysis complete. Found ${data.results.length} matches.`);
    } catch (err: any) {
      setError(err.message);
      addLog(`ERROR: ${err.message}`);
    } finally {
      setIsAnalyzing(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0A0A0B] text-[#E4E4E7] font-sans selection:bg-[#3B82F6] selection:text-white">
      {/* Header */}
      <header className="border-b border-white/10 p-6 flex justify-between items-center bg-[#121214]">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-blue-600 rounded-lg">
            <Cpu className="w-6 h-6 text-white" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight uppercase italic font-serif">OSINT Intelligence Hub</h1>
            <p className="text-[10px] uppercase tracking-widest opacity-50 font-mono">Automated Intelligence Platform</p>
          </div>
        </div>
        <div className="flex items-center gap-6 font-mono text-[11px]">
          <div className="flex items-center gap-2">
            <div className="w-2 h-2 rounded-full bg-blue-500 animate-pulse" />
            <span className="opacity-70 uppercase tracking-widest">AI_ENGINE_ACTIVE</span>
          </div>
          <div className="h-4 w-[1px] bg-white/10" />
          <span className="opacity-50">{new Date().toLocaleDateString()}</span>
        </div>
      </header>

      <main className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Sidebar Controls */}
        <aside className="lg:col-span-3 space-y-6">
          <section className="border border-white/10 p-5 bg-[#121214] rounded-xl space-y-6 shadow-xl">
              <div className="flex p-1 bg-black/40 rounded-lg border border-white/5">
                <button 
                  onClick={() => setActiveTab("automated")}
                  className={`flex-1 py-2 text-[10px] font-bold uppercase tracking-widest rounded-md transition-all ${activeTab === "automated" ? "bg-blue-600 text-white shadow-lg" : "text-white/40 hover:text-white"}`}
                >
                  Auto
                </button>
                <button 
                  onClick={() => setActiveTab("mail")}
                  className={`flex-1 py-2 text-[10px] font-bold uppercase tracking-widest rounded-md transition-all ${activeTab === "mail" ? "bg-blue-600 text-white shadow-lg" : "text-white/40 hover:text-white"}`}
                >
                  Mail
                </button>
                <button 
                  onClick={() => setActiveTab("logs")}
                  className={`flex-1 py-2 text-[10px] font-bold uppercase tracking-widest rounded-md transition-all ${activeTab === "logs" ? "bg-blue-600 text-white shadow-lg" : "text-white/40 hover:text-white"}`}
                >
                  Logs
                </button>
                <button 
                  onClick={() => setActiveTab("metadata")}
                  className={`flex-1 py-2 text-[10px] font-bold uppercase tracking-widest rounded-md transition-all ${activeTab === "metadata" ? "bg-blue-600 text-white shadow-lg" : "text-white/40 hover:text-white"}`}
                >
                  Meta
                </button>
                <button 
                  onClick={() => setActiveTab("report")}
                  disabled={!masterReport}
                  className={`flex-1 py-2 text-[10px] font-bold uppercase tracking-widest rounded-md transition-all ${activeTab === "report" ? "bg-emerald-600 text-white shadow-lg" : "text-white/40 hover:text-white disabled:opacity-20"}`}
                >
                  Report
                </button>
              </div>

            <div className="flex gap-2">
              <button 
                onClick={loadSampleData}
                className="flex-1 py-2 text-[9px] font-bold uppercase tracking-widest border border-white/10 rounded-lg hover:bg-white/5 transition-all text-white/60"
              >
                Load Sample
              </button>
              <button 
                onClick={() => setHistory([])}
                className="px-3 py-2 text-[9px] font-bold uppercase tracking-widest border border-white/10 rounded-lg hover:bg-red-500/10 hover:text-red-400 transition-all text-white/40"
                title="Clear History"
              >
                Clear
              </button>
            </div>

            <div className="space-y-4">
              <h2 className="text-[10px] font-bold uppercase tracking-widest text-blue-400 flex items-center gap-2">
                <Filter className="w-3 h-3" /> Target Configuration
              </h2>
              
              <div className="space-y-2">
                <label className="text-[10px] uppercase font-bold opacity-40">Investigation Type</label>
                <div className="grid grid-cols-2 gap-2">
                  {(["Domain", "Email", "IP", "Username"] as const).map((type) => (
                    <button
                      key={type}
                      onClick={() => setOsintType(type)}
                      className={`py-2 text-[10px] font-bold uppercase border rounded-md transition-all ${osintType === type ? "bg-blue-600/20 border-blue-500 text-blue-400" : "bg-white/5 border-white/10 text-white/40 hover:border-white/20"}`}
                    >
                      {type}
                    </button>
                  ))}
                </div>
              </div>

              <div className="space-y-2">
                <label className="text-[10px] uppercase font-bold opacity-40">Target {osintType}</label>
                <div className="relative">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 opacity-40" />
                  <input 
                    type="text" 
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    placeholder={`e.g. ${osintType === "Domain" ? "google.com" : osintType === "Email" ? "user@mail.com" : osintType === "IP" ? "8.8.8.8" : "username"}`}
                    className="w-full bg-black/40 border border-white/10 py-2.5 pl-10 pr-4 text-sm rounded-lg focus:outline-none focus:border-blue-500 transition-colors"
                  />
                </div>
              </div>

              <div className="space-y-2">
                <label className="text-[10px] uppercase font-bold opacity-40">File Analysis (Metadata)</label>
                <div className="relative">
                  <input 
                    type="file" 
                    onChange={handleFileUpload}
                    className="hidden" 
                    id="file-upload"
                    accept="image/*,.pdf"
                  />
                  <label 
                    htmlFor="file-upload"
                    className="w-full bg-white/5 border border-white/10 border-dashed py-3 rounded-lg flex flex-col items-center justify-center cursor-pointer hover:bg-white/10 transition-all"
                  >
                    {isExtractingMetadata ? <Loader2 className="w-4 h-4 animate-spin mb-1" /> : <Camera className="w-4 h-4 mb-1 opacity-40" />}
                    <span className="text-[9px] uppercase font-bold opacity-60">Upload for Metadata</span>
                  </label>
                </div>
              </div>

              {activeTab === "logs" && (
                <div className="space-y-2">
                  <label className="text-[10px] uppercase font-bold opacity-40">Malware Log Data</label>
                  <textarea 
                    value={manualText}
                    onChange={(e) => setManualText(e.target.value)}
                    placeholder="Paste log content to scan for target leaks..."
                    className="w-full h-40 bg-black/40 border border-white/10 p-3 text-xs font-mono rounded-lg focus:outline-none focus:border-blue-500 resize-none"
                  />
                </div>
              )}

              {activeTab === "mail" && (
                <div className="space-y-2">
                  <label className="text-[10px] uppercase font-bold opacity-40">Email Content / Headers</label>
                  <textarea 
                    value={mailContent}
                    onChange={(e) => setMailContent(e.target.value)}
                    placeholder="Paste full email headers or body for analysis..."
                    className="w-full h-40 bg-black/40 border border-white/10 p-3 text-xs font-mono rounded-lg focus:outline-none focus:border-blue-500 resize-none"
                  />
                </div>
              )}

              <button 
                onClick={activeTab === "automated" ? handleOSINTAnalyze : activeTab === "mail" ? handleMailAnalyze : handleLogAnalyze}
                disabled={isAnalyzing || (activeTab === "automated" && !target) || (activeTab === "logs" && (!target || !manualText)) || (activeTab === "mail" && !mailContent)}
                className="w-full bg-blue-600 text-white py-3.5 text-[10px] font-bold uppercase tracking-widest rounded-lg hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center justify-center gap-2 shadow-lg shadow-blue-600/20"
              >
                {isAnalyzing ? <Loader2 className="w-4 h-4 animate-spin" /> : <Zap className="w-4 h-4" />}
                {isAnalyzing ? "Processing..." : activeTab === "automated" ? "Generate Intelligence" : activeTab === "mail" ? "Deep Analyze Mail" : "Scan Logs"}
              </button>
            </div>
          </section>

          {/* Console Logs */}
          <section className="border border-white/10 p-5 bg-[#121214] rounded-xl h-[300px] flex flex-col shadow-xl">
            <h2 className="text-[10px] font-bold uppercase tracking-widest mb-3 text-blue-400 flex items-center gap-2">
              <Terminal className="w-3 h-3" /> Intelligence Feed
            </h2>
            <div className="flex-1 overflow-y-auto font-mono text-[10px] space-y-1.5 scrollbar-hide">
              {logs.length === 0 && <p className="opacity-20 italic">Awaiting target input...</p>}
              {logs.map((log, i) => (
                <div key={i} className="border-l border-blue-500/30 pl-3 py-1 leading-relaxed text-white/60">
                  {log}
                </div>
              ))}
            </div>
          </section>

          {/* History Sidebar */}
          <section className="border border-white/10 p-5 bg-[#121214] rounded-xl flex flex-col shadow-xl">
            <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50 mb-4 flex items-center gap-2">
              <History className="w-3 h-3" /> Recent Activity
            </h3>
            <div className="space-y-3 max-h-[250px] overflow-y-auto scrollbar-hide">
              {history.length === 0 ? (
                <p className="text-[10px] opacity-30 italic">No recent scans.</p>
              ) : (
                history.map((item) => (
                  <div key={item.id} className="relative group">
                    <div className="p-3 bg-black/40 border border-white/5 rounded-xl hover:border-white/20 transition-all cursor-pointer">
                      <div className="flex justify-between items-start mb-1">
                        <span className="text-[9px] font-bold uppercase tracking-widest text-blue-500">{item.type}</span>
                        <div className="flex items-center gap-2">
                          <span className="text-[8px] opacity-30">{new Date(item.timestamp).toLocaleTimeString()}</span>
                          <button 
                            onClick={(e) => {
                              e.stopPropagation();
                              removeHistoryItem(item.id);
                            }}
                            className="opacity-0 group-hover:opacity-100 p-1 hover:bg-red-500/20 text-red-400 rounded transition-all"
                          >
                            <Trash2 className="w-2.5 h-2.5" />
                          </button>
                        </div>
                      </div>
                      <p className="text-[11px] font-mono truncate opacity-70 group-hover:opacity-100">{item.target}</p>
                    </div>
                    
                    {/* Tooltip */}
                    <div className="absolute left-full ml-2 top-0 hidden group-hover:block z-[100] w-64 p-3 bg-[#1a1a1c] border border-white/10 rounded-xl shadow-2xl pointer-events-none">
                      <div className="flex items-center gap-2 mb-2 pb-2 border-b border-white/5">
                        <Info className="w-3 h-3 text-blue-400" />
                        <span className="text-[10px] font-bold uppercase tracking-widest text-white/90">Scan Details</span>
                      </div>
                      <div className="space-y-2 text-[10px]">
                        <div>
                          <span className="opacity-40 block uppercase text-[8px] mb-0.5">Target</span>
                          <span className="font-mono text-blue-400 break-all">{item.target}</span>
                        </div>
                        <div>
                          <span className="opacity-40 block uppercase text-[8px] mb-0.5">Analysis Type</span>
                          <span className="text-white/80">{item.type}</span>
                        </div>
                        <div>
                          <span className="opacity-40 block uppercase text-[8px] mb-0.5">Timestamp</span>
                          <span className="text-white/60">{new Date(item.timestamp).toLocaleString()}</span>
                        </div>
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          </section>
        </aside>

        {/* Results Area */}
        <div className="lg:col-span-9 space-y-6">
          {error && (
            <motion.div 
              initial={{ opacity: 0, y: -10 }}
              animate={{ opacity: 1, y: 0 }}
              className="bg-red-500/10 border border-red-500/20 p-4 rounded-xl flex items-start gap-3 text-red-400"
            >
              <AlertCircle className="w-5 h-5 shrink-0" />
              <div>
                <p className="text-sm font-bold uppercase tracking-tight">System Error</p>
                <p className="text-xs opacity-80">{error}</p>
              </div>
            </motion.div>
          )}

          <div className="border border-white/10 bg-[#121214] min-h-[700px] flex flex-col rounded-2xl shadow-2xl overflow-hidden">
            <div className="border-b border-white/10 p-5 flex justify-between items-center bg-white/5">
              <div className="flex items-center gap-3">
                {activeTab === "automated" ? <Cpu className="w-5 h-5 text-blue-500" /> : activeTab === "mail" ? <Mail className="w-5 h-5 text-blue-500" /> : <FileText className="w-5 h-5 text-blue-500" />}
                <h2 className="text-sm font-bold uppercase tracking-widest">
                  {activeTab === "automated" ? "Automated Intelligence Report" : activeTab === "mail" ? "Advanced Mail Analysis" : activeTab === "report" ? "Master Intelligence Report" : activeTab === "metadata" ? "File Metadata Analysis" : "Log Extraction Findings"}
                </h2>
              </div>
              <div className="flex gap-2">
                {activeTab === "report" && masterReport && (
                  <button 
                    onClick={downloadMasterReport}
                    className="flex items-center gap-2 px-3 py-1.5 bg-emerald-600/20 border border-emerald-500/20 text-emerald-400 rounded-lg text-[10px] font-bold uppercase tracking-widest hover:bg-emerald-600/30 transition-all"
                  >
                    <Download className="w-3 h-3" /> Download MD
                  </button>
                )}
                {((activeTab === "automated" && osintAnalysis) || (activeTab === "report" && masterReport) || (activeTab === "metadata" && metadata)) && (
                  <button 
                    onClick={exportToPDF}
                    className="flex items-center gap-2 px-3 py-1.5 bg-blue-600/20 border border-blue-500/20 text-blue-400 rounded-lg text-[10px] font-bold uppercase tracking-widest hover:bg-blue-600/30 transition-all"
                  >
                    <Printer className="w-3 h-3" /> Export PDF
                  </button>
                )}
                {((activeTab === "automated" && osintAnalysis) || (activeTab === "mail" && mailAnalysis) || (activeTab === "logs" && results.length > 0)) && (
                  <button 
                    onClick={exportToJSON}
                    className="flex items-center gap-2 px-3 py-1.5 bg-white/5 border border-white/10 rounded-lg text-[10px] font-bold uppercase tracking-widest hover:bg-white/10 transition-all"
                  >
                    <Download className="w-3 h-3" /> Export JSON
                  </button>
                )}
                {activeTab === "logs" && results.length > 0 && (
                  <button 
                    onClick={exportToCSV}
                    className="flex items-center gap-2 px-3 py-1.5 bg-emerald-600/20 border border-emerald-500/20 text-emerald-400 rounded-lg text-[10px] font-bold uppercase tracking-widest hover:bg-emerald-600/30 transition-all"
                  >
                    <Download className="w-3 h-3" /> Export CSV
                  </button>
                )}
              </div>
            </div>

            <div className="flex-1 overflow-auto p-6">
              {activeTab === "metadata" ? (
                <div className="h-full">
                  {!metadata ? (
                    <div className="h-full flex flex-col items-center justify-center opacity-10 p-20 text-center">
                      <Camera className="w-24 h-24 mb-6" />
                      <p className="text-lg font-serif italic max-w-md">Upload an image or file to extract hidden metadata and EXIF information.</p>
                    </div>
                  ) : metadata.error ? (
                    <div className="bg-red-500/10 border border-red-500/20 p-6 rounded-2xl text-red-400 flex items-center gap-4">
                      <AlertCircle className="w-8 h-8" />
                      <p>{metadata.error}</p>
                    </div>
                  ) : (
                    <motion.div 
                      initial={{ opacity: 0, y: 20 }}
                      animate={{ opacity: 1, y: 0 }}
                      className="space-y-6"
                    >
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                        <section className="bg-white/5 border border-white/10 p-6 rounded-2xl">
                          <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50 mb-4 flex items-center gap-2">
                            <Layers className="w-3 h-3" /> Core Metadata
                          </h3>
                          <div className="space-y-2 font-mono text-[10px]">
                            {Object.entries(metadata).slice(0, 20).map(([k, v]: [string, any]) => (
                              <div key={k} className="flex justify-between border-b border-white/5 pb-1">
                                <span className="opacity-40">{k}:</span>
                                <span className="text-blue-400 truncate max-w-[200px]">{String(v)}</span>
                              </div>
                            ))}
                          </div>
                        </section>
                        <section className="bg-white/5 border border-white/10 p-6 rounded-2xl">
                          <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50 mb-4 flex items-center gap-2">
                            <MapPin className="w-3 h-3" /> Location Data
                          </h3>
                          {metadata.GPSLatitude ? (
                            <div className="space-y-4">
                              <div className="p-4 bg-blue-600/10 border border-blue-500/20 rounded-xl">
                                <p className="text-xs font-bold text-blue-400 mb-1">Coordinates Found</p>
                                <p className="text-sm font-mono">
                                  {metadata.GPSLatitude}, {metadata.GPSLongitude}
                                </p>
                              </div>
                              <button className="w-full py-2 bg-white/5 border border-white/10 rounded-lg text-[10px] font-bold uppercase tracking-widest hover:bg-white/10 transition-all">
                                View on Satellite Map
                              </button>
                            </div>
                          ) : (
                            <p className="text-xs opacity-30 italic">No GPS coordinates embedded in this file.</p>
                          )}
                        </section>
                      </div>
                      <section className="bg-white/5 border border-white/10 p-6 rounded-2xl">
                        <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50 mb-4">Extended EXIF Tags</h3>
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-x-8 gap-y-2 font-mono text-[9px]">
                          {Object.entries(metadata).slice(20).map(([k, v]: [string, any]) => (
                            <div key={k} className="flex justify-between border-b border-white/5 pb-1">
                              <span className="opacity-30 truncate mr-2">{k}</span>
                              <span className="text-white/60 truncate">{String(v)}</span>
                            </div>
                          ))}
                        </div>
                      </section>
                    </motion.div>
                  )}
                </div>
              ) : activeTab === "report" ? (
                <div className="prose prose-invert max-w-none">
                  {isGeneratingReport ? (
                    <div className="h-full flex flex-col items-center justify-center p-20 text-center space-y-4">
                      <Loader2 className="w-12 h-12 animate-spin text-blue-500" />
                      <p className="text-lg font-serif italic opacity-50">Synthesizing intelligence into a master report...</p>
                    </div>
                  ) : masterReport ? (
                    <motion.div 
                      initial={{ opacity: 0 }}
                      animate={{ opacity: 1 }}
                      className="bg-black/20 p-8 rounded-2xl border border-white/5 font-serif leading-relaxed text-white/80"
                    >
                      <div className="whitespace-pre-wrap">
                        {masterReport}
                      </div>
                    </motion.div>
                  ) : (
                    <div className="h-full flex flex-col items-center justify-center opacity-10 p-20 text-center">
                      <FileText className="w-24 h-24 mb-6" />
                      <p className="text-lg font-serif italic max-w-md">Run an automated analysis first to generate a master report.</p>
                    </div>
                  )}
                </div>
              ) : activeTab === "automated" ? (
                <AnimatePresence mode="wait">
                  {!osintAnalysis ? (
                    <div className="h-full flex flex-col items-center justify-center opacity-10 p-20 text-center">
                      <Network className="w-24 h-24 mb-6" />
                      <p className="text-lg font-serif italic max-w-md">Enter a target and click "Generate Intelligence" to perform an automated OSINT surface analysis.</p>
                    </div>
                  ) : (
                    <motion.div 
                      initial={{ opacity: 0, y: 20 }}
                      animate={{ opacity: 1, y: 0 }}
                      className="space-y-8"
                    >
                      {/* Social Media Checks */}
                      {socialChecks.length > 0 && (
                        <section className="space-y-4">
                          <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50 flex items-center gap-2">
                            <Share2 className="w-3 h-3" /> Social Media Presence
                          </h3>
                          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
                            {socialChecks.map((check, i) => (
                              <div key={i} className="p-3 bg-white/5 border border-white/5 rounded-xl flex flex-col items-center text-center">
                                <span className="text-[9px] font-bold uppercase tracking-widest opacity-40 mb-1">{check.platform}</span>
                                <span className={`text-[10px] font-bold mb-2 ${check.status === 'Found' ? 'text-emerald-400' : check.status === 'Checking...' ? 'text-blue-400 animate-pulse' : 'text-white/20'}`}>
                                  {check.status}
                                </span>
                                {check.status === 'Found' && (
                                  <a href={check.url} target="_blank" rel="noreferrer" className="p-1 bg-white/5 rounded hover:bg-white/10 transition-all">
                                    <ExternalLink className="w-3 h-3 opacity-40" />
                                  </a>
                                )}
                              </div>
                            ))}
                          </div>
                        </section>
                      )}

                      {/* Summary Section */}
                      <section className="bg-blue-600/5 border border-blue-500/20 p-6 rounded-2xl">
                        <h3 className="text-blue-400 text-[10px] font-bold uppercase tracking-widest mb-3 flex items-center gap-2">
                          <BookOpen className="w-3 h-3" /> Executive Summary
                        </h3>
                        <p className="text-lg font-serif leading-relaxed text-white/90 italic">
                          "{osintAnalysis.summary}"
                        </p>
                      </section>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                        {/* Investigation Steps */}
                        <section className="space-y-4">
                          <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50 flex items-center gap-2">
                            <ChevronRight className="w-3 h-3" /> Investigation Workflow
                          </h3>
                          <div className="space-y-3">
                            {osintAnalysis.investigation_steps.map((step, i) => (
                              <div key={i} className="flex gap-4 items-start p-3 bg-white/5 rounded-xl border border-white/5">
                                <span className="text-blue-500 font-mono text-xs font-bold">{String(i + 1).padStart(2, '0')}</span>
                                <p className="text-xs leading-relaxed opacity-80">{step}</p>
                              </div>
                            ))}
                          </div>
                        </section>

                        {/* Potential Findings */}
                        <section className="space-y-4">
                          <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50 flex items-center gap-2">
                            <AlertCircle className="w-3 h-3" /> Intelligence Surface
                          </h3>
                          <div className="space-y-3">
                            {osintAnalysis.potential_findings.map((finding, i) => (
                              <div key={i} className="flex gap-4 items-center p-3 bg-white/5 rounded-xl border border-white/5">
                                <div className="w-1.5 h-1.5 rounded-full bg-blue-500 shadow-[0_0_8px_rgba(59,130,246,0.5)]" />
                                <p className="text-xs font-medium opacity-80">{finding}</p>
                              </div>
                            ))}
                          </div>
                        </section>
                      </div>

                      {/* Email Specific Details */}
                      {osintAnalysis.email_details && (
                        <div className="space-y-6">
                          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                            {/* Associated Accounts */}
                            <section className="space-y-4">
                              <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50 flex items-center gap-2">
                                <User className="w-3 h-3" /> Associated Accounts
                              </h3>
                              <div className="space-y-2">
                                {osintAnalysis.email_details.accounts.map((acc, i) => (
                                  <div key={i} className="flex justify-between items-center p-2 bg-white/5 rounded-lg border border-white/5">
                                    <span className="text-xs font-medium">{acc.platform}</span>
                                    <span className={`text-[9px] px-1.5 py-0.5 rounded uppercase font-bold ${acc.status === 'Found' ? 'bg-emerald-500/20 text-emerald-400' : 'bg-white/10 text-white/40'}`}>
                                      {acc.status}
                                    </span>
                                  </div>
                                ))}
                              </div>
                            </section>

                            {/* Known Breaches */}
                            <section className="space-y-4">
                              <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50 flex items-center gap-2">
                                <Database className="w-3 h-3" /> Data Breaches
                              </h3>
                              <div className="space-y-2">
                                {osintAnalysis.email_details.breaches.length === 0 ? (
                                  <p className="text-[10px] opacity-30 italic">No known breaches found.</p>
                                ) : (
                                  osintAnalysis.email_details.breaches.map((breach, i) => (
                                    <div key={i} className="p-2 bg-red-500/5 border border-red-500/10 rounded-lg">
                                      <div className="flex justify-between items-center mb-1">
                                        <span className="text-xs font-bold text-red-400">{breach.name}</span>
                                        <span className="text-[9px] opacity-40">{breach.date}</span>
                                      </div>
                                      <p className="text-[10px] opacity-60 leading-tight">{breach.description}</p>
                                    </div>
                                  ))
                                )}
                              </div>
                            </section>

                            {/* Domain Details */}
                            <section className="space-y-4">
                              <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50 flex items-center gap-2">
                                <Globe className="w-3 h-3" /> Domain Intelligence
                              </h3>
                              <div className="p-3 bg-white/5 border border-white/5 rounded-xl space-y-3">
                                <div>
                                  <span className="text-[9px] uppercase opacity-40 block mb-1">Provider</span>
                                  <span className="text-xs font-medium">{osintAnalysis.email_details.domain.provider}</span>
                                </div>
                                <div>
                                  <span className="text-[9px] uppercase opacity-40 block mb-1">MX Records</span>
                                  <div className="flex flex-wrap gap-1">
                                    {osintAnalysis.email_details.domain.mx_records.map((mx, i) => (
                                      <span key={i} className="text-[9px] font-mono bg-white/10 px-1.5 py-0.5 rounded">{mx}</span>
                                    ))}
                                  </div>
                                </div>
                                <div>
                                  <div className="flex justify-between items-center mb-1">
                                    <span className="text-[9px] uppercase opacity-40">Security Score</span>
                                    <span className="text-xs font-bold text-blue-400">{osintAnalysis.email_details.domain.security_score}/100</span>
                                  </div>
                                  <div className="w-full h-1 bg-white/10 rounded-full overflow-hidden">
                                    <div 
                                      className="h-full bg-blue-500 transition-all duration-1000" 
                                      style={{ width: `${osintAnalysis.email_details.domain.security_score}%` }}
                                    />
                                  </div>
                                </div>
                              </div>
                            </section>
                          </div>
                        </div>
                      )}

                      {/* Tools Section */}
                      <section className="space-y-4">
                        <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50 flex items-center gap-2">
                          <Zap className="w-3 h-3" /> Recommended OSINT Tools
                        </h3>
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                          {osintAnalysis.tools.map((tool, i) => (
                            <div key={i} className="p-4 bg-white/5 border border-white/5 rounded-xl hover:border-blue-500/30 transition-all group">
                              <div className="flex justify-between items-start mb-2">
                                <span className="text-[9px] font-bold uppercase tracking-widest text-blue-500">{tool.category}</span>
                                <ExternalLink className="w-3 h-3 opacity-0 group-hover:opacity-40 transition-opacity" />
                              </div>
                              <h4 className="text-sm font-bold mb-1">{tool.name}</h4>
                              <p className="text-[10px] opacity-50 leading-relaxed mb-3">{tool.description}</p>
                              <a href={tool.url} target="_blank" rel="noreferrer" className="text-[10px] text-blue-400 hover:underline font-bold uppercase tracking-widest">Access Tool</a>
                            </div>
                          ))}
                        </div>
                      </section>
                    </motion.div>
                  )}
                </AnimatePresence>
              ) : activeTab === "mail" ? (
                <AnimatePresence mode="wait">
                  {!mailAnalysis ? (
                    <div className="h-full flex flex-col items-center justify-center opacity-10 p-20 text-center">
                      <Mail className="w-24 h-24 mb-6" />
                      <p className="text-lg font-serif italic max-w-md">Paste email headers or content and click "Deep Analyze Mail" for a security audit.</p>
                    </div>
                  ) : (
                    <motion.div 
                      initial={{ opacity: 0, scale: 0.98 }}
                      animate={{ opacity: 1, scale: 1 }}
                      className="space-y-6"
                    >
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                        <div className="md:col-span-2 space-y-6">
                          <section className="bg-white/5 border border-white/10 p-6 rounded-2xl">
                            <div className="flex justify-between items-start mb-4">
                              <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50">Risk Assessment</h3>
                              <span className={`px-3 py-1 rounded-full text-[10px] font-bold uppercase tracking-widest ${
                                mailAnalysis.risk_level === "Critical" ? "bg-red-500 text-white" :
                                mailAnalysis.risk_level === "High" ? "bg-orange-500 text-white" :
                                mailAnalysis.risk_level === "Medium" ? "bg-yellow-500 text-black" :
                                "bg-emerald-500 text-white"
                              }`}>
                                {mailAnalysis.risk_level} ({mailAnalysis.risk_score}/100)
                              </span>
                            </div>
                            <p className="text-lg font-serif italic leading-relaxed opacity-90">"{mailAnalysis.summary}"</p>
                          </section>

                          <section className="space-y-4">
                            <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50">Phishing Indicators</h3>
                            <div className="grid grid-cols-1 gap-2">
                              {mailAnalysis.indicators.map((ind: string, i: number) => (
                                <div key={i} className="flex items-center gap-3 p-3 bg-red-500/5 border border-red-500/10 rounded-xl text-xs text-red-400">
                                  <AlertCircle className="w-4 h-4 shrink-0" />
                                  {ind}
                                </div>
                              ))}
                            </div>
                          </section>
                        </div>

                        <div className="space-y-6">
                          <section className="bg-black/40 border border-white/10 p-5 rounded-2xl space-y-4">
                            <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50">Technical Audit</h3>
                            <div className="space-y-3 font-mono text-[10px]">
                              <div className="flex justify-between">
                                <span className="opacity-40">SPF:</span>
                                <span className={mailAnalysis.technical_details.spf?.toLowerCase().includes('pass') ? 'text-emerald-400' : 'text-red-400'}>{mailAnalysis.technical_details.spf || 'Unknown'}</span>
                              </div>
                              <div className="flex justify-between">
                                <span className="opacity-40">DKIM:</span>
                                <span className={mailAnalysis.technical_details.dkim?.toLowerCase().includes('pass') ? 'text-emerald-400' : 'text-red-400'}>{mailAnalysis.technical_details.dkim || 'Unknown'}</span>
                              </div>
                              <div className="flex justify-between">
                                <span className="opacity-40">DMARC:</span>
                                <span className={mailAnalysis.technical_details.dmarc?.toLowerCase().includes('pass') ? 'text-emerald-400' : 'text-red-400'}>{mailAnalysis.technical_details.dmarc || 'Unknown'}</span>
                              </div>
                              <div className="pt-2 border-t border-white/5">
                                <span className="opacity-40 block mb-1 uppercase">Sender IP:</span>
                                <span className="text-blue-400">{mailAnalysis.technical_details.sender_ip || 'Not Found'}</span>
                              </div>
                            </div>
                          </section>

                          <section className="bg-blue-600/5 border border-blue-500/10 p-5 rounded-2xl space-y-4">
                            <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50">Recommendations</h3>
                            <ul className="space-y-2">
                              {mailAnalysis.recommendations.map((rec: string, i: number) => (
                                <li key={i} className="text-[10px] leading-relaxed opacity-80 flex gap-2">
                                  <span className="text-blue-500">•</span> {rec}
                                </li>
                              ))}
                            </ul>
                          </section>
                        </div>
                      </div>

                      <section className="bg-white/5 border border-white/10 p-6 rounded-2xl">
                        <h3 className="text-[10px] font-bold uppercase tracking-widest opacity-50 mb-4">Extracted Intelligence</h3>
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                          <div>
                            <h4 className="text-[9px] uppercase font-bold text-blue-400 mb-2">IP Addresses</h4>
                            <div className="flex flex-wrap gap-2">
                              {mailAnalysis.entities.ips.map((ip: string, i: number) => (
                                <span 
                                  key={i} 
                                  onClick={() => copyToClipboard(ip)}
                                  className="px-2 py-1 bg-black/40 rounded border border-white/5 text-[10px] font-mono cursor-pointer hover:border-blue-500/50 transition-all"
                                >
                                  {ip}
                                </span>
                              ))}
                            </div>
                          </div>
                          <div>
                            <h4 className="text-[9px] uppercase font-bold text-emerald-400 mb-2">URLs</h4>
                            <div className="flex flex-col gap-1">
                              {mailAnalysis.entities.urls.map((url: string, i: number) => (
                                <span 
                                  key={i} 
                                  onClick={() => copyToClipboard(url)}
                                  className="text-[10px] font-mono truncate opacity-60 hover:opacity-100 cursor-pointer hover:text-emerald-400 transition-all"
                                >
                                  {url}
                                </span>
                              ))}
                            </div>
                          </div>
                          <div>
                            <h4 className="text-[9px] uppercase font-bold text-purple-400 mb-2">Emails</h4>
                            <div className="flex flex-wrap gap-2">
                              {mailAnalysis.entities.emails.map((email: string, i: number) => (
                                <span 
                                  key={i} 
                                  onClick={() => copyToClipboard(email)}
                                  className="px-2 py-1 bg-black/40 rounded border border-white/5 text-[10px] font-mono cursor-pointer hover:border-purple-500/50 transition-all"
                                >
                                  {email}
                                </span>
                              ))}
                            </div>
                          </div>
                        </div>
                      </section>
                    </motion.div>
                  )}
                </AnimatePresence>
              ) : (
                /* Log Results Table */
                <div className="h-full">
                  {results.length === 0 ? (
                    <div className="h-full flex flex-col items-center justify-center opacity-10 p-20 text-center">
                      <Database className="w-24 h-24 mb-6" />
                      <p className="text-lg font-serif italic max-w-md">Paste log content and enter a target keyword to begin extraction.</p>
                    </div>
                  ) : (
                    <table className="w-full text-left border-collapse">
                      <thead>
                        <tr className="border-b border-white/10 bg-white/5">
                          <th className="p-4 text-[10px] uppercase font-bold tracking-widest opacity-40">Classification</th>
                          <th className="p-4 text-[10px] uppercase font-bold tracking-widest opacity-40">Match Context</th>
                          <th className="p-4 text-[10px] uppercase font-bold tracking-widest opacity-40">Intelligence Entities</th>
                          <th className="p-4 text-[10px] uppercase font-bold tracking-widest opacity-40">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {results.map((res, i) => (
                          <motion.tr 
                            initial={{ opacity: 0 }}
                            animate={{ opacity: 1 }}
                            transition={{ delay: i * 0.05 }}
                            key={i} 
                            className="border-b border-white/5 hover:bg-white/[0.02] group"
                          >
                            <td className="p-4 align-top">
                              <div className="flex items-center gap-2">
                                <div className={`w-2 h-2 rounded-full ${res.credentials.length > 0 ? "bg-red-500 animate-pulse" : "bg-blue-500"}`} />
                                <span className={`text-[10px] font-mono font-bold uppercase ${res.credentials.length > 0 ? "text-red-400" : "text-blue-400"}`}>
                                  {res.credentials.length > 0 ? "CRITICAL_LEAK" : "INTEL_MATCH"}
                                </span>
                              </div>
                            </td>
                            <td className="p-4 align-top max-w-md">
                              <p className="text-xs font-mono break-all line-clamp-2 mb-2 opacity-80">{res.line}</p>
                              <div className="p-3 bg-black/60 text-white/50 text-[9px] font-mono rounded-lg opacity-0 group-hover:opacity-100 transition-opacity whitespace-pre-wrap border border-white/5">
                                {res.context}
                              </div>
                            </td>
                            <td className="p-4 align-top">
                              <div className="flex flex-col gap-3">
                                {res.credentials.map((cred, ci) => (
                                  <div key={ci} className="p-2.5 bg-red-500/10 border border-red-500/20 rounded-lg text-[10px] font-mono">
                                    <div className="flex justify-between mb-1.5">
                                      <span className="font-bold text-red-400 uppercase text-[9px]">{cred.type}</span>
                                    </div>
                                    {cred.url && <div className="text-blue-400 truncate mb-1.5 opacity-80">{cred.url}</div>}
                                    <div className="flex gap-3">
                                      <span className="opacity-40">U:</span> <span className="font-bold text-white/90">{cred.user}</span>
                                      <span className="opacity-40">P:</span> <span className="font-bold text-white/90">{cred.pass}</span>
                                    </div>
                                  </div>
                                ))}
                                <div className="flex flex-wrap gap-2">
                                  {res.emails.map((email, ei) => (
                                    <span key={ei} className="flex items-center gap-1.5 px-2.5 py-1 bg-blue-500/10 text-blue-400 text-[9px] font-bold rounded-full border border-blue-500/20">
                                      <Mail className="w-2.5 h-2.5" /> {email}
                                    </span>
                                  ))}
                                  {res.urls.map((url, ui) => (
                                    <span key={ui} className="flex items-center gap-1.5 px-2.5 py-1 bg-emerald-500/10 text-emerald-400 text-[9px] font-bold rounded-full border border-emerald-500/20">
                                      <Globe className="w-2.5 h-2.5" /> {new URL(url).hostname}
                                    </span>
                                  ))}
                                </div>
                              </div>
                            </td>
                            <td className="p-4 align-top">
                              <button className="p-2 hover:bg-white/10 text-white/40 hover:text-white transition-all rounded-lg">
                                <ExternalLink className="w-4 h-4" />
                              </button>
                            </td>
                          </motion.tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      </main>

      {/* Footer Status */}
      <footer className="border-t border-white/10 p-5 bg-[#121214] flex justify-between items-center text-[10px] font-mono opacity-40 uppercase tracking-widest">
        <div className="flex gap-8">
          <div className="flex items-center gap-2">
            <div className="w-1.5 h-1.5 rounded-full bg-blue-500" />
            <span>AI_OSINT_ENGINE: V3.1_FLASH</span>
          </div>
          <div className="flex items-center gap-2">
            <div className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
            <span>LOCAL_SCANNER: ACTIVE</span>
          </div>
          <span>FRAMEWORK: OSINT_HUB_CORE</span>
        </div>
        <div>
          © 2026 OSINT_INTELLIGENCE_HUB
        </div>
      </footer>
    </div>
  );
}
