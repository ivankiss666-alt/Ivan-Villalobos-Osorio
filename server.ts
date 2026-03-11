import express from "express";
import { createServer as createViteServer } from "vite";
import { stringify } from "csv-stringify/sync";
import dotenv from "dotenv";
import axios from "axios";

dotenv.config();

const app = express();
const PORT = 3000;

app.use(express.json());

// Professional Extractor Logic (Kept for Log OSINT)
function professionalExtractor(text: string, target: string): any[] {
  const results: any[] = [];
  const lines = text.split(/\r?\n/);
  const targetLower = target.toLowerCase();

  // Refined Regex patterns for high-precision entity extraction
  const patterns = {
    // Standard URL pattern with boundary checks
    url: /\bhttps?:\/\/(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_\+.~#?&//=]*)/gi,
    
    // Standard Email pattern with boundary checks
    email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
    
    // Credential patterns using lookbehinds for precision
    user: /(?<=\b(?:user(?:name)?|login|account|email)\s*[:=]\s*)([^\s:|]+)/gi,
    pass: /(?<=\b(?:pass(?:word)?|pwd)\s*[:=]\s*)([^\s:|]+)/gi,
    
    // Stealer Combo pattern: URL:USER:PASS or URL|USER|PASS
    combo: /\b(https?:\/\/[^\s:|]+)[:|]([^\s:|]+)[:|]([^\s:|]+)\b/gi,
  };

  lines.forEach((line, index) => {
    const lineLower = line.toLowerCase();
    
    if (lineLower.includes(targetLower)) {
      const context = lines.slice(Math.max(0, index - 2), index + 3).join("\n");
      const emails = line.match(patterns.email) || [];
      const urls = line.match(patterns.url) || [];
      const credentials: any[] = [];
      
      let comboMatch;
      const comboRegex = new RegExp(patterns.combo);
      while ((comboMatch = comboRegex.exec(line)) !== null) {
        credentials.push({
          url: comboMatch[1],
          user: comboMatch[2],
          pass: comboMatch[3],
          type: "COMBO"
        });
      }

      if (credentials.length === 0) {
        const userMatches = Array.from(line.matchAll(patterns.user));
        const passMatches = Array.from(line.matchAll(patterns.pass));
        
        if (userMatches.length > 0 || passMatches.length > 0) {
          credentials.push({
            user: userMatches[0]?.[1] || "N/A",
            pass: passMatches[0]?.[1] || "N/A",
            type: "INDIVIDUAL"
          });
        }
      }
      
      results.push({
        line: line.trim(),
        context: context.trim(),
        emails: Array.from(new Set(emails)),
        urls: Array.from(new Set(urls)),
        credentials,
        timestamp: new Date().toISOString(),
      });
    }
  });

  return results;
}

app.post("/api/analyze", (req, res) => {
  const { text, target } = req.body;
  if (!text || !target) {
    return res.status(400).json({ error: "Text and target are required." });
  }

  try {
    const results = professionalExtractor(text, target);
    res.json({
      success: true,
      results,
      count: results.length,
      target
    });
  } catch (error: any) {
    console.error("[-] Analysis Error:", error.message);
    res.status(500).json({ 
      error: "Failed to process logs.",
      details: error.message
    });
  }
});

app.get("/api/geo/:ip", async (req, res) => {
  try {
    const response = await axios.get(`http://ip-api.com/json/${req.params.ip}`);
    res.json(response.data);
  } catch (error: any) {
    res.status(500).json({ error: "Failed to fetch geolocation data" });
  }
});

app.get("/api/whois/:domain", async (req, res) => {
  try {
    // Using a public WHOIS API for simplicity in this environment
    const response = await axios.get(`https://rdap.org/domain/${req.params.domain}`);
    res.json(response.data);
  } catch (error: any) {
    res.status(500).json({ error: "Failed to fetch WHOIS data" });
  }
});

app.post("/api/export/csv", (req, res) => {
  const { results, target } = req.body;
  if (!results || !Array.isArray(results)) {
    return res.status(400).send("Invalid results data");
  }

  const csv = stringify(results, { header: true });
  res.setHeader("Content-Type", "text/csv");
  res.setHeader("Content-Disposition", `attachment; filename=REPORTE_REAL_${target}.csv`);
  res.send(csv);
});

async function startServer() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static("dist"));
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
