// /**
//  * Browser Privacy Analyzer - Backend Pipeline
//  * Stack: Node.js + Puppeteer + SQLite
//  * 
//  * Install:
//  *   npm install puppeteer sqlite3 express cors
//  * 
//  * Run:
//  *   node server.js
//  *   API: POST http://localhost:3000/analyze  { "url": "https://example.com" }
//  */


// const puppeteer = require('puppeteer');

// const express   = require('express');
// const cors      = require('cors');

// const app = express();
// app.use(cors());
// app.use(express.json());

// // ─────────────────────────────────────────────────────
// // DATABASE SETUP (Cross-site tracker persistence)
// // ─────────────────────────────────────────────────────
// const Database = require('better-sqlite3');
// const db = new Database('./privacy_analyzer.db');

// db.exec(`
//   CREATE TABLE IF NOT EXISTS scan_results (
//     id INTEGER PRIMARY KEY AUTOINCREMENT,
//     url TEXT NOT NULL,
//     domain TEXT NOT NULL,
//     scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
//     risk_score INTEGER,
//     risk_level TEXT
//   );

//   CREATE TABLE IF NOT EXISTS detected_trackers (
//     id INTEGER PRIMARY KEY AUTOINCREMENT,
//     scan_id INTEGER,
//     domain TEXT NOT NULL,
//     name TEXT,
//     category TEXT,
//     risk INTEGER
//   );

//   CREATE TABLE IF NOT EXISTS detected_cookies (
//     id INTEGER PRIMARY KEY AUTOINCREMENT,
//     scan_id INTEGER,
//     name TEXT,
//     domain TEXT,
//     party TEXT,
//     secure INTEGER,
//     http_only INTEGER,
//     persistent INTEGER
//   );

//   CREATE TABLE IF NOT EXISTS cross_site_index (
//     tracker_domain TEXT NOT NULL,
//     site_domain TEXT NOT NULL,
//     PRIMARY KEY (tracker_domain, site_domain)
//   );
// `);

// // ─────────────────────────────────────────────────────
// // TRACKER DATABASE (EasyList / EasyPrivacy subset)
// // ─────────────────────────────────────────────────────
// const TRACKER_DB = {
//   'google-analytics.com':   { name: 'Google Analytics',    category: 'analytics',    risk: 3 },
//   'googletagmanager.com':   { name: 'Google Tag Manager',  category: 'analytics',    risk: 3 },
//   'doubleclick.net':        { name: 'DoubleClick',         category: 'ads',          risk: 5 },
//   'googlesyndication.com':  { name: 'Google AdSense',      category: 'ads',          risk: 4 },
//   'adnxs.com':              { name: 'AppNexus',            category: 'ads',          risk: 5 },
//   'rubiconproject.com':     { name: 'Rubicon Project',     category: 'ads',          risk: 5 },
//   'facebook.com':           { name: 'Facebook Pixel',      category: 'social',       risk: 5 },
//   'connect.facebook.net':   { name: 'Facebook SDK',        category: 'social',       risk: 5 },
//   'twitter.com':            { name: 'Twitter Analytics',   category: 'social',       risk: 3 },
//   'linkedin.com':           { name: 'LinkedIn Insight',    category: 'social',       risk: 4 },
//   'hotjar.com':             { name: 'Hotjar',              category: 'fingerprint',  risk: 4 },
//   'mouseflow.com':          { name: 'Mouseflow',           category: 'fingerprint',  risk: 4 },
//   'quantserve.com':         { name: 'Quantcast',           category: 'fingerprint',  risk: 5 },
//   'scorecardresearch.com':  { name: 'Scorecard Research',  category: 'fingerprint',  risk: 4 },
//   'mixpanel.com':           { name: 'Mixpanel',            category: 'analytics',    risk: 3 },
//   'segment.com':            { name: 'Segment',             category: 'analytics',    risk: 3 },
//   'amplitude.com':          { name: 'Amplitude',           category: 'analytics',    risk: 3 },
//   'chartbeat.com':          { name: 'Chartbeat',           category: 'analytics',    risk: 2 },
//   'cloudflareinsights.com': { name: 'CF Web Analytics',    category: 'analytics',    risk: 1 },
//   'newrelic.com':           { name: 'New Relic',           category: 'analytics',    risk: 2 },
// };

// // Fingerprinting API patterns (checked in page JS)
// const FP_PATTERNS = [
//   'canvas.toDataURL',
//   'HTMLCanvasElement.prototype.toBlob',
//   'AudioContext',
//   'OfflineAudioContext',
//   'navigator.plugins',
//   'navigator.languages',
//   'screen.colorDepth',
//   'RTCPeerConnection',
// ];

// // ─────────────────────────────────────────────────────
// // STAGE 1: WEBSITE SCANNER (Puppeteer)
// // ─────────────────────────────────────────────────────
// async function scanWebsite(url) {
//   console.log(`[Scanner] Loading: ${url}`);

//   const browser = await puppeteer.launch({
//     headless: 'new',
//     args: ['--no-sandbox', '--disable-setuid-sandbox'],
//   });

//   const page = await browser.newPage();

//   const networkRequests = [];
//   const blockedDomains  = new Set();

//   // ─────────────────────────────────────────────────────
//   // STAGE 2: REQUEST INTERCEPTOR
//   // Block known tracker domains, capture all requests
//   // ─────────────────────────────────────────────────────
//   await page.setRequestInterception(true);

//   page.on('request', (req) => {
//     const reqUrl  = req.url();
//     const reqHost = new URL(reqUrl).hostname.replace(/^www\./, '');

//     // Check if this domain is a known tracker
//     const matchedTracker = Object.keys(TRACKER_DB).find(t =>
//       reqHost === t || reqHost.endsWith('.' + t)
//     );

//     const reqInfo = {
//       url:      reqUrl,
//       domain:   reqHost,
//       type:     req.resourceType(),
//       tracker:  matchedTracker || null,
//       blocked:  false,
//     };

//     if (matchedTracker) {
//       // Block tracker requests (privacy protection mode)
//       blockedDomains.add(matchedTracker);
//       reqInfo.blocked = true;
//       req.abort();
//     } else {
//       req.continue();
//     }

//     networkRequests.push(reqInfo);
//   });

//   // Navigate and collect data
//   try {
//     await page.goto(url, { waitUntil: 'networkidle2', timeout: 30000 });
//   } catch (e) {
//     console.warn('[Scanner] Navigation warning:', e.message);
//   }

//   // ─────────────────────────────────────────────────────
//   // STAGE 4: COOKIE ANALYZER
//   // ─────────────────────────────────────────────────────
//   const rawCookies = await page.cookies();
//   const pageDomain = new URL(url).hostname.replace(/^www\./, '');

//   const cookies = rawCookies.map(c => {
//     const cookieDomain = c.domain.replace(/^\./, '');
//     const isThirdParty = !cookieDomain.includes(pageDomain) && !pageDomain.includes(cookieDomain);

//     return {
//       name:       c.name,
//       domain:     c.domain,
//       party:      isThirdParty ? '3rd' : '1st',
//       secure:     c.secure,
//       httpOnly:   c.httpOnly,
//       persistent: c.expires > 0,
//       sameSite:   c.sameSite,
//     };
//   });

//   // Check for fingerprinting scripts in page source
//   const pageContent = await page.content();
//   const fingerprintAPIs = FP_PATTERNS.filter(p => pageContent.includes(p));

//   await browser.close();

//   return {
//     url,
//     domain: pageDomain,
//     networkRequests,
//     blockedDomains: Array.from(blockedDomains),
//     cookies,
//     fingerprintAPIs,
//   };
// }

// // ─────────────────────────────────────────────────────
// // STAGE 3: TRACKER DETECTION ENGINE
// // ─────────────────────────────────────────────────────
// function detectTrackers(scanData) {
//   const found = new Map();

//   scanData.networkRequests.forEach(req => {
//     if (req.tracker && !found.has(req.tracker)) {
//       found.set(req.tracker, {
//         domain:   req.tracker,
//         ...TRACKER_DB[req.tracker],
//         requests: 0,
//       });
//     }
//     if (req.tracker) found.get(req.tracker).requests++;
//   });

//   // Also check scripts loaded from tracker domains
//   scanData.networkRequests
//     .filter(r => r.type === 'script')
//     .forEach(r => {
//       const match = Object.keys(TRACKER_DB).find(t =>
//         r.domain === t || r.domain.endsWith('.' + t)
//       );
//       if (match && !found.has(match)) {
//         found.set(match, { domain: match, ...TRACKER_DB[match], requests: 1 });
//       }
//     });

//   return Array.from(found.values());
// }

// // ─────────────────────────────────────────────────────
// // STAGE 5: CROSS-SITE TRACKER DATABASE
// // ─────────────────────────────────────────────────────
// function updateCrossSiteDB(domain, trackers) {
//   return new Promise((resolve) => {
//     const stmt = db.prepare(
//       'INSERT OR IGNORE INTO cross_site_index (tracker_domain, site_domain) VALUES (?, ?)'
//     );
//     trackers.forEach(t => stmt.run(t.domain, domain));
//     const stmt = db.prepare("INSERT INTO ...");

// stmt.run(...);
//   });
// }

// function getCrossSiteData(trackers) {
//   return new Promise((resolve) => {
//     if (trackers.length === 0) return resolve([]);

//     const placeholders = trackers.map(() => '?').join(',');
//     const domains = trackers.map(t => t.domain);

//     db.all(
//       `SELECT tracker_domain, COUNT(DISTINCT site_domain) as site_count,
//               GROUP_CONCAT(DISTINCT site_domain) as sites
//        FROM cross_site_index
//        WHERE tracker_domain IN (${placeholders})
//        GROUP BY tracker_domain
//        ORDER BY site_count DESC`,
//       domains,
//       (err, rows) => resolve(err ? [] : rows)
//     );
//   });
// }

// // ─────────────────────────────────────────────────────
// // STAGE 6: PRIVACY RISK ANALYZER
// // ─────────────────────────────────────────────────────
// function calculateRisk(trackers, cookies, fingerprintAPIs, crossSiteData) {
//   const scores = {
//     trackers:        0,
//     cookies:         0,
//     fingerprinting:  0,
//     crossSite:       0,
//   };

//   // Tracker risk: sum of individual risks, capped at 40
//   scores.trackers = Math.min(40,
//     trackers.reduce((sum, t) => sum + t.risk * 3, 0)
//   );

//   // Cookie risk: third-party + insecure cookies
//   const thirdPartyCookies = cookies.filter(c => c.party === '3rd').length;
//   const insecureCookies   = cookies.filter(c => !c.secure).length;
//   scores.cookies = Math.min(20, thirdPartyCookies * 4 + insecureCookies * 2);

//   // Fingerprinting risk
//   scores.fingerprinting = Math.min(20,
//     fingerprintAPIs.length > 0
//       ? 10 + fingerprintAPIs.length * 2
//       : trackers.some(t => t.category === 'fingerprint') ? 10 : 0
//   );

//   // Cross-site risk: based on how many other sites share these trackers
//   const maxSites = crossSiteData.length > 0
//     ? Math.max(...crossSiteData.map(c => c.site_count || 0))
//     : 0;
//   scores.crossSite = Math.min(20, Math.floor(maxSites * 2.5));

//   const total = Object.values(scores).reduce((a, b) => a + b, 0);
//   const level = total > 60 ? 'high' : total > 35 ? 'medium' : 'low';

//   return { ...scores, total, level };
// }

// // ─────────────────────────────────────────────────────
// // MAIN PIPELINE ORCHESTRATOR
// // ─────────────────────────────────────────────────────
// async function runPipeline(url) {
//   console.log('\n══════════════════════════════════════');
//   console.log(`[Pipeline] Starting analysis for: ${url}`);
//   console.log('══════════════════════════════════════');

//   // Stage 1 + 2: Scan + Intercept
//   const scanData = await scanWebsite(url);
//   console.log(`[Scanner]  Captured ${scanData.networkRequests.length} requests, ${scanData.cookies.length} cookies`);

//   // Stage 3: Tracker Detection
//   const trackers = detectTrackers(scanData);
//   console.log(`[Detector] Found ${trackers.length} trackers`);

//   // Stage 4: Cookie Analysis (already done in scanWebsite)
//   const thirdParty = scanData.cookies.filter(c => c.party === '3rd').length;
//   console.log(`[Cookies]  ${scanData.cookies.length} total, ${thirdParty} third-party`);

//   // Stage 5: Cross-site DB
//   await updateCrossSiteDB(scanData.domain, trackers);
//   const crossSiteData = await getCrossSiteData(trackers);
//   console.log(`[CrossSite] ${crossSiteData.length} trackers in cross-site DB`);

//   // Stage 6: Risk Analysis
//   const risk = calculateRisk(trackers, scanData.cookies, scanData.fingerprintAPIs, crossSiteData);
//   console.log(`[Risk]     Score: ${risk.total}/100 (${risk.level.toUpperCase()})`);

//   // Persist scan result
//   const scanId = await new Promise((resolve, reject) => {
//     db.run(
//       'INSERT INTO scan_results (url, domain, risk_score, risk_level) VALUES (?, ?, ?, ?)',
//       [url, scanData.domain, risk.total, risk.level],
//       function(err) { err ? reject(err) : resolve(this.lastID); }
//     );
//   });

//   // Persist trackers
//   const stmt = db.prepare(
//     'INSERT INTO detected_trackers (scan_id, domain, name, category, risk) VALUES (?, ?, ?, ?, ?)'
//   );
//   trackers.forEach(t => stmt.run(scanId, t.domain, t.name, t.category, t.risk));
//   stmt.finalize();

//   // Persist cookies
//   const cstmt = db.prepare(
//     'INSERT INTO detected_cookies (scan_id, name, domain, party, secure, http_only, persistent) VALUES (?, ?, ?, ?, ?, ?, ?)'
//   );
//   scanData.cookies.forEach(c =>
//     cstmt.run(scanId, c.name, c.domain, c.party, c.secure ? 1 : 0, c.httpOnly ? 1 : 0, c.persistent ? 1 : 0)
//   );
//   cstmt.finalize();

//   // Stage 7: Build result for dashboard
//   return {
//     scanId,
//     url,
//     domain: scanData.domain,
//     totalRequests:   scanData.networkRequests.length,
//     blockedRequests: scanData.networkRequests.filter(r => r.blocked).length,
//     trackers,
//     cookies: scanData.cookies,
//     fingerprintAPIs: scanData.fingerprintAPIs,
//     crossSiteData,
//     risk,
//     recommendations: buildRecommendations(trackers, scanData.cookies, scanData.fingerprintAPIs, crossSiteData, risk),
//   };
// }

// // ─────────────────────────────────────────────────────
// // RECOMMENDATION ENGINE
// // ─────────────────────────────────────────────────────
// function buildRecommendations(trackers, cookies, fps, crossSite, risk) {
//   const recs = [];

//   if (fps.length > 0 || trackers.some(t => t.category === 'fingerprint')) {
//     recs.push({
//       severity: 'high',
//       title: 'Browser Fingerprinting Detected',
//       detail: `APIs used: ${fps.join(', ') || 'canvas/audio API'}. Use Brave Browser or Firefox with fingerprint resistance enabled.`,
//     });
//   }

//   if (crossSite.some(c => c.site_count > 5)) {
//     recs.push({
//       severity: 'high',
//       title: 'Pervasive Cross-Site Tracking',
//       detail: 'Trackers on this site follow you across many other websites. Install Privacy Badger or uBlock Origin.',
//     });
//   }

//   if (cookies.some(c => c.party === '3rd')) {
//     recs.push({
//       severity: 'medium',
//       title: 'Block Third-Party Cookies',
//       detail: 'Enable "Block third-party cookies" in your browser settings to prevent cross-site profiling.',
//     });
//   }

//   if (cookies.some(c => !c.secure && c.party === '3rd')) {
//     recs.push({
//       severity: 'medium',
//       title: 'Insecure Third-Party Cookies',
//       detail: 'Some third-party cookies are transmitted without HTTPS. These can be intercepted by network attackers.',
//     });
//   }

//   if (trackers.some(t => t.category === 'ads' && t.risk >= 4)) {
//     recs.push({
//       severity: 'medium',
//       title: 'High-Risk Ad Network Trackers',
//       detail: 'Ad networks are building a detailed profile of your browsing behavior. Consider using an ad blocker.',
//     });
//   }

//   if (risk.total < 30) {
//     recs.push({
//       severity: 'low',
//       title: 'Low Privacy Risk',
//       detail: 'This site has a relatively low tracking footprint. Standard browser privacy settings should suffice.',
//     });
//   }

//   return recs;
// }

// // ─────────────────────────────────────────────────────
// // EXPRESS API ROUTES
// // ─────────────────────────────────────────────────────

// // POST /analyze - Run full pipeline on a URL
// app.post('/analyze', async (req, res) => {
//   const { url } = req.body;
//   if (!url) return res.status(400).json({ error: 'URL is required' });

//   try {
//     const result = await runPipeline(url);
//     res.json({ success: true, data: result });
//   } catch (err) {
//     console.error('[Error]', err);
//     res.status(500).json({ error: err.message });
//   }
// });

// // GET /history - Recent scans
// app.get('/history', (req, res) => {
//   db.all(
//     'SELECT * FROM scan_results ORDER BY scanned_at DESC LIMIT 20',
//     (err, rows) => err ? res.status(500).json({ error: err.message }) : res.json(rows)
//   );
// });

// // GET /cross-site-report - Top cross-site trackers
// app.get('/cross-site-report', (req, res) => {
//   db.all(
//     `SELECT tracker_domain, COUNT(DISTINCT site_domain) as site_count,
//             GROUP_CONCAT(DISTINCT site_domain) as sites
//      FROM cross_site_index
//      GROUP BY tracker_domain
//      ORDER BY site_count DESC
//      LIMIT 20`,
//     (err, rows) => err ? res.status(500).json({ error: err.message }) : res.json(rows)
//   );
// });

// const PORT = process.env.PORT || 3000;
// app.listen(PORT, () => {
//   console.log(`\n🛡 Browser Privacy Analyzer API running on http://localhost:${PORT}`);
//   console.log('  POST /analyze         { "url": "https://example.com" }');
//   console.log('  GET  /history         Recent scan history');
//   console.log('  GET  /cross-site-report  Top cross-site trackers\n');
// });

// module.exports = { runPipeline, scanWebsite, detectTrackers, calculateRisk };

/**
 * Browser Privacy Analyzer - Backend Pipeline
 * Stack: Node.js + Puppeteer + better-sqlite3
 */

const puppeteer = require('puppeteer');
const express   = require('express');
const cors      = require('cors');
const fs = require('fs');

const app = express();
app.use(cors());
app.use(express.json());

// ─────────────────────────────────────────
// DATABASE SETUP
// ─────────────────────────────────────────
const Database = require('better-sqlite3');
const db = new Database('./privacy_analyzer.db');

db.exec(`
CREATE TABLE IF NOT EXISTS scan_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  url TEXT,
  domain TEXT,
  scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  risk_score INTEGER,
  risk_level TEXT
);

CREATE TABLE IF NOT EXISTS detected_trackers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER,
  domain TEXT,
  name TEXT,
  category TEXT,
  risk INTEGER
);

CREATE TABLE IF NOT EXISTS detected_cookies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER,
  name TEXT,
  domain TEXT,
  party TEXT,
  secure INTEGER,
  http_only INTEGER,
  persistent INTEGER
);

CREATE TABLE IF NOT EXISTS cross_site_index (
  tracker_domain TEXT,
  site_domain TEXT,
  PRIMARY KEY (tracker_domain, site_domain)
);
`);

// ─────────────────────────────────────────
// TRACKER DB
// ─────────────────────────────────────────
function loadTrackerDomains() {
  const files = ['easylist.txt', 'easyprivacy.txt'];
  const domains = new Set();

  files.forEach(file => {
    const lines = fs.readFileSync(file, 'utf-8').split('\n');

    lines.forEach(line => {
      line = line.trim();

      // Only process domain rules
      if (line.startsWith('||') && line.includes('^')) {
        let domain = line.replace('||', '').split('^')[0];

        // Remove wildcards / junk
        domain = domain.replace('*', '');

        if (domain && domain.includes('.')) {
          domains.add(domain);
        }
      }
    });
  });

  console.log(`✅ Loaded ${domains.size} tracker domains from EasyList`);
  return domains;
}

const EASYLIST_DOMAINS = loadTrackerDomains();
const TRACKER_DB = {
  // YouTube / Google ecosystem
'youtube.com': { name:'YouTube Tracking', category:'analytics', risk:3 },
'googlevideo.com': { name:'Google Video CDN', category:'analytics', risk:2 },
'ytimg.com': { name:'YouTube Image CDN', category:'analytics', risk:2 },

// Udemy / SaaS trackers
'segment.io': { name:'Segment Analytics', category:'analytics', risk:3 },
'optimizely.com': { name:'Optimizely', category:'analytics', risk:3 },
'stripe.com': { name:'Stripe Tracking', category:'analytics', risk:2 },

// Generic tracking infra
'cloudfront.net': { name:'AWS CloudFront', category:'analytics', risk:1 },
'akamaihd.net': { name:'Akamai CDN', category:'analytics', risk:1 },
'fastly.net': { name:'Fastly CDN', category:'analytics', risk:1 },
  // Google
  'google-analytics.com':   { name:'Google Analytics', category:'analytics', risk:3 },
  'googletagmanager.com':   { name:'Google Tag Manager', category:'analytics', risk:3 },
  'doubleclick.net':        { name:'DoubleClick', category:'ads', risk:5 },
  'googleadservices.com':   { name:'Google Ads Services', category:'ads', risk:4 },
  'googlesyndication.com':  { name:'Google AdSense', category:'ads', risk:4 },

  // Facebook / Meta
  'facebook.com':           { name:'Facebook Pixel', category:'social', risk:5 },
  'connect.facebook.net':   { name:'Facebook SDK', category:'social', risk:5 },

  // Amazon
  'amazon-adsystem.com':    { name:'Amazon Ads', category:'ads', risk:4 },
  'aax.amazon-adsystem.com':{ name:'Amazon Ads Exchange', category:'ads', risk:5 },

  // Ads / tracking networks
  'adnxs.com':              { name:'AppNexus', category:'ads', risk:5 },
  'rubiconproject.com':     { name:'Rubicon Project', category:'ads', risk:5 },
  'criteo.com':             { name:'Criteo', category:'ads', risk:5 },

  // Analytics tools
  'mixpanel.com':           { name:'Mixpanel', category:'analytics', risk:3 },
  'segment.com':            { name:'Segment', category:'analytics', risk:3 },
  'amplitude.com':          { name:'Amplitude', category:'analytics', risk:3 },
  'newrelic.com':           { name:'New Relic', category:'analytics', risk:2 },
  'chartbeat.com':          { name:'Chartbeat', category:'analytics', risk:2 },

  // Fingerprinting / session tracking
  'hotjar.com':             { name:'Hotjar', category:'fingerprint', risk:4 },
  'mouseflow.com':          { name:'Mouseflow', category:'fingerprint', risk:4 },
  'quantserve.com':         { name:'Quantcast', category:'fingerprint', risk:5 },
  'scorecardresearch.com':  { name:'Scorecard Research', category:'fingerprint', risk:4 },

  // CDNs (optional, low risk)
  'cdn.jsdelivr.net':       { name:'JSDelivr CDN', category:'analytics', risk:1 },
};

const FP_PATTERNS = ['canvas','AudioContext','navigator.plugins'];

// ─────────────────────────────────────────
// SCANNER
// ─────────────────────────────────────────
async function scanWebsite(url) {
  console.log(`[Scanner] Loading: ${url}`);

  const browser = await puppeteer.launch({
    headless: 'new',
    args: ['--no-sandbox', '--disable-setuid-sandbox'],
  });

  const page = await browser.newPage();

  const requests = [];
  const blockedDomains = new Set();

  await page.setRequestInterception(true);

  page.on('request', (req) => {
    const reqUrl = req.url();
    const reqHost = new URL(reqUrl).hostname.replace(/^www\./, '');

    // STEP 1: Check manual DB
    let tracker = Object.keys(TRACKER_DB).find(t =>
      reqHost === t || reqHost.endsWith('.' + t)
    );

    // STEP 2: EasyList fallback
    if (!tracker) {
      const match = Array.from(EASYLIST_DOMAINS).find(d =>
        reqHost === d || reqHost.endsWith('.' + d)
      );
      if (match) tracker = match;
    }

    // STEP 3: Tracker info (fallback if unknown)
    const trackerInfo = tracker
      ? (TRACKER_DB[tracker] || {
          name: 'Unknown Tracker',
          category: 'analytics',
          risk: 2
        })
      : null;

    const reqInfo = {
      url: reqUrl,
      domain: reqHost,
      tracker: tracker,
      info: trackerInfo,
      blocked: !!tracker
    };

    // 🔥 OBSERVE MODE (do NOT block)
    req.continue();

    requests.push(reqInfo);
  });

  // Load page
  try {
    await page.goto(url, { waitUntil: 'networkidle2', timeout: 30000 });
  } catch (e) {
    console.warn('[Scanner] Navigation warning:', e.message);
  }

  // 🔥 WAIT for trackers to load
  await new Promise(r => setTimeout(r, 5000));

  // 🔥 Simulate user interaction
  try {
    await page.mouse.move(100, 100);
    await page.mouse.wheel({ deltaY: 800 });
    await new Promise(r => setTimeout(r, 2000));
  } catch (e) {
    console.warn('[Scanner] Interaction error:', e.message);
  }

  // STEP 4: COOKIE ANALYSIS
  const rawCookies = await page.cookies();
  const pageDomain = new URL(url).hostname.replace(/^www\./, '');

  const cookies = rawCookies.map(c => {
    const cookieDomain = c.domain.replace(/^\./, '');
    const isThirdParty =
      !cookieDomain.includes(pageDomain) &&
      !pageDomain.includes(cookieDomain);

    return {
      name: c.name,
      domain: c.domain,
      party: isThirdParty ? '3rd' : '1st',
      secure: c.secure,
      httpOnly: c.httpOnly,
      persistent: c.expires > 0,
      sameSite: c.sameSite,
    };
  });

  // STEP 5: Fingerprinting detection
  const pageContent = await page.content();

  const FP_PATTERNS = [
    'canvas.toDataURL',
    'AudioContext',
    'navigator.plugins',
    'screen.colorDepth',
    'RTCPeerConnection',
  ];

  const fingerprintAPIs = FP_PATTERNS.filter(p =>
    pageContent.includes(p)
  );

  await browser.close();

  return {
    url,
    domain: pageDomain,
    requests,
    cookies,
    fingerprintAPIs,
  };
}

// ─────────────────────────────────────────
// DETECT TRACKERS
// ─────────────────────────────────────────
function detectTrackers(data) {
  const map = new Map();

  data.requests.forEach(r => {
    if (r.tracker) {
      if (!map.has(r.tracker)) {
        map.set(r.tracker, {
          domain: r.tracker,
          ...(r.info || {
            name: 'Unknown Tracker',
            category: 'analytics',
            risk: 2
          }),
          requests: 0
        });
      }

      map.get(r.tracker).requests++;
    }
  });

  return Array.from(map.values());
}

// ─────────────────────────────────────────
// CROSS SITE DB
// ─────────────────────────────────────────
function updateCrossSiteDB(domain, trackers) {
  const stmt = db.prepare(
    'INSERT OR IGNORE INTO cross_site_index VALUES (?, ?)'
  );
  trackers.forEach(t => stmt.run(t.domain, domain));
}

function getCrossSiteData(trackers) {
  if (!trackers.length) return [];

  const domains = trackers.map(t => t.domain);
  const placeholders = domains.map(() => '?').join(',');

  return db.prepare(`
    SELECT tracker_domain,
           COUNT(DISTINCT site_domain) as site_count,
           GROUP_CONCAT(DISTINCT site_domain) as sites
    FROM cross_site_index
    WHERE tracker_domain IN (${placeholders})
    GROUP BY tracker_domain
    ORDER BY site_count DESC
  `).all(...domains);
}
// ─────────────────────────────────────────
// RISK
// ─────────────────────────────────────────
function calculateRisk(trackers, cookies, fps, cross) {
  const scores = {
    trackers: Math.min(40, trackers.length * 8),

    cookies: Math.min(
      20,
      cookies.filter(c => c.party === '3rd').length * 4 +
      cookies.filter(c => !c.secure).length * 2
    ),

    fingerprinting: fps.length > 0 ? 15 : 0,

    // 🔥 IMPROVED CROSS-SITE LOGIC
    crossSite: Math.min(
      20,
      cross.reduce((sum, c) => sum + (c.site_count || 1), 0)
    )
  };

  const total =
    scores.trackers +
    scores.cookies +
    scores.fingerprinting +
    scores.crossSite;

  const level = total > 60 ? 'high' : total > 35 ? 'medium' : 'low';

  return { ...scores, total, level };
}

// ─────────────────────────────────────────
// PIPELINE
// ─────────────────────────────────────────
async function runPipeline(url) {

  const scan = await scanWebsite(url);

  const trackers = detectTrackers(scan);

  updateCrossSiteDB(scan.domain, trackers);

  const cross = getCrossSiteData(trackers);

  const risk = calculateRisk(trackers, scan.cookies, scan.fingerprintAPIs, cross);

  const result = db.prepare(
    'INSERT INTO scan_results (url, domain, risk_score, risk_level) VALUES (?, ?, ?, ?)'
  ).run(url, scan.domain, risk.total, risk.level);

  const scanId = result.lastInsertRowid;

  const tstmt = db.prepare(
    'INSERT INTO detected_trackers VALUES (NULL, ?, ?, ?, ?, ?)'
  );
  trackers.forEach(t => tstmt.run(scanId, t.domain, t.name, t.category, t.risk));

  const cstmt = db.prepare(
    'INSERT INTO detected_cookies VALUES (NULL, ?, ?, ?, ?, ?, ?, ?)'
  );
  scan.cookies.forEach(c => {
  const cookieDomain = c.domain.replace(/^\./, '');
  const isThirdParty =
    !cookieDomain.includes(scan.domain) &&
    !scan.domain.includes(cookieDomain);

  const party = isThirdParty ? '3rd' : '1st';

  cstmt.run(
    scanId,
    c.name,
    c.domain,
    party,
    c.secure ? 1 : 0,
    c.httpOnly ? 1 : 0,
    c.expires ? 1 : 0
  );
});

  return {
    url,
    domain: scan.domain,
    trackers,
    cookies: scan.cookies,
    crossSiteData: cross,
    blockedRequests: scan.requests.filter(r=>r.blocked).length,
    risk
  };
}

// ─────────────────────────────────────────
// API
// ─────────────────────────────────────────
app.post('/analyze', async (req, res) => {
  try {
    const data = await runPipeline(req.body.url);
    res.json({ success:true, data });
  } catch(e){
    res.status(500).json({ error:e.message });
  }
});

app.get('/history', (req,res)=>{
  res.json(
    db.prepare('SELECT * FROM scan_results ORDER BY scanned_at DESC').all()
  );
});

const PORT = 3000;
app.listen(PORT, ()=>console.log(`Server running on ${PORT}`));