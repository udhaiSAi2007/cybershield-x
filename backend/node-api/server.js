const fs = require('fs');
const path = require('path');
const http = require('http');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const PDFDocument = require('pdfkit');
const { WebSocketServer } = require('ws');
const { z } = require('zod');
require('dotenv').config({ path: path.join(__dirname, '.env') });

const PORT = Number(process.env.PORT || 4000);
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || 'http://localhost:5173';
const ALLOWED_ORIGINS = new Set([FRONTEND_ORIGIN, 'http://localhost:5173', 'http://127.0.0.1:5173']);
const JWT_SECRET = process.env.JWT_SECRET || 'cybershield-development-secret-change-me';
const MAX_UPLOAD_BYTES = Number(process.env.MAX_UPLOAD_BYTES || 5 * 1024 * 1024);
const DATA_FILE = path.resolve(__dirname, process.env.DATA_FILE || './data/store.json');

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });

app.disable('x-powered-by');
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({ origin: (origin, callback) => callback(null, !origin || ALLOWED_ORIGINS.has(origin)), credentials: true }));
app.use(express.json({ limit: '8mb' }));
app.use(rateLimit({ windowMs: 60 * 1000, limit: 120, standardHeaders: true, legacyHeaders: false }));

const now = () => new Date().toISOString();
const id = (prefix) => `${prefix}_${crypto.randomUUID().replaceAll('-', '').slice(0, 16)}`;
const clamp = (number, min, max) => Math.max(min, Math.min(max, number));

function initialStore() {
  return {
    users: [],
    events: [],
    incidents: [],
    scans: [],
    reports: [],
    auditLogs: [],
    threatIndicators: [
      { type: 'domain', value: 'login-secure-check.example', verdict: 'suspicious', confidence: 0.87, source: 'CyberShield demo feed' },
      { type: 'ip', value: '203.0.113.42', verdict: 'suspicious', confidence: 0.79, source: 'CyberShield demo feed' },
      { type: 'sha256', value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', verdict: 'known-safe', confidence: 0.98, source: 'Local allowlist' }
    ],
    settings: { demoMode: true, liveHttpChecks: false, retentionDays: 30 }
  };
}

function readStore() {
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  if (!fs.existsSync(DATA_FILE)) {
    const seeded = initialStore();
    seeded.users.push({
      id: id('usr'),
      name: 'Demo Analyst',
      email: 'demo@cybershield.local',
      passwordHash: bcrypt.hashSync('DemoPass123!', 10),
      roles: ['ANALYST'],
      createdAt: now()
    });
    fs.writeFileSync(DATA_FILE, JSON.stringify(seeded, null, 2));
    return seeded;
  }
  try {
    return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch {
    return initialStore();
  }
}

let store = readStore();
function saveStore() {
  const temp = `${DATA_FILE}.tmp`;
  fs.writeFileSync(temp, JSON.stringify(store, null, 2));
  fs.renameSync(temp, DATA_FILE);
}

function safeUser(user) {
  return { id: user.id, name: user.name, email: user.email, roles: user.roles, createdAt: user.createdAt };
}

function signUser(user) {
  return jwt.sign({ sub: user.id, email: user.email, roles: user.roles }, JWT_SECRET, { expiresIn: '8h' });
}

function auth(req, res, next) {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, '');
  if (!token) return res.status(401).json({ error: 'Authentication required' });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const user = store.users.find((item) => item.id === payload.sub);
    if (!user) return res.status(401).json({ error: 'Session is no longer valid' });
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired session' });
  }
}

function audit(action, req, metadata = {}) {
  store.auditLogs.unshift({ id: id('audit'), action, actorId: req.user?.id || 'system', metadata, timestamp: now() });
  store.auditLogs = store.auditLogs.slice(0, 500);
}

function broadcast(type, payload) {
  const message = JSON.stringify({ type, payload, timestamp: now() });
  for (const client of wss.clients) {
    if (client.readyState === 1) client.send(message);
  }
}

function severityForScore(score) {
  if (score >= 85) return 'critical';
  if (score >= 65) return 'high';
  if (score >= 40) return 'medium';
  if (score >= 15) return 'low';
  return 'info';
}

function calculateRisk({ severity = 'info', confidence = 0.5, evidence = [], indicatorCount = 0, rawScore }) {
  const weights = { critical: 96, high: 78, medium: 52, low: 26, info: 8 };
  const base = weights[severity] || weights.info;
  const confidenceComponent = clamp(Number(confidence) || 0, 0, 1) * 100;
  const evidenceComponent = Math.min(15, evidence.length * 3 + indicatorCount * 2);
  const score = rawScore == null
    ? Math.round(clamp(base * 0.62 + confidenceComponent * 0.28 + evidenceComponent, 0, 100))
    : Math.round(clamp(rawScore, 0, 100));
  return { score, severity: severity === 'info' ? severityForScore(score) : severity };
}

function createIncident(event) {
  const existing = store.incidents.find((incident) =>
    ['OPEN', 'INVESTIGATING', 'CONTAINED'].includes(incident.status) && incident.target === event.target
  );
  if (existing) {
    existing.eventIds = Array.from(new Set([...existing.eventIds, event.event_id]));
    existing.updatedAt = now();
    existing.timeline.unshift({ id: id('upd'), message: `Correlated event ${event.event_id}`, actor: 'risk-engine', timestamp: now() });
    return existing;
  }
  const incident = {
    id: `INC-${new Date().toISOString().slice(0, 10).replaceAll('-', '')}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
    title: `${event.source_module} finding on ${event.target}`,
    target: event.target,
    severity: event.severity,
    priority: event.risk_score >= 85 ? 'P1' : event.risk_score >= 65 ? 'P2' : 'P3',
    status: 'OPEN',
    assignedTo: 'Unassigned',
    eventIds: [event.event_id],
    createdAt: now(),
    updatedAt: now(),
    resolution: '',
    timeline: [{ id: id('upd'), message: 'Incident created by central risk engine', actor: 'risk-engine', timestamp: now() }]
  };
  store.incidents.unshift(incident);
  return incident;
}

function recordEvent(input, req) {
  const evidence = Array.isArray(input.evidence) ? input.evidence.slice(0, 20) : [];
  const confidence = clamp(Number(input.confidence ?? 0.5), 0, 1);
  const scored = calculateRisk({ severity: input.severity, confidence, evidence, indicatorCount: input.related_indicators?.length || 0, rawScore: input.risk_score });
  const fingerprint = crypto.createHash('sha256').update(JSON.stringify({
    source_module: input.source_module,
    event_type: input.event_type,
    target: input.target,
    evidence: evidence.map((item) => item.key || item.type || item.value)
  })).digest('hex');
  const duplicate = store.events.find((event) => event.fingerprint === fingerprint && Date.now() - Date.parse(event.timestamp) < 24 * 60 * 60 * 1000);
  if (duplicate) {
    duplicate.deduplicatedCount = (duplicate.deduplicatedCount || 1) + 1;
    duplicate.lastSeenAt = now();
    saveStore();
    return { event: duplicate, incident: store.incidents.find((item) => item.eventIds.includes(duplicate.event_id)), duplicate: true };
  }
  const event = {
    event_id: input.event_id || id('evt'),
    source_module: input.source_module,
    event_type: input.event_type,
    target: input.target,
    severity: scored.severity,
    confidence,
    risk_score: scored.score,
    evidence,
    timestamp: now(),
    related_indicators: input.related_indicators || [],
    recommended_action: input.recommended_action || 'Review the evidence and confirm asset ownership before taking action.',
    explanation: input.explanation || 'This event was scored by deterministic CyberShield risk rules.',
    fingerprint,
    deduplicatedCount: 1
  };
  store.events.unshift(event);
  store.events = store.events.slice(0, 1000);
  store.scans.unshift({ id: id('scan'), module: input.source_module, target: input.target, status: 'completed', riskScore: event.risk_score, eventId: event.event_id, createdAt: event.timestamp });
  let incident = null;
  if (event.risk_score >= 65 || event.severity === 'critical') incident = createIncident(event);
  audit('security_event.created', req, { eventId: event.event_id, source: event.source_module, riskScore: event.risk_score });
  saveStore();
  broadcast('security_event', { event, incident });
  if (incident) broadcast('incident.updated', incident);
  return { event, incident, duplicate: false };
}

function parseUrl(raw) {
  try {
    const parsed = new URL(raw.includes('://') ? raw : `https://${raw}`);
    if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('Only HTTP(S) URLs are supported');
    return parsed;
  } catch {
    throw new Error('Enter a valid HTTP or HTTPS URL');
  }
}

function isPrivateHost(hostname) {
  const value = hostname.toLowerCase();
  if (['localhost', 'localhost.localdomain'].includes(value) || value.endsWith('.local') || value.endsWith('.internal')) return true;
  const parts = value.split('.').map(Number);
  if (parts.length !== 4 || parts.some(Number.isNaN)) return false;
  const [a, b] = parts;
  return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
}

function scanUrl(raw) {
  const parsed = parseUrl(raw);
  const indicators = [];
  const evidence = [];
  const host = parsed.hostname;
  const lower = parsed.href.toLowerCase();
  if (isPrivateHost(host)) {
    indicators.push('private_or_loopback_target');
    evidence.push({ type: 'safety', key: 'private_target', value: 'Live checks blocked for private, loopback, link-local, or local domains.' });
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    indicators.push('ip_based_host');
    evidence.push({ type: 'url', key: 'ip_host', value: host, detail: 'IP-based URLs provide less domain context and deserve review.' });
  }
  if (host.includes('xn--')) {
    indicators.push('punycode_hostname');
    evidence.push({ type: 'url', key: 'punycode', value: host, detail: 'Punycode can be legitimate but may hide lookalike characters.' });
  }
  if (parsed.username || parsed.password) {
    indicators.push('embedded_credentials');
    evidence.push({ type: 'url', key: 'embedded_credentials', value: 'userinfo present', detail: 'Credentials in a URL are a phishing and leakage risk.' });
  }
  if (/(login|verify|secure|update|wallet|account|password|signin)/i.test(lower)) {
    indicators.push('credential_lure_language');
    evidence.push({ type: 'content', key: 'lure_language', value: 'credential or urgency term in URL', detail: 'Language alone is not proof of maliciousness.' });
  }
  if (host.split('.').length > 4 || (host.match(/-/g) || []).length >= 3) {
    indicators.push('complex_hostname');
    evidence.push({ type: 'url', key: 'complex_hostname', value: host, detail: 'Unusually complex hostnames can indicate tracking or impersonation.' });
  }
  if (parsed.protocol !== 'https:') {
    indicators.push('no_https');
    evidence.push({ type: 'transport', key: 'no_https', value: parsed.protocol, detail: 'Transport is not encrypted.' });
  }
  const rawScore = clamp(indicators.length * 12 + (isPrivateHost(host) ? 45 : 0), 0, 100);
  const confidence = indicators.length === 0 ? 0.72 : clamp(0.46 + indicators.length * 0.08, 0, 0.86);
  const status = isPrivateHost(host) ? 'blocked' : rawScore >= 60 ? 'high-risk' : rawScore >= 25 ? 'suspicious' : indicators.length ? 'review' : 'no-obvious-indicators';
  const risk = calculateRisk({ severity: rawScore >= 60 ? 'high' : rawScore >= 25 ? 'medium' : 'low', confidence, evidence, rawScore });
  return {
    url: parsed.href,
    hostname: host,
    protocol: parsed.protocol.replace(':', ''),
    status,
    riskScore: risk.score,
    severity: risk.severity,
    confidence,
    indicators,
    evidence,
    redirectAnalysis: { status: 'not-collected', reason: 'Live HTTP checks are disabled in the safe demo profile.' },
    reputation: { status: 'not-configured', reason: 'Configure a threat-feed adapter to enrich reputation.' },
    recommendation: status === 'no-obvious-indicators' ? 'No obvious structural indicators were found. Continue to verify the sender and expected destination.' : 'Treat as untrusted until the destination and ownership are independently verified.'
  };
}

function scanWebsite(raw) {
  const parsed = parseUrl(raw);
  const findings = [];
  if (parsed.protocol !== 'https:') findings.push({ key: 'transport', severity: 'high', title: 'HTTPS is not enabled', detail: 'The submitted origin uses HTTP. Enable HTTPS and redirect HTTP traffic at the edge.' });
  if (parsed.hostname.split('.').length > 4) findings.push({ key: 'hostname', severity: 'low', title: 'Complex hostname', detail: 'Review subdomain ownership and routing configuration.' });
  const checks = [
    { name: 'TLS certificate', status: 'not-collected', detail: 'Live certificate inspection is disabled in demo mode.' },
    { name: 'Security headers', status: 'not-collected', detail: 'Live response headers require an explicitly enabled passive HTTP adapter.' },
    { name: 'Redirect chain', status: 'not-collected', detail: 'Redirect destinations are not contacted in demo mode.' },
    { name: 'Origin transport', status: parsed.protocol === 'https:' ? 'pass' : 'fail', detail: parsed.protocol === 'https:' ? 'HTTPS scheme detected.' : 'HTTP scheme detected.' }
  ];
  const score = findings.length ? 58 : 12;
  return { url: parsed.href, status: findings.length ? 'needs-review' : 'no-obvious-issues', riskScore: score, severity: findings.length ? 'high' : 'low', checks, findings, recommendation: findings.length ? 'Fix transport issues first, then run a live authorized assessment with the passive adapter enabled.' : 'Continue with a live authorized assessment before treating this as fully hardened.' };
}

function analyzePassword(password) {
  const value = String(password || '');
  const flags = [];
  if (value.length < 12) flags.push('short_length');
  if (/^(password|qwerty|letmein|welcome|admin|123456)/i.test(value)) flags.push('common_pattern');
  if (/(.)\1{2,}/.test(value)) flags.push('repeated_characters');
  if (/^[a-z]+$/i.test(value) || /^\d+$/.test(value)) flags.push('single_character_class');
  if (/^(19|20)\d{2}/.test(value)) flags.push('year_prefix');
  const classes = [/[a-z]/i, /[A-Z]/, /\d/, /[^A-Za-z0-9]/Ûu¶‰žËkºwµçh¹ÍÑÉ¥¹œ ¤¹ÑÉ¥´ ¤¹µ…à ÈÀÀÀ¤¹½ÁÑ¥½¹…° ¤ô¤ì4(€½¹ÍÐ¥¹ÁÕÐ€ôÉ•ÅÕ¥É•	½‘ä¡Í¡•µ„°É•Ä°É•Ì¤ì4(€¥˜€ …¥¹ÁÕÐ¤É•ÑÕÉ¸ì4(€¥˜€¡¥¹ÁÕÐ¹ÍÑ…ÑÕÌ¤¥¹¥‘•¹Ð¹ÍÑ…ÑÕÌ€ô¥¹ÁÕÐ¹ÍÑ…ÑÕÌì4(€¥˜€¡¥¹ÁÕÐ¹…ÍÍ¥¹•‘Q¼¤¥¹¥‘•¹Ð¹…ÍÍ¥¹•‘Q¼€ô¥¹ÁÕÐ¹…ÍÍ¥¹•‘Q¼ì4(€¥˜€¡¥¹ÁÕÐ¹É•Í½±ÕÑ¥½¸€„ôôÕ¹‘•™¥¹•¤¥¹¥‘•¹Ð¹É•Í½±ÕÑ¥½¸€ô¥¹ÁÕÐ¹É•Í½±ÕÑ¥½¸ì4(€¥˜€¡¥¹ÁÕÐ¹¹½Ñ”¤¥¹¥‘•¹Ð¹Ñ¥µ•±¥¹”¹Õ¹Í¡¥™Ð¡ì¥è¥ ÕÁœ¤°µ•ÍÍ…”è¥¹ÁÕÐ¹¹½Ñ”°…Ñ½ÈèÉ•Ä¹ÕÍ•È¹¹…µ”°Ñ¥µ•ÍÑ…µÀè¹½Ü ¤ô¤ì4(€¥¹¥‘•¹Ð¹ÕÁ‘…Ñ•‘Ð€ô¹½Ü ¤ì4(€…Õ‘¥Ð ¥¹¥‘•¹Ð¹ÕÁ‘…Ñ•œ°É•Ä°ì¥¹¥‘•¹Ñ%è¥¹¥‘•¹Ð¹¥°ÍÑ…ÑÕÌè¥¹¥‘•¹Ð¹ÍÑ…ÑÕÌô¤ì4(€Í…Ù•MÑ½É” ¤ì4(€‰É½…‘…ÍÐ ¥¹¥‘•¹Ð¹ÕÁ‘…Ñ•œ°¥¹¥‘•¹Ð¤ì4(€É•Ì¹©Í½¸¡ì¥¹¥‘•¹Ðô¤ì4)ô¤ì4(4)…ÁÀ¹Á½ÍÐ œ½…Á¤½Í…¸½ÕÉ°œ°…ÕÑ °€¡É•Ä°É•Ì¤€ôøì4(€½¹ÍÐ¥¹ÁÕÐ€ôÉ•ÅÕ¥É•	½‘ä¡ÕÉ±M¡•µ„°É•Ä°É•Ì¤ì4(€¥˜€ …¥¹ÁÕÐ¤É•ÑÕÉ¸ì4(€ÑÉäì4(€€€½¹ÍÐÉ•ÍÕ±Ð€ôÍ…¹UÉ°¡¥¹ÁÕÐ¹ÕÉ°¤ì4(€€€½¹ÍÐÉ•½É‘•€ôÉ•½É‘Ù•¹Ð¡ìÍ½ÕÉ•}µ½‘Õ±”è€ÕÉ°µ¥¹Ñ•±±¥•¹”œ°•Ù•¹Ñ}ÑåÁ”è€ÕÉ°¹…¹…±åÍ¥Ìœ°Ñ…É•ÐèÉ•ÍÕ±Ð¹ÕÉ°°Í•Ù•É¥ÑäèÉ•ÍÕ±Ð¹Í•Ù•É¥Ñä°½¹™¥‘•¹”èÉ•ÍÕ±Ð¹½¹™¥‘•¹”°É¥Í­}Í½É”èÉ•ÍÕ±Ð¹É¥Í­M½É”°•Ù¥‘•¹”èÉ•ÍÕ±Ð¹•Ù¥‘•¹”°É•±…Ñ•‘}¥¹‘¥…Ñ½ÉÌèÉ•ÍÕ±Ð¹¥¹‘¥…Ñ½ÉÌ°É•½µµ•¹‘•‘}…Ñ¥½¸èÉ•ÍÕ±Ð¹É•½µµ•¹‘…Ñ¥½¸°•áÁ±…¹…Ñ¥½¸èQ¡”UI0Á…ÉÍ•È™½Õ¹€‘íÉ•ÍÕ±Ð¹¥¹‘¥…Ñ½ÉÌ¹±•¹Ñ¡ôÍÑÉÕÑÕÉ…°¥¹‘¥…Ñ½È¡Ì¤¸I•ÁÕÑ…Ñ¥½¸…¹É•‘¥É•ÑÌÉ•µ…¥¸¥¹½¹±ÕÍ¥Ù”¥¸Í…™”‘•µ¼µ½‘”¹€ô°É•Ä¤ì4(€€€É•Ì¹©Í½¸¡ìÉ•ÍÕ±Ð°•Ù•¹ÐèÉ•½É‘•¹•Ù•¹Ð°¥¹¥‘•¹ÐèÉ•½É‘•¹¥¹¥‘•¹Ð°‘ÕÁ±¥…Ñ”èÉ•½É‘•¹‘ÕÁ±¥…Ñ”ô¤ì4(€ô…Ñ €¡•ÉÉ½È¤ìÉ•Ì¹ÍÑ…ÑÕÌ ÐÀÀ¤¹©Í½¸¡ì•ÉÉ½Èè•ÉÉ½È¹µ•ÍÍ…”ô¤ìô4)ô¤ì4(4)…ÁÀ¹Á½ÍÐ œ½…Á¤½Í…¸½Ý•‰Í¥Ñ”œ°…ÕÑ °€¡É•Ä°É•Ì¤€ôøì4(€½¹ÍÐ¥¹ÁÕÐ€ôÉ•ÅÕ¥É•	½‘ä¡ÕÉ±M¡•µ„°É•Ä°É•Ì¤ì4(€¥˜€ …¥¹ÁÕÐ¤É•ÑÕÉ¸ì4(€ÑÉäì4(€€€½¹ÍÐÉ•ÍÕ±Ð€ôÍ…¹]•‰Í¥Ñ”¡¥¹ÁÕÐ¹ÕÉ°¤ì4(€€€½¹ÍÐÉ•½É‘•€ôÉ•½É‘Ù•¹Ð¡ìÍ½ÕÉ•}µ½‘Õ±”è€Ý•‰Í¥Ñ”µÍ…¹¹•Èœ°•Ù•¹Ñ}ÑåÁ”è€Ý•‰Í¥Ñ”¹…ÍÍ•ÍÍµ•¹Ðœ°Ñ…É•ÐèÉ•ÍÕ±Ð¹ÕÉ°°Í•Ù•É¥ÑäèÉ•ÍÕ±Ð¹Í•Ù•É¥Ñä°½¹™¥‘•¹”èÉ•ÍÕ±Ð¹™¥¹‘¥¹Ì¹±•¹Ñ €ü€À¸ä€è€À¸ÔÔ°É¥Í­}Í½É”èÉ•ÍÕ±Ð¹É¥Í­M½É”°•Ù¥‘•¹”èÉ•ÍÕ±Ð¹™¥¹‘¥¹Ì¹µ…À ¡™¥¹‘¥¹œ¤€ôø€¡ìÑåÁ”è€Ý•‰Í¥Ñ”µ¡•¬œ°­•äè™¥¹‘¥¹œ¹­•ä°Ù…±Õ”è™¥¹‘¥¹œ¹Ñ¥Ñ±”°‘•Ñ…¥°è™¥¹‘¥¹œ¹‘•Ñ…¥°ô¤¤°É•½µµ•¹‘•‘}…Ñ¥½¸èÉ•ÍÕ±Ð¹É•½µµ•¹‘…Ñ¥½¸°•áÁ±…¹…Ñ¥½¸è€A…ÍÍ¥Ù”Ý•‰Í¥Ñ”…ÍÍ•ÍÍµ•¹ÐÍ•Á…É…Ñ•ÌÙ•É¥™¥•Í¡•µ”½‰Í•ÉÙ…Ñ¥½¹Ì™É½´¡•­ÌÑ¡…ÐÉ•ÅÕ¥É”„±¥Ù”…ÕÑ¡½É¥é•…‘…ÁÑ•È¸œô°É•Ä¤ì4(€€€É•Ì¹©Í½¸¡ìÉ•ÍÕ±Ð°•Ù•¹ÐèÉ•½É‘•¹•Ù•¹Ð°¥¹¥‘•¹ÐèÉ•½É‘•¹¥¹¥‘•¹Ð°‘ÕÁ±¥…Ñ”èÉ•½É‘•¹‘ÕÁ±¥…Ñ”ô¤ì4(€ô…Ñ €¡•ÉÉ½È¤ìÉ•Ì¹ÍÑ…ÑÕÌ ÐÀÀ¤¹©Í½¸¡ì•ÉÉ½Èè•ÉÉ½È¹µ•ÍÍ…”ô¤ìô4)ô¤ì4(4)…ÁÀ¹Á½ÍÐ œ½…Á¤½Í…¸½Á…ÍÍÝ½Éœ°…ÕÑ °€¡É•Ä°É•Ì¤€ôøì4(€½¹ÍÐ¥¹ÁÕÐ€ôÉ•ÅÕ¥É•	½‘ä¡è¹½‰©•Ð¡ìÁ…ÍÍÝ½Éèè¹ÍÑÉ¥¹œ ¤¹µ…à ÈÔØ¤ô¤°É•Ä°É•Ì¤ì4(€¥˜€ …¥¹ÁÕÐ¤É•ÑÕÉ¸ì4(€½¹ÍÐÉ•ÍÕ±Ð€ô…¹…±åé•A…ÍÍÝ½É¡¥¹ÁÕÐ¹Á…ÍÍÝ½É¤ì4(€½¹ÍÐÉ•½É‘•€ôÉ•½É‘Ù•¹Ð¡ìÍ½ÕÉ•}µ½‘Õ±”è€Á…ÍÍÝ½ÉµÍ•ÕÉ¥Ñäœ°•Ù•¹Ñ}ÑåÁ”è€Á…ÍÍÝ½É¹…Õ‘¥Ðœ°Ñ…É•Ðè€±½…°µÁ…ÍÍÝ½Éµ…Õ‘¥Ðœ°Í•Ù•É¥ÑäèÉ•ÍÕ±Ð¹Í½É”€ðô€Ä€ü€µ•‘¥Õ´œ€èÉ•ÍÕ±Ð¹Í½É”€ôôô€È€ü€±½Üœ€è€¥¹™¼œ°½¹™¥‘•¹”è€À¸àÈ°É¥Í­}Í½É”è±…µÀ ÄÀÀ€´É•ÍÕ±Ð¹Í½É”€¨€ÈÈ°€Ô°€äÀ¤°•Ù¥‘•¹”èÉ•ÍÕ±Ð¹™±…Ì¹µ…À ¡™±…œ¤€ôø€¡ìÑåÁ”è€Á…ÍÍÝ½ÉµÁ…ÑÑ•É¸œ°­•äè™±…œ°Ù…±Õ”è€Á…ÑÑ•É¸‘•Ñ•Ñ•Ý¥Ñ¡½ÕÐÉ•Ñ…¥¹¥¹œÑ¡”Á…ÍÍÝ½Éœô¤¤°É•½µµ•¹‘•‘}…Ñ¥½¸èÉ•ÍÕ±Ð¹ÍÕ•ÍÑ¥½¹ÍlÁt°•áÁ±…¹…Ñ¥½¸è€=¹±ä‘•É¥Ù•Á…ÍÍÝ½É¡…É…Ñ•É¥ÍÑ¥ÌÝ•É”ÁÉ½•ÍÍ•ìÑ¡”É…ÜÁ…ÍÍÝ½É¥Ì¹½ÐÁ•ÉÍ¥ÍÑ•½È±½•¸œô°É•Ä¤ì4(€É•Ì¹©Í½¸¡ìÉ•ÍÕ±Ð°•Ù•¹ÐèÉ•½É‘•¹•Ù•¹Ðô¤ì4)ô¤ì4(4)…ÁÀ¹Á½ÍÐ œ½…Á¤½Í…¸½¹•ÑÝ½É¬œ°…ÕÑ °€¡É•Ä°É•Ì¤€ôøì4(€½¹ÍÐ¥¹ÁÕÐ€ôÉ•ÅÕ¥É•	½‘ä¡è¹½‰©•Ð¡ì™±½ÝÌèè¹Õ¹¥½¸¡mè¹ÍÑÉ¥¹œ ¤¹µ…à ÈÀÀÀÀÀ¤°è¹…ÉÉ…ä¡è¹½‰©•Ð¡ìÑ¥µ•ÍÑ…µÀèè¹ÍÑÉ¥¹œ ¤¹½ÁÑ¥½¹…° ¤°Í½ÕÉ”èè¹ÍÑÉ¥¹œ ¤¹µ…à àÀ¤°‘•ÍÑ¥¹…Ñ¥½¸èè¹ÍÑÉ¥¹œ ¤¹µ…à ÄÈÀ¤°Á½ÉÐèè¹¹Õµ‰•È ¤¹¥¹Ð ¤¹µ¥¸ Ä¤¹µ…à ØÔÔÌÔ¤°‰åÑ•Ìèè¹¹Õµ‰•È ¤¹¹½¹¹•…Ñ¥Ù” ¤¹½ÁÑ¥½¹…° ¤ô¤¤¹µ…à ÔÀÀÀ¥t¤ô¤°É•Ä°É•Ì¤ì4(€¥˜€ …¥¹ÁÕÐ¤É•ÑÕÉ¸ì4(€½¹ÍÐÉ•ÍÕ±Ð€ô…¹…±åé•±½ÝÌ¡¥¹ÁÕÐ¹™±½ÝÌ¤ì4(€½¹ÍÐÉ•½É‘•€ôÉ•½É‘Ù•¹Ð¡ìÍ½ÕÉ•}µ½‘Õ±”è€¹•ÑÝ½É¬µÕ…É‘¥…¸œ°•Ù•¹Ñ}ÑåÁ”è€¹•ÑÝ½É¬¹™±½Üµ…¹…±åÍ¥Ìœ°Ñ…É•Ðè€ÕÍ•ÈµÁÉ½Ù¥‘•µ™±½Üµ±½œœ°Í•Ù•É¥ÑäèÉ•ÍÕ±Ð¹Í•Ù•É¥Ñä°½¹™¥‘•¹”èÉ•ÍÕ±Ð¹½¹™¥‘•¹”°É¥Í­}Í½É”èÉ•ÍÕ±Ð¹É¥Í­M½É”°•Ù¥‘•¹”èÉ•ÍÕ±Ð¹ÍÕÍÁ¥¥½ÕÌ¹Í±¥” À°€ÄÈ¤¹µ…À ¡™±½Ü¤€ôø€¡ìÑåÁ”è€¹•ÑÝ½É¬µ™±½Üœ°­•äè™±½Ü¹É•…Í½¸°Ù…±Õ”è€‘í™±½Ü¹‘•ÍÑ¥¹…Ñ¥½¸ñð€‘•ÍÑ¥¹…Ñ¥½¸ôè‘í™±½Ü¹Á½ÉÐñð€œõ€°‘•Ñ…¥°è€•É¥Ù•™É½´ÕÍ•ÈµÁÉ½Ù¥‘•Ñ•±•µ•ÑÉä¸œô¤¤°É•½µµ•¹‘•‘}…Ñ¥½¸èÉ•ÍÕ±Ð¹É•½µµ•¹‘…Ñ¥½¸°•áÁ±…¹…Ñ¥½¸è€Q¡”¹•ÑÝ½É¬•¹¥¹”…¹…±åé•ÌÑ¡”ÍÕÁÁ±¥•™±½ÜÉ•½É‘Ì½¹±äì¥Ð‘½•Ì¹½Ð…ÁÑÕÉ”½È¥¹Ñ•É•ÁÐÑÉ…™™¥Œ¸œô°É•Ä¤ì4(€É•Ì¹©Í½¸¡ìÉ•ÍÕ±Ð°•Ù•¹ÐèÉ•½É‘•¹•Ù•¹Ðô¤ì4)ô¤ì4(4)…ÁÀ¹Á½ÍÐ œ½…Á¤½Í…¸½™¥±”œ°…ÕÑ °€¡É•Ä°É•Ì¤€ôøì4(€½¹ÍÐ¥¹ÁÕÐ€ôÉ•ÅÕ¥É•	½‘ä¡è¹½‰©•Ð¡ì™¥±•9…µ”èè¹ÍÑÉ¥¹œ ¤¹ÑÉ¥´ ¤¹µ¥¸ Ä¤¹µ…à ÄàÀ¤°½¹Ñ•¹Ñ	…Í”ØÐèè¹ÍÑÉ¥¹œ ¤¹µ¥¸ Ä¤¹µ…à¡5…Ñ ¹•¥°¡5a}UA1=}	eQL€¨€Ä¸Ð¤¤ô¤°É•Ä°É•Ì¤ì4(€¥˜€ …¥¹ÁÕÐ¤É•ÑÕÉ¸ì4(€±•Ð‰Õ™™•Èì4(€ÑÉäì‰Õ™™•È€ô	Õ™™•È¹™É½´¡¥¹ÁÕÐ¹½¹Ñ•¹Ñ	…Í”ØÐ°€‰…Í”ØÐœ¤ìô…Ñ ìÉ•ÑÕÉ¸É•Ì¹ÍÑ…ÑÕÌ ÐÀÀ¤¹©Í½¸¡ì•ÉÉ½Èè€%¹Ù…±¥‰…Í”ØÐ™¥±”Á…å±½…œô¤ìô4(€¥˜€ …‰Õ™™•È¹±•¹Ñ ñð‰Õ™™•È¹±•¹Ñ €ø5a}UA1=}	eQL¤É•ÑÕÉ¸É•Ì¹ÍÑ…ÑÕÌ ÐÄÌ¤¹©Í½¸¡ì•ÉÉ½Èè¥±”µÕÍÐ‰”‰•ÑÝ••¸€Ä‰åÑ”…¹€‘í5a}UA1=}	eQMô‰åÑ•Í€ô¤ì4(€½¹ÍÐ¡…Í €ôÉåÁÑ¼¹É•…Ñ•!…Í  Í¡„ÈÔØœ¤¹ÕÁ‘…Ñ”¡‰Õ™™•È¤¹‘¥•ÍÐ ¡•àœ¤ì4(€½¹ÍÐ•áÑ•¹Í¥½¸€ôÁ…Ñ ¹•áÑ¹…µ”¡¥¹ÁÕÐ¹™¥±•9…µ”¤¹Ñ½1½Ý•É…Í” ¤ì4(€½¹ÍÐÍ¥¹…ÑÕÉ•Ì€ômì•áÐè€œ¹Á‘˜œ°‰åÑ•ÌèlÁàÈÔ°€ÁàÔÀ°€ÁàÐÐ°€ÁàÐÙt°ÑåÁ”è€A‘½Õµ•¹Ðœô°ì•áÐè€œ¹Á¹œœ°‰åÑ•ÌèlÁààä°€ÁàÔÀ°€ÁàÑ”°€ÁàÐÝt°ÑåÁ”è€A9¥µ…”œô°ì•áÐè€œ¹©Áœœ°‰åÑ•ÌèlÁá™˜°€Ááà°€Áá™™t°ÑåÁ”è€)A¥µ…”œô°ì•áÐè€œ¹é¥Àœ°‰åÑ•ÌèlÁàÔÀ°€ÁàÑˆ°€ÁàÀÌ°€ÁàÀÑt°ÑåÁ”è€i%@…É¡¥Ù”œô°ì•áÐè€œ¹•á”œ°‰åÑ•ÌèlÁàÑ°€ÁàÕ…t°ÑåÁ”è€]¥¹‘½ÝÌAœõtì4(€½¹ÍÐÍ¥¹…ÑÕÉ”€ôÍ¥¹…ÑÕÉ•Ì¹™¥¹ ¡¥Ñ•´¤€ôø¥Ñ•´¹‰åÑ•Ì¹•Ù•Éä ¡‰åÑ”°¥¹‘•à¤€ôø‰Õ™™•Ém¥¹‘•át€ôôô‰åÑ”¤¤ì4(€½¹ÍÐ¥¹‘¥…Ñ½ÉÌ€ômtì4(€½¹ÍÐ•Ù¥‘•¹”€ômìÑåÁ”è€¡…Í œ°­•äè€Í¡„ÈÔØœ°Ù…±Õ”è¡…Í ô°ìÑåÁ”è€µ•Ñ…‘…Ñ„œ°­•äè€Í¥é”œ°Ù…±Õ”è€‘í‰Õ™™•È¹±•¹Ñ¡ô‰åÑ•Í€õtì4(€¥˜€¡Í¥¹…ÑÕÉ”€˜˜•áÑ•¹Í¥½¸€˜˜Í¥¹…ÑÕÉ”¹•áÐ€„ôô•áÑ•¹Í¥½¸¤ì¥¹‘¥…Ñ½ÉÌ¹ÁÕÍ  •áÑ•¹Í¥½¹}Í¥¹…ÑÕÉ•}µ¥Íµ…Ñ œ¤ì•Ù¥‘•¹”¹ÁÕÍ ¡ìÑåÁ”è€™¥±”œ°­•äè€Í¥¹…ÑÕÉ•}µ¥Íµ…Ñ œ°Ù…±Õ”è€‘í•áÑ•¹Í¥½¹ôÙÌ€‘íÍ¥¹…ÑÕÉ”¹ÑåÁ•õ€°‘•Ñ…¥°è€Q¡”™¥±•¹…µ”•áÑ•¹Í¥½¸‘½•Ì¹½Ðµ…Ñ Ñ¡”‘•Ñ•Ñ•µ…¥ŒÍ¥¹…ÑÕÉ”¸œô¤ìô4(€¥˜€¡•áÑ•¹Í¥½¸€ôôô€œ¹•á”œñðÍ¥¹…ÑÕÉ”ü¹•áÐ€ôôô€œ¹•á”œ¤ì¥¹‘¥…Ñ½ÉÌ¹ÁÕÍ  •á•ÕÑ…‰±•}™½Éµ…Ðœ¤ì•Ù¥‘•¹”¹ÁÕÍ ¡ìÑåÁ”è€™¥±”œ°­•äè€•á•ÕÑ…‰±•}™½Éµ…Ðœ°Ù…±Õ”èÍ¥¹…ÑÕÉ”ü¹ÑåÁ”ñð€Aµ±¥­”¡•…‘•Èœ°‘•Ñ…¥°è€á•ÕÑ…‰±”½¹Ñ•¹ÐÉ•ÅÕ¥É•Ì…‘‘¥Ñ¥½¹…°¥Í½±…Ñ•…¹…±åÍ¥Ì¸œô¤ìô4(€½¹ÍÐ­¹½Ý¸€ôÍÑ½É”¹Ñ¡É•…Ñ%¹‘¥…Ñ½ÉÌ¹™¥¹ ¡¥Ñ•´¤€ôø¥Ñ•´¹ÑåÁ”€ôôô€Í¡„ÈÔØœ€˜˜¥Ñ•´¹Ù…±Õ”€ôôô¡…Í ¤ì4(€¥˜€¡­¹½Ý¸¤•Ù¥‘•¹”¹ÁÕÍ ¡ìÑåÁ”è€Ñ¡É•…Ðµ¥¹Ñ•±±¥•¹”œ°­•äè€¡…Í¡}É•ÁÕÑ…Ñ¥½¸œ°Ù…±Õ”è­¹½Ý¸¹Ù•É‘¥Ð°‘•Ñ…¥°èM½ÕÉ”è€‘í­¹½Ý¸¹Í½ÕÉ•õ€ô¤ì4(€½¹ÍÐÉ•ÍÕ±Ð€ôì™¥±•9…µ”è¥¹ÁÕÐ¹™¥±•9…µ”°Í¥é”è‰Õ™™•È¹±•¹Ñ °Í¡„ÈÔØè¡…Í °‘•Ñ•Ñ•‘QåÁ”èÍ¥¹…ÑÕÉ”ü¹ÑåÁ”ñð€Õ¹­¹½Ý¸½‰¥¹…Éäœ°¥¹‘¥…Ñ½ÉÌ°­¹½Ý¹!…Í è­¹½Ý¸ñð¹Õ±°°ÍÑ…ÑÕÌè¥¹‘¥…Ñ½ÉÌ¹±•¹Ñ €ü€¹••‘ÌµÉ•Ù¥•Üœ€è€¹¼µ½‰Ù¥½ÕÌµÍÑ…Ñ¥Œµ¥¹‘¥…Ñ½ÉÌœ°É•½µµ•¹‘…Ñ¥½¸è¥¹‘¥…Ñ½ÉÌ¹±•¹Ñ €ü€-••ÀÑ¡”™¥±”ÅÕ…É…¹Ñ¥¹•…¹ÍÕ‰µ¥Ð¥ÐÑ¼…¸¥Í½±…Ñ•µ…±Ý…É”…¹…±åÍ¥ÌÝ½É­™±½Ü¸œ€è€9¼½‰Ù¥½ÕÌÍÑ…Ñ¥Œ¥¹‘¥…Ñ½ÈÝ…Ì™½Õ¹ìÑ¡¥Ì¥Ì¹½ÐÁÉ½½˜½˜Í…™•Ñä¸œôì4(€½¹ÍÐÉ•½É‘•€ôÉ•½É‘Ù•¹Ð¡ìÍ½ÕÉ•}µ½‘Õ±”è€µ…±Ý…É”µ…¹…±åé•Èœ°•Ù•¹Ñ}ÑåÁ”è€™¥±”¹ÍÑ…Ñ¥Œµ…¹…±åÍ¥Ìœ°Ñ…É•Ðè¥¹ÁÕÐ¹™¥±•9…µ”°Í•Ù•É¥Ñäè¥¹‘¥…Ñ½ÉÌ¹±•¹Ñ €ü€¡¥ œ€è€±½Üœ°½¹™¥‘•¹”è¥¹‘¥…Ñ½ÉÌ¹±•¹Ñ €ü€À¸àÜ€è€À¸Ôà°É¥Í­}Í½É”è¥¹‘¥…Ñ½ÉÌ¹±•¹Ñ €ü€ÜÐ€è€Äà°•Ù¥‘•¹”°É•±…Ñ•‘}¥¹‘¥…Ñ½ÉÌè¥¹‘¥…Ñ½ÉÌ°É•½µµ•¹‘•‘}…Ñ¥½¸èÉ•ÍÕ±Ð¹É•½µµ•¹‘…Ñ¥½¸°•áÁ±…¹…Ñ¥½¸è€MÑ…Ñ¥ŒÑÉ¥…”…±Õ±…Ñ•„M!´ÈÔØ¡…Í …¹½µÁ…É•™¥±”µ•Ñ…‘…Ñ„½Í¥¹…ÑÕÉ•ÌÝ¥Ñ¡½ÕÐ•á•ÕÑ¥¹œÑ¡”ÕÁ±½…¸œô°É•Ä¤ì4(€É•Ì¹©Í½¸¡ìÉ•ÍÕ±Ð°•Ù•¹ÐèÉ•½É‘•¹•Ù•¹Ð°¥¹¥‘•¹ÐèÉ•½É‘•¹¥¹¥‘•¹Ðô¤ì4)ô¤ì4(4)…ÁÀ¹•Ð œ½…Á¤½Ñ¡É•…Ðµ¥¹Ñ•±±¥•¹”œ°…ÕÑ °€¡É•Ä°É•Ì¤€ôøÉ•Ì¹©Í½¸¡ì¥¹‘¥…Ñ½ÉÌèÍÑ½É”¹Ñ¡É•…Ñ%¹‘¥…Ñ½ÉÌô¤¤ì4)…ÁÀ¹Á½ÍÐ œ½…Á¤½Ñ¡É•…Ðµ¥¹Ñ•±±¥•¹”½±½½­ÕÀœ°…ÕÑ °€¡É•Ä°É•Ì¤€ôøì4(€½¹ÍÐ¥¹ÁÕÐ€ôÉ•ÅÕ¥É•	½‘ä¡è¹½‰©•Ð¡ìÑåÁ”èè¹•¹Õ´¡l¥Àœ°€‘½µ…¥¸œ°€Í¡„ÈÔØt¤°Ù…±Õ”èè¹ÍÑÉ¥¹œ ¤¹ÑÉ¥´ ¤¹µ¥¸ Ì¤¹µ…à ÔÄÈ¤ô¤°É•Ä°É•Ì¤ì4(€¥˜€ …¥¹ÁÕÐ¤É•ÑÕÉ¸ì4(€½¹ÍÐµ…Ñ €ôÍÑ½É”¹Ñ¡É•…Ñ%¹‘¥…Ñ½ÉÌ¹™¥¹ ¡¥Ñ•´¤€ôø¥Ñ•´¹ÑåÁ”€ôôô¥¹ÁÕÐ¹ÑåÁ”€˜˜¥Ñ•´¹Ù…±Õ”¹Ñ½1½Ý•É…Í” ¤€ôôô¥¹ÁÕÐ¹Ù…±Õ”¹Ñ½1½Ý•É…Í” ¤¤ì4(€…Õ‘¥Ð Ñ¡É•…Ñ}¥¹Ñ•±±¥•¹”¹±½½­ÕÀœ°É•Ä°ìÑåÁ”è¥¹ÁÕÐ¹ÑåÁ”ô¤ì4(€Í…Ù•MÑ½É” ¤ì4(€É•Ì¹©Í½¸¡ì¥¹‘¥…Ñ½Èèµ…Ñ ñðìÑåÁ”è¥¹ÁÕÐ¹ÑåÁ”°Ù…±Õ”è¥¹ÁÕÐ¹Ù…±Õ”°Ù•É‘¥Ðè€Õ¹­¹½Ý¸œ°½¹™¥‘•¹”è€À°Í½ÕÉ”è€9¼½¹™¥ÕÉ•™••µ…Ñ¡•Ñ¡¥Ì¥¹‘¥…Ñ½Èœôô¤ì4)ô¤ì4(4)…ÁÀ¹•Ð œ½…Á¤½…¹…±åÑ¥Ìœ°…ÕÑ °€¡É•Ä°É•Ì¤€ôøì4(€½¹ÍÐµ½‘Õ±•½Õ¹ÑÌ€ôíôì4(€™½È€¡½¹ÍÐ•Ù•¹Ð½˜ÍÑ½É”¹•Ù•¹ÑÌ¤µ½‘Õ±•½Õ¹ÑÍm•Ù•¹Ð¹Í½ÕÉ•}µ½‘Õ±•t€ô€¡µ½‘Õ±•½Õ¹ÑÍm•Ù•¹Ð¹Í½ÕÉ•}µ½‘Õ±•tñð€À¤€¬€Äì4(€½¹ÍÐ¥¹¥‘•¹Ñ½Õ¹ÑÌ€ôl=A8œ°€%9YMQ%Q%9œ°€=9Q%9œ°€IM=1Yœ°€1=Mt¹µ…À ¡ÍÑ…ÑÕÌ¤€ôø€¡ìÍÑ…ÑÕÌ°½Õ¹ÐèÍÑ½É”¹¥¹¥‘•¹ÑÌ¹™¥±Ñ•È ¡¥Ñ•´¤€ôø¥Ñ•´¹ÍÑ…ÑÕÌ€ôôôÍÑ…ÑÕÌ¤¹±•¹Ñ ô¤¤ì4(€É•Ì¹©Í½¸¡ìµ½‘Õ±•½Õ¹ÑÌ°¥¹¥‘•¹Ñ½Õ¹ÑÌ°Ñ½Ñ…±Ù•¹ÑÌèÍÑ½É”¹•Ù•¹ÑÌ¹±•¹Ñ °Ñ½Ñ…±M…¹ÌèÍÑ½É”¹Í…¹Ì¹±•¹Ñ °…Õ‘¥Ñ1½ÌèÍÑ½É”¹…Õ‘¥Ñ1½Ì¹Í±¥” À°€ÌÀ¤ô¤ì4)ô¤ì4(4)…ÁÀ¹•Ð œ½…Á¤½É•Á½ÉÑÌœ°…ÕÑ °€¡É•Ä°É•Ì¤€ôøÉ•Ì¹©Í½¸¡ìÉ•Á½ÉÑÌèÍÑ½É”¹É•Á½ÉÑÌô¤¤ì4)…ÁÀ¹Á½ÍÐ œ½…Á¤½É•Á½ÉÑÌœ°…ÕÑ °€¡É•Ä°É•Ì¤€ôøì4(€½¹ÍÐ¥¹ÁÕÐ€ôÉ•ÅÕ¥É•	½‘ä¡è¹½‰©•Ð¡ì•Ù•¹Ñ%èè¹ÍÑÉ¥¹œ ¤¹½ÁÑ¥½¹…° ¤°¥¹¥‘•¹Ñ%èè¹ÍÑÉ¥¹œ ¤¹½ÁÑ¥½¹…° ¤ô¤°É•Ä°É•Ì¤ì4(€¥˜€ …¥¹ÁÕÐ¤É•ÑÕÉ¸ì4(€½¹ÍÐ•Ù•¹Ð€ô¥¹ÁÕÐ¹•Ù•¹Ñ%€üÍÑ½É”¹•Ù•¹ÑÌ¹™¥¹ ¡¥Ñ•´¤€ôø¥Ñ•´¹•Ù•¹Ñ}¥€ôôô¥¹ÁÕÐ¹•Ù•¹Ñ%¤€èÍÑ½É”¹•Ù•¹ÑÍlÁtì4(€½¹ÍÐ¥¹¥‘•¹Ð€ô¥¹ÁÕÐ¹¥¹¥‘•¹Ñ%€üÍÑ½É”¹¥¹¥‘•¹ÑÌ¹™¥¹ ¡¥Ñ•´¤€ôø¥Ñ•´¹¥€ôôô¥¹ÁÕÐ¹¥¹¥‘•¹Ñ%¤€è•Ù•¹Ð€üÍÑ½É”¹¥¹¥‘•¹ÑÌ¹™¥¹ ¡¥Ñ•´¤€ôø¥Ñ•´¹•Ù•¹Ñ%‘Ì¹¥¹±Õ‘•Ì¡•Ù•¹Ð¹•Ù•¹Ñ}¥¤¤€è¹Õ±°ì4(€¥˜€ …•Ù•¹Ð€˜˜€…¥¹¥‘•¹Ð¤É•ÑÕÉ¸É•Ì¹ÍÑ…ÑÕÌ ÐÀÐ¤¹©Í½¸¡ì•ÉÉ½Èè€9¼•Ù•¹Ð½È¥¹¥‘•¹Ð…Ù…¥±…‰±”Ñ¼É•Á½ÉÐœô¤ì4(€½¹ÍÐÉ•Á½ÉÐ€ôì¥è¥ ÉÁÐœ¤°Ñ¥Ñ±”è•Ù•¹Ð€ü€‘í•Ù•¹Ð¹Í½ÕÉ•}µ½‘Õ±•ôÍ•ÕÉ¥ÑäÉ•Á½ÉÑ€€è%¹¥‘•¹Ð€‘í¥¹¥‘•¹Ð¹¥‘õ€°•Ù•¹Ñ%è•Ù•¹Ðü¹•Ù•¹Ñ}¥ñð¹Õ±°°¥¹¥‘•¹Ñ%è¥¹¥‘•¹Ðü¹¥ñð¹Õ±°°É•…Ñ•‘Ðè¹½Ü ¤°É•…Ñ•‘	äèÉ•Ä¹ÕÍ•È¹¥ôì4(€ÍÑ½É”¹É•Á½ÉÑÌ¹Õ¹Í¡¥™Ð¡É•Á½ÉÐ¤ì4(€…Õ‘¥Ð É•Á½ÉÐ¹É•…Ñ•œ°É•Ä°ìÉ•Á½ÉÑ%èÉ•Á½ÉÐ¹¥ô¤ì4(€Í…Ù•MÑ½É” ¤ì4(€É•Ì¹ÍÑ…ÑÕÌ ÈÀÄ¤¹©Í½¸¡ìÉ•Á½ÉÐ°‘½Ý¹±½…‘UÉ°è€½…Á¤½É•Á½ÉÑÌ¼‘íÉ•Á½ÉÐ¹¥‘ô½‘½Ý¹±½…‘€ô¤ì4)ô¤ì4(4)…ÁÀ¹•Ð œ½…Á¤½É•Á½ÉÑÌ¼é¥½‘½Ý¹±½…œ°…ÕÑ °€¡É•Ä°É•Ì¤€ôøì4(€½¹ÍÐÉ•Á½ÉÐ€ôÍÑ½É”¹É•Á½ÉÑÌ¹™¥¹ ¡¥Ñ•´¤€ôø¥Ñ•´¹¥€ôôôÉ•Ä¹Á…É…µÌ¹¥¤ì4(€¥˜€ …É•Á½ÉÐ¤É•ÑÕÉ¸É•Ì¹ÍÑ…ÑÕÌ ÐÀÐ¤¹©Í½¸¡ì•ÉÉ½Èè€I•Á½ÉÐ¹½Ð™½Õ¹œô¤ì4(€½¹ÍÐ•Ù•¹Ð€ôÉ•Á½ÉÐ¹•Ù•¹Ñ%€üÍÑ½É”¹•Ù•¹ÑÌ¹™¥¹ ¡¥Ñ•´¤€ôø¥Ñ•´¹•Ù•¹Ñ}¥€ôôôÉ•Á½ÉÐ¹•Ù•¹Ñ%¤€è¹Õ±°ì4(€½¹ÍÐ¥¹¥‘•¹Ð€ôÉ•Á½ÉÐ¹¥¹¥‘•¹Ñ%€üÍÑ½É”¹¥¹¥‘•¹ÑÌ¹™¥¹ ¡¥Ñ•´¤€ôø¥Ñ•´¹¥€ôôôÉ•Á½ÉÐ¹¥¹¥‘•¹Ñ%¤€è¹Õ±°ì4(€½¹ÍÐ‘½Œ€ô¹•ÜA½Õµ•¹Ð¡ìµ…É¥¸è€Ðà°Í¥é”è€Ðœô¤ì4(€É•Ì¹Í•Ñ!•…‘•È ½¹Ñ•¹ÐµQåÁ”œ°€…ÁÁ±¥…Ñ¥½¸½Á‘˜œ¤ì4(€É•Ì¹Í•Ñ!•…‘•È ½¹Ñ•¹Ðµ¥ÍÁ½Í¥Ñ¥½¸œ°…ÑÑ…¡µ•¹Ðì™¥±•¹…µ”ôˆ‘íÉ•Á½ÉÐ¹¥‘ô¹Á‘˜‰€¤ì4(€‘½Œ¹Á¥Á”¡É•Ì¤ì4(€‘½Œ¹™½¹ÑM¥é” ÈÈ¤¹™¥±±½±½È œŒÄÈÍˆØØœ¤¹Ñ•áÐ e	IM!%1`œ°ì½¹Ñ¥¹Õ•èÑÉÕ”ô¤¹™½¹ÑM¥é” ÄÀ¤¹™¥±±½±½È œŒÕ˜ÙˆÝ„œ¤¹Ñ•áÐ œ€€¼€MUI%Qd%9Q11%9IA=IPœ¤ì4(€‘½Œ¹µ½Ù•½Ý¸ ¤¹™½¹ÑM¥é” Äà¤¹™¥±±½±½È œŒÄÄÄàÈÜœ¤¹Ñ•áÐ¡É•Á½ÉÐ¹Ñ¥Ñ±”¤ì4(€‘½Œ¹™½¹ÑM¥é” ä¤¹™¥±±½±½È œŒØÐÜÐáˆœ¤¹Ñ•áÐ¡•¹•É…Ñ•€‘íÉ•Á½ÉÐ¹É•…Ñ•‘Ñôƒ
ÜI•Á½ÉÐ€‘íÉ•Á½ÉÐ¹¥‘õ€¤ì4(€‘½Œ¹µ½Ù•½Ý¸ ¤¹ÍÑÉ½­•½±½È œ‘‰”Õ•˜œ¤¹µ½Ù•Q¼ Ðà°‘½Œ¹ä¤¹±¥¹•Q¼ ÔÐÜ°‘½Œ¹ä¤¹ÍÑÉ½­” ¤ì4(€¥˜€¡•Ù•¹Ð¤ì4(€€€‘½Œ¹µ½Ù•½Ý¸ ¤¹™½¹ÑM¥é” ÄÈ¤¹™¥±±½±½È œŒÄÈÍˆØØœ¤¹Ñ•áÐ ¥¹‘¥¹œÍÕµµ…Éäœ¤ì4(€€€‘½Œ¹™½¹ÑM¥é” ÄÀ¤¹™¥±±½±½È œŒÄÄÄàÈÜœ¤¹Ñ•áÐ¡5½‘Õ±”è€‘í•Ù•¹Ð¹Í½ÕÉ•}µ½‘Õ±•õ€¤ì4(€€€‘½Œ¹Ñ•áÐ¡Q…É•Ðè€‘í•Ù•¹Ð¹Ñ…É•Ñõ€¤ì4(€€€‘½Œ¹Ñ•áÐ¡M•Ù•É¥Ñäè€‘í•Ù•¹Ð¹Í•Ù•É¥Ñä¹Ñ½UÁÁ•É…Í” ¥ô€€I¥Í¬Í½É”è€‘í•Ù•¹Ð¹É¥Í­}Í½É•ô¼ÄÀÀ€€½¹™¥‘•¹”è€‘í5…Ñ ¹É½Õ¹¡•Ù•¹Ð¹½¹™¥‘•¹”€¨€ÄÀÀ¥ô•€¤ì4(€€€‘½Œ¹µ½Ù•½Ý¸ ¤¹™½¹ÑM¥é” ÄÈ¤¹™¥±±½±½È œŒÄÈÍˆØØœ¤¹Ñ•áÐ áÁ±…¥¹…‰±”…¹…±åÍ¥Ìœ¤ì4(€€€‘½Œ¹™½¹ÑM¥é” ÄÀ¤¹™¥±±½±½È œŒÄÄÄàÈÜœ¤¹Ñ•áÐ¡•Ù•¹Ð¹•áÁ±…¹…Ñ¥½¸¤ì4(€€€‘½Œ¹µ½Ù•½Ý¸ ¤¹™½¹ÑM¥é” ÄÈ¤¹™¥±±½±½È œŒÄÈÍˆØØœ¤¹Ñ•áÐ Ù¥‘•¹”œ¤ì4(€€€™½È€¡½¹ÍÐ¥Ñ•´½˜•Ù•¹Ð¹•Ù¥‘•¹”¹Í±¥” À°€ÄÈ¤¤‘½Œ¹™½¹ÑM¥é” ä¤¹™¥±±½±½È œŒÌÌÐÄÔÔœ¤¹Ñ•áÐ¡ƒŠˆ€‘í¥Ñ•´¹­•äñð¥Ñ•´¹ÑåÁ•ôè€‘í¥Ñ•´¹Ù…±Õ•ô‘í¥Ñ•´¹‘•Ñ…¥°€ü€ƒŠP€‘í¥Ñ•´¹‘•Ñ…¥±õ€€è€œõ€¤ì4(€€€‘½Œ¹µ½Ù•½Ý¸ ¤¹™½¹ÑM¥é” ÄÈ¤¹™¥±±½±½È œŒÄÈÍˆØØœ¤¹Ñ•áÐ I•½µµ•¹‘•…Ñ¥½¸œ¤ì4(€€€‘½Œ¹™½¹ÑM¥é” ÄÀ¤¹™¥±±½±½È œŒÄÄÄàÈÜœ¤¹Ñ•áÐ¡•Ù•¹Ð¹É•½µµ•¹‘•‘}…Ñ¥½¸¤ì4(€ô4(€¥˜€¡¥¹¥‘•¹Ð¤ì4(€€€‘½Œ¹µ½Ù•½Ý¸ ¤¹™½¹ÑM¥é” ÄÈ¤¹™¥±±½±½È œŒÄÈÍˆØØœ¤¹Ñ•áÐ %¹¥‘•¹ÐÉ•™•É•¹”œ¤ì4(€€€‘½Œ¹™½¹ÑM¥é” ÄÀ¤¹™¥±±½±½È œŒÄÄÄàÈÜœ¤¹Ñ•áÐ¡€‘í¥¹¥‘•¹Ð¹¥‘ôƒ
Ü€‘í¥¹¥‘•¹Ð¹ÍÑ…ÑÕÍôƒ
Ü€‘í¥¹¥‘•¹Ð¹ÁÉ¥½É¥Ñåôƒ
Ü…ÍÍ¥¹•Ñ¼€‘í¥¹¥‘•¹Ð¹…ÍÍ¥¹•‘Q½õ€¤ì4(€€€¥˜€¡¥¹¥‘•¹Ð¹É•Í½±ÕÑ¥½¸¤‘½Œ¹Ñ•áÐ¡I•Í½±ÕÑ¥½¸è€‘í¥¹¥‘•¹Ð¹É•Í½±ÕÑ¥½¹õ€¤ì4(€ô4(€‘½Œ¹µ½Ù•½Ý¸ È¤¹™½¹ÑM¥é” à¤¹™¥±±½±½È œŒØÐÜÐáˆœ¤¹Ñ•áÐ å‰•ÉM¡¥•±`‘•µ¼ÁÉ½™¥±”¸I•ÍÕ±ÑÌ…É”‘•™•¹Í¥Ù”ÑÉ¥…”Í¥¹…±Ì°¹½ÐÁÉ½½˜½˜µ…±¥¥½ÕÍ¹•ÍÌ½ÈÍ…™•Ñä¸Y…±¥‘…Ñ”…ÕÑ¡½É¥é…Ñ¥½¸…¹•Ù¥‘•¹”‰•™½É”…Ñ¥¹œ¸œ¤ì4(€‘½Œ¹•¹ ¤ì4)ô¤ì4(4)…ÁÀ¹Á½ÍÐ œ½…Á¤½…ÍÍ¥ÍÑ…¹Ðœ°…ÕÑ °…Íå¹Œ€¡É•Ä°É•Ì¤€ôøì4(€½¹ÍÐ¥¹ÁÕÐ€ôÉ•ÅÕ¥É•	½‘ä¡è¹½‰©•Ð¡ìÅÕ•ÍÑ¥½¸èè¹ÍÑÉ¥¹œ ¤¹ÑÉ¥´ ¤¹µ¥¸ Ì¤¹µ…à ÄÀÀÀ¤°•Ù•¹Ñ%èè¹ÍÑÉ¥¹œ ¤¹½ÁÑ¥½¹…° ¤ô¤°É•Ä°É•Ì¤ì4(€¥˜€ …¥¹ÁÕÐ¤É•ÑÕÉ¸ì4(€½¹ÍÐÉ•±…Ñ•€ô¥¹ÁÕÐ¹•Ù•¹Ñ%€üÍÑ½É”¹•Ù•¹ÑÌ¹™¥¹ ¡•Ù•¹Ð¤€ôø•Ù•¹Ð¹•Ù•¹Ñ}¥€ôôô¥¹ÁÕÐ¹•Ù•¹Ñ%¤€èÍÑ½É”¹•Ù•¹ÑÍlÁtì4(€½¹ÍÐ½¹Ñ•áÐ€ôìÅÕ•ÍÑ¥½¸è¥¹ÁÕÐ¹ÅÕ•ÍÑ¥½¸°•Ù•¹ÐèÉ•±…Ñ•ñð¹Õ±°°‘…Í¡‰½…Éèì½Á•¹%¹¥‘•¹ÑÌèÍÑ½É”¹¥¹¥‘•¹ÑÌ¹™¥±Ñ•È ¡¥Ñ•´¤€ôø€…lIM=1Yœ°€1=Mt¹¥¹±Õ‘•Ì¡¥Ñ•´¹ÍÑ…ÑÕÌ¤¤¹±•¹Ñ °É••¹ÑÙ•¹ÑÌèÍÑ½É”¹•Ù•¹ÑÌ¹Í±¥” À°€Ô¤ôôì4(€±•Ð…¹ÍÝ•È€ô€œœì4(€±•ÐÁÉ½Ù¥‘•È€ô€±½…°µÉÕ±”µ™…±±‰…¬œì4(€¥˜€¡ÁÉ½•ÍÌ¹•¹Ø¹%}MIY%}UI0¤ì4(€€€ÑÉäì4(€€€€€½¹ÍÐ½¹ÑÉ½±±•È€ô¹•Ü‰½ÉÑ½¹ÑÉ½±±•È ¤ì4(€€€€€½¹ÍÐÑ¥µ•È€ôÍ•ÑQ¥µ•½ÕÐ  ¤€ôø½¹ÑÉ½±±•È¹…‰½ÉÐ ¤°€ÄÔÀÀ¤ì4(€€€€€½¹ÍÐÉ•ÍÁ½¹Í”€ô…Ý…¥Ð™•Ñ ¡€‘íÁÉ½•ÍÌ¹•¹Ø¹%}MIY%}UI1ô½…¹…±åé•€°ìµ•Ñ¡½è€A=MPœ°¡•…‘•ÉÌèì€½¹Ñ•¹ÐµQåÁ”œè€…ÁÁ±¥…Ñ¥½¸½©Í½¸œô°‰½‘äè)M=8¹ÍÑÉ¥¹¥™ä¡½¹Ñ•áÐ¤°Í¥¹…°è½¹ÑÉ½±±•È¹Í¥¹…°ô¤ì4(€€€€€±•…ÉQ¥µ•½ÕÐ¡Ñ¥µ•È¤ì4(€€€€€¥˜€¡É•ÍÁ½¹Í”¹½¬¤ì½¹ÍÐ‘…Ñ„€ô…Ý…¥ÐÉ•ÍÁ½¹Í”¹©Í½¸ ¤ì…¹ÍÝ•È€ô‘…Ñ„¹…¹ÍÝ•ÈìÁÉ½Ù¥‘•È€ô‘…Ñ„¹ÁÉ½Ù¥‘•Èñð€™±…Í¬µÉÕ±”µ•¹¥¹”œìô4(€€€ô…Ñ ì€¼¨™…±±‰…¬¥Ì¥¹Ñ•¹Ñ¥½¹…±±äÍ¥±•¹ÐÑ¼…Ù½¥±•…­¥¹œÁÉ½Ù¥‘•È‘•Ñ…¥±Ì€¨¼ô4(€ô4(€¥˜€ ……¹ÍÝ•È¤ì4(€€€¥˜€¡É•±…Ñ•¤…¹ÍÝ•È€ôQ¡”±…Ñ•ÍÐÉ•±•Ù…¹Ð™¥¹‘¥¹œ¥Ì€‘íÉ•±…Ñ•¹Í•Ù•É¥Ñä¹Ñ½UÁÁ•É…Í” ¥ôÝ¥Ñ „É¥Í¬Í½É”½˜€‘íÉ•±…Ñ•¹É¥Í­}Í½É•ô¼ÄÀÀ…¹€‘í5…Ñ ¹É½Õ¹¡É•±…Ñ•¹½¹™¥‘•¹”€¨€ÄÀÀ¥ô”½¹™¥‘•¹”¸€‘íÉ•±…Ñ•¹•áÁ±…¹…Ñ¥½¹ôI•½µµ•¹‘•¹•áÐÍÑ•Àè€‘íÉ•±…Ñ•¹É•½µµ•¹‘•‘}…Ñ¥½¹õ€ì4(€€€•±Í”…¹ÍÝ•È€ôQ¡•É”…É”€‘í½¹Ñ•áÐ¹‘…Í¡‰½…É¹½Á•¹%¹¥‘•¹ÑÍô½Á•¸¥¹¥‘•¹Ð¡Ì¤…¹€‘íÍÑ½É”¹•Ù•¹ÑÌ¹±•¹Ñ¡ô¹½Éµ…±¥é••Ù•¹Ð¡Ì¤¸IÕ¸„Í½Á•Í…¸½ÈÍ•±•Ð…¸…±•ÉÐÑ¼É••¥Ù”…¸•Ù¥‘•¹”µ‰…Í••áÁ±…¹…Ñ¥½¸¹€ì4(€ô4(€…Õ‘¥Ð …ÍÍ¥ÍÑ…¹Ð¹ÅÕ•É¥•œ°É•Ä°ìÁÉ½Ù¥‘•Èô¤ì4(€Í…Ù•MÑ½É” ¤ì4(€É•Ì¹©Í½¸¡ì…¹ÍÝ•È°ÁÉ½Ù¥‘•È°½¹Ñ•áÐèì•Ù•¹Ñ%èÉ•±…Ñ•ü¹•Ù•¹Ñ}¥ñð¹Õ±°°½Á•¹%¹¥‘•¹ÑÌè½¹Ñ•áÐ¹‘…Í¡‰½…É¹½Á•¹%¹¥‘•¹ÑÌôô¤ì4)ô¤ì4(4)…ÁÀ¹ÕÍ” ¡•ÉÉ½È°É•Ä°É•Ì°¹•áÐ¤€ôøì4(€½¹Í½±”¹•ÉÉ½È¡m…Á¤µ•ÉÉ½Ét€‘í•ÉÉ½È¹µ•ÍÍ…•õ€¤ì4(€É•Ì¹ÍÑ…ÑÕÌ ÔÀÀ¤¹©Í½¸¡ì•ÉÉ½Èè€U¹•áÁ•Ñ•Í•ÉÙ•È•ÉÉ½Èœô¤ì4)ô¤ì4(4)ÝÍÌ¹½¸ ½¹¹•Ñ¥½¸œ°€¡Í½­•Ð¤€ôøì4(€Í½­•Ð¹Í•¹¡)M=8¹ÍÑÉ¥¹¥™ä¡ìÑåÁ”è€½¹¹•Ñ•œ°Á…å±½…èìµ•ÍÍ…”è€å‰•ÉM¡¥•±É•…°µÑ¥µ”¡…¹¹•°½¹¹•Ñ•œô°Ñ¥µ•ÍÑ…µÀè¹½Ü ¤ô¤¤ì4)ô¤ì4(4)Í•ÉÙ•È¹±¥ÍÑ•¸¡A=IP°€ ¤€ôø½¹Í½±”¹±½œ¡å‰•ÉM¡¥•±`A$±¥ÍÑ•¹¥¹œ½¸¡ÑÑÀè¼½±½…±¡½ÍÐè‘íA=IQõ€¤¤ì4(4)µ½‘Õ±”¹•áÁ½ÉÑÌ€ôì…ÁÀ°Í•ÉÙ•È°É•…‘MÑ½É”°Í…¹UÉ°°…¹…±åé•A…ÍÍÝ½É°…¹…±åé•±½ÝÌ°…±Õ±…Ñ•I¥Í¬ôì4(