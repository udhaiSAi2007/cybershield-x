const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const port = 4017;
const api = `http://127.0.0.1:${port}/api`;
const store = path.join(__dirname, '..', 'backend', 'node-api', 'data', 'smoke-store.json');

function waitForHealth(child) {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('API did not start within 8 seconds')), 8000);
    const poll = async () => {
      try { const response = await fetch(`${api}/health`); if (response.ok) { clearTimeout(timeout); resolve(); return; } } catch {}
      setTimeout(poll, 150);
    };
    child.once('error', reject);
    poll();
  });
}

async function call(route, options = {}, token) {
  const response = await fetch(`${api}${route}`, { ...options, headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) } });
  const body = await response.json();
  assert.equal(response.ok, true, `${route} failed: ${JSON.stringify(body)}`);
  return body;
}

(async () => {
  const child = spawn(process.execPath, ['server.js'], { cwd: path.join(__dirname, '..', 'backend', 'node-api'), env: { ...process.env, PORT: String(port), DATA_FILE: './data/smoke-store.json', JWT_SECRET: 'smoke-test-secret' }, stdio: 'ignore' });
  try {
    await waitForHealth(child);
    const email = `smoke-${Date.now()}@example.test`;
    const auth = await call('/auth/register', { method: 'POST', body: JSON.stringify({ name: 'Smoke Analyst', email, password: 'StrongPass123!' }) });
    assert.ok(auth.token);
    const dashboardBefore = await call('/dashboard', {}, auth.token);
    assert.equal(dashboardBefore.metrics.totalFindings, 0);
    const url = await call('/scan/url', { method: 'POST', body: JSON.stringify({ url: 'http://192.168.1.1/login/verify' }) }, auth.token);
    assert.ok(url.event.event_id);
    assert.ok(url.event.risk_score >= 65);
    assert.equal(url.event.source_module, 'url-intelligence');
    const incidents = await call('/incidents', {}, auth.token);
    assert.ok(incidents.incidents.length >= 1);
    const incidentUpdate = await call(`/incidents/${incidents.incidents[0].id}`, { method: 'PATCH', body: JSON.stringify({ status: 'INVESTIGATING', note: 'Smoke-test analyst review started.' }) }, auth.token);
    assert.equal(incidentUpdate.incident.status, 'INVESTIGATING');
    const assistant = await call('/assistant', { method: 'POST', body: JSON.stringify({ question: 'Explain the latest alert', eventId: url.event.event_id }) }, auth.token);
    assert.ok(assistant.answer.length > 40);
    const report = await call('/reports', { method: 'POST', body: JSON.stringify({ eventId: url.event.event_id }) }, auth.token);
    assert.ok(report.report.id);
    const pdfResponse = await fetch(`${api}/reports/${report.report.id}/download`, { headers: { Authorization: `Bearer ${auth.token}` } });
    assert.equal(pdfResponse.ok, true);
    assert.equal(pdfResponse.headers.get('content-type'), 'application/pdf');
    const dashboardAfter = await call('/dashboard', {}, auth.token);
    assert.equal(dashboardAfter.metrics.totalFindings, 1);
    console.log('CyberShield X smoke test passed: auth → scan → event → incident → assistant → PDF → dashboard');
  } finally {
    child.kill();
    try { fs.rmSync(store, { force: true }); } catch {}
  }
})().catch((error) => { console.error(error); process.exitCode = 1; });
