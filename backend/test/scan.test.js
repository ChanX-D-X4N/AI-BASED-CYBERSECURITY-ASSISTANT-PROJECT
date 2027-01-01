const { after, before, test } = require('node:test');
const assert = require('node:assert/strict');

const originalGeminiKey = process.env.GEMINI_API_KEY;
const originalMongoUri = process.env.MONGODB_URI;
process.env.GEMINI_API_KEY = '';
process.env.MONGODB_URI = '';

const app = require('../server');
let server;
let origin;

before(async () => {
  server = await new Promise((resolve) => {
    const listener = app.listen(0, () => resolve(listener));
  });
  origin = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  if (originalGeminiKey === undefined) delete process.env.GEMINI_API_KEY;
  else process.env.GEMINI_API_KEY = originalGeminiKey;
  if (originalMongoUri === undefined) delete process.env.MONGODB_URI;
  else process.env.MONGODB_URI = originalMongoUri;
});

async function post(path, body) {
  return fetch(`${origin}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
}

test('flags a brand-lookalike URL as high risk', async () => {
  const response = await post('/api/scan-url', { url: 'http://secure-paypaI-support.co/account/verify' });
  const result = await response.json();

  assert.equal(response.status, 200);
  assert.equal(result.verdict, 'High Risk');
  assert.ok(result.flags.some((flag) => flag.title === 'Possible lookalike domain'));
});

test('rejects non-web URL protocols as high risk', async () => {
  const response = await post('/api/scan-url', { url: 'javascript:alert(1)' });
  const result = await response.json();

  assert.equal(response.status, 200);
  assert.equal(result.verdict, 'High Risk');
  assert.equal(result.flags[0].title, 'Unsupported URL protocol');
});

test('does not mistake a domain ending in support.co for a URL shortener', async () => {
  const response = await post('/api/scan-url', { url: 'https://support.co/help' });
  const result = await response.json();

  assert.equal(response.status, 200);
  assert.equal(result.verdict, 'Safe');
  assert.equal(result.flags.some((flag) => flag.title === 'URL shortener detected'), false);
});

test('requires email content and does not persist the submitted body', async () => {
  const missingBody = await post('/api/scan-email', { sender: 'sender@example.com' });
  assert.equal(missingBody.status, 400);

  const response = await post('/api/scan-email', {
    sender: 'billing@gmail.com',
    subject: 'Urgent payment notice',
    body: 'Payment overdue. Verify your password immediately.',
  });
  const result = await response.json();
  const historyResponse = await fetch(`${origin}/api/history`);
  const history = await historyResponse.json();
  const saved = history.find((item) => item.id === result.id);

  assert.equal(response.status, 200);
  assert.ok(result.score >= 70);
  assert.ok(saved);
  assert.equal(Object.hasOwn(saved, 'body'), false);
});

test('uses pattern checks and explains the fallback when Gemini is selected but unconfigured', async () => {
  const response = await post('/api/scan-email', {
    subject: 'Account notice',
    body: 'Your account is suspended. Verify your password.',
    useGemini: true,
  });
  const result = await response.json();

  assert.equal(response.status, 200);
  assert.equal(result.aiStatus, 'not_configured');
  assert.match(result.aiNotice, /Pattern-based results are shown/);
});

test('rejects malformed PDF payloads', async () => {
  const response = await post('/api/scan-pdf', { fileName: 'message.pdf', base64: 'not-a-pdf' });
  const result = await response.json();

  assert.equal(response.status, 400);
  assert.match(result.error, /not a valid PDF/i);
});
