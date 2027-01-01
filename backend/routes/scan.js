const express = require('express');
const { PDFParse } = require('pdf-parse');
const Scan = require('../models/Scan');
const Alert = require('../models/Alert');
const { connectMongo } = require('../lib/mongodb');
const { enhanceWithGemini } = require('../services/gemini');

const router = express.Router();
const memoryHistory = [];
const MAX_PDF_BYTES = 3 * 1024 * 1024;
const urgencyPattern = /\b(urgent|immediately|act now|within 24 hours|final notice|suspended)\b/i;
const credentialPattern = /\b(password|verify your account|confirm your identity|sign in|login|credentials)\b/i;
const financePattern = /\b(wire transfer|gift card|payment overdue|invoice attached|bank details)\b/i;

function verdictFor(score) {
  if (score >= 70) return 'High Risk';
  if (score >= 35) return 'Suspicious';
  return 'Safe';
}

function recommendations(score) {
  if (score >= 70) return [
    'Do not click links, download attachments, or reply.',
    'Verify the request using a contact method you already trust.',
    'Report the message and remove it from your inbox.',
  ];
  if (score >= 35) return [
    'Pause before responding or sharing information.',
    'Check the sender address and destination of every link.',
    'Contact the organization through its official website if unsure.',
  ];
  return [
    'No strong warning signs were detected by this check.',
    'Still confirm unexpected requests through a trusted channel.',
  ];
}

function analyzeEmail({ sender = '', subject = '', body = '' }) {
  const content = `${subject} ${body}`;
  const flags = [];
  if (urgencyPattern.test(content)) flags.push({ title: 'Urgency and pressure tactics', detail: 'The message uses time pressure to encourage a rushed decision.', points: 28 });
  if (credentialPattern.test(content)) flags.push({ title: 'Credential request language', detail: 'The message refers to account access or asks for identity verification.', points: 30 });
  if (financePattern.test(content)) flags.push({ title: 'Financial request detected', detail: 'The message contains a payment or financial-information request.', points: 24 });
  if (/(https?:\/\/|www\.)/i.test(body)) flags.push({ title: 'Link included in message', detail: 'Links in unexpected messages should be checked before opening.', points: 15 });
  if (sender && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(sender)) flags.push({ title: 'Sender address looks unusual', detail: 'The sender field does not appear to be a valid email address.', points: 18 });
  if (sender && /(gmail|outlook|yahoo)\.com$/i.test(sender.split('@')[1] || '') && /\b(ceo|payroll|security|support|invoice)\b/i.test(content)) {
    flags.push({ title: 'Sender and message context mismatch', detail: 'A personal mailbox is making an organizational or support-related request.', points: 16 });
  }
  const score = Math.min(98, flags.reduce((total, flag) => total + flag.points, 8));
  return {
    score,
    verdict: verdictFor(score),
    flags: flags.map(({ title, detail }) => ({ title, detail })),
    suggestions: recommendations(score),
    detail: flags.length ? `${flags.length} signal${flags.length === 1 ? '' : 's'} need a closer look` : 'No strong threat indicators detected',
  };
}

function analyzeSingleUrl(rawUrl) {
  const flags = [];
  const add = (title, detail, points) => flags.push({ title, detail, points });
  if (/^[a-z][a-z\d+.-]*:/i.test(rawUrl) && !/^https?:\/\//i.test(rawUrl)) {
    return {
      score: 85, verdict: 'High Risk',
      flags: [{ title: 'Unsupported URL protocol', detail: 'This address does not use HTTP or HTTPS and should not be opened from an unexpected message.' }],
      suggestions: recommendations(85), detail: 'Non-web URL protocol detected',
    };
  }
  let url;
  try {
    url = new URL(/^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`);
  } catch {
    return {
      score: 45, verdict: 'Suspicious',
      flags: [{ title: 'URL format could not be verified', detail: 'Check the address for typos before visiting.' }],
      suggestions: recommendations(45), detail: 'Address format could not be verified',
    };
  }
  const host = url.hostname.toLowerCase();
  if (url.protocol !== 'https:') add('No HTTPS encryption', 'This address does not use a secure HTTPS connection.', 20);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add('Direct IP address', 'A public website is using a raw IP address instead of a recognizable domain.', 35);
  if (url.username || host.includes('@')) add('Misleading address structure', 'The address contains information that can disguise its real destination.', 40);
  const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'shorturl.at', 'is.gd'];
  if (shorteners.some((domain) => host === domain || host.endsWith(`.${domain}`))) add('URL shortener detected', 'The final destination is hidden behind a shortened link.', 18);
  if (/\.(top|xyz|click|rest|zip|mov)$/i.test(host)) add('Uncommon domain ending', 'This top-level domain is frequently abused, so confirm the destination independently.', 18);
  if (/(paypa[l1i]|g[o0]{2}gle|micr[o0]soft|app[l1i]e|amaz[o0]n)/i.test(host) && !/(paypal\.com|google\.com|microsoft\.com|apple\.com|amazon\.com)$/i.test(host)) {
    add('Possible lookalike domain', 'The domain resembles a well-known brand but does not match its official domain.', 48);
  }
  if (host.split('.').length > 4) add('Unusually nested subdomains', 'Several subdomains can make the registered domain hard to recognize.', 15);
  if (rawUrl.length > 120) add('Unusually long address', 'Long URLs can conceal their true destination and deserve extra scrutiny.', 12);
  if (/\b(login|verify|account|secure|update|password)\b/i.test(`${host}${url.pathname}`)) {
    add('Sensitive account keywords', 'The address references account access or verification.', 12);
  }
  const score = Math.min(99, flags.reduce((total, flag) => total + flag.points, 7));
  return {
    score,
    verdict: verdictFor(score),
    flags: flags.map(({ title, detail }) => ({ title, detail })),
    suggestions: recommendations(score),
    detail: flags.length ? `${flags.length} URL signal${flags.length === 1 ? '' : 's'} detected` : 'No strong URL indicators detected',
  };
}

function analyzeUrlList(rawValue) {
  const urls = rawValue.split(/[\s,]+/).map((value) => value.trim()).filter(Boolean).slice(0, 20);
  if (urls.length <= 1) return { ...analyzeSingleUrl(urls[0] || ''), label: urls[0] || 'Unknown URL' };
  const analyses = urls.map((url) => ({ url, ...analyzeSingleUrl(url) }));
  const riskiest = analyses.reduce((best, item) => item.score > best.score ? item : best, analyses[0]);
  return {
    ...riskiest,
    label: `${urls.length} URLs checked`,
    detail: `Highest-risk of ${urls.length} URLs · ${riskiest.url}`,
    flags: riskiest.flags,
  };
}

async function saveScan(type, label, analysis) {
  const record = {
    type,
    label: String(label || `${type} scan`).slice(0, 240),
    score: analysis.score,
    verdict: analysis.verdict,
    flags: analysis.flags,
    suggestions: analysis.suggestions,
    detail: analysis.detail,
  };
  if (process.env.MONGODB_URI) {
    try {
      await connectMongo();
      const saved = await Scan.create(record);
      if (analysis.flags.length) {
        await Alert.insertMany(analysis.flags.map((flag) => ({
          scanId: saved._id, title: flag.title, detail: flag.detail, verdict: analysis.verdict,
        })));
      }
      return { ...saved.toObject(), id: String(saved._id), date: saved.createdAt.toLocaleString() };
    } catch (error) {
      console.error('MongoDB scan persistence failed; keeping this result in memory:', error.message);
    }
  }
  const saved = { ...record, id: `local-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`, date: new Date().toLocaleString() };
  memoryHistory.unshift(saved);
  memoryHistory.splice(100);
  return saved;
}

router.post('/scan-email', async (req, res, next) => {
  try {
    const { sender = '', subject = '', body = '' } = req.body || {};
    if (typeof sender !== 'string' || typeof subject !== 'string' || typeof body !== 'string' || !body.trim()) {
      return res.status(400).json({ error: 'Email body is required and all fields must be text.' });
    }
    const email = { sender: sender.slice(0, 320), subject: subject.slice(0, 998), body: body.slice(0, 100000) };
    const heuristic = analyzeEmail(email);
    const analysis = req.body.useGemini === true
      ? await enhanceWithGemini('email', email, heuristic)
      : heuristic;
    const saved = await saveScan('Email', subject.trim() ? `“${subject.trim()}”` : sender || 'Untitled email', analysis);
    res.json({ ...analysis, id: saved.id, date: saved.date, label: saved.label });
  } catch (error) {
    next(error);
  }
});

router.post('/scan-url', async (req, res, next) => {
  try {
    const { url } = req.body || {};
    if (typeof url !== 'string' || !url.trim()) return res.status(400).json({ error: 'A URL is required.' });
    const heuristic = analyzeUrlList(url.slice(0, 10000));
    const analysis = req.body.useGemini === true
      ? await enhanceWithGemini('URL', url.slice(0, 10000), heuristic)
      : heuristic;
    const saved = await saveScan('URL', analysis.label, analysis);
    res.json({ ...analysis, id: saved.id, date: saved.date });
  } catch (error) {
    next(error);
  }
});

router.post('/scan-pdf', async (req, res, next) => {
  try {
    const { fileName, base64 } = req.body || {};
    if (typeof fileName !== 'string' || !fileName.toLowerCase().endsWith('.pdf') || typeof base64 !== 'string') {
      return res.status(400).json({ error: 'Provide a PDF file name and base64-encoded PDF data.' });
    }
    const encoded = base64.replace(/^data:application\/pdf;base64,/i, '');
    const pdf = Buffer.from(encoded, 'base64');
    if (!pdf.length || pdf.length > MAX_PDF_BYTES) return res.status(413).json({ error: 'PDF must be between 1 byte and 3 MB.' });
    if (pdf.subarray(0, 5).toString() !== '%PDF-') return res.status(400).json({ error: 'The uploaded file is not a valid PDF.' });
    let extractedText;
    const parser = new PDFParse({ data: pdf });
    try {
      const parsed = await parser.getText();
      extractedText = parsed.text.trim();
    } catch (error) {
      console.error('PDF text extraction failed:', error.message);
      return res.status(422).json({ error: 'We could not extract readable text from this PDF.' });
    } finally {
      await parser.destroy();
    }
    if (!extractedText) return res.status(422).json({ error: 'No selectable text was found in this PDF.' });
    const email = { subject: fileName, body: extractedText.slice(0, 100000) };
    const heuristic = analyzeEmail(email);
    const analysis = req.body.useGemini === true
      ? await enhanceWithGemini('PDF email', email, heuristic)
      : heuristic;
    analysis.detail = `${analysis.detail} · text extracted from PDF`;
    const saved = await saveScan('PDF', fileName, analysis);
    res.json({ ...analysis, id: saved.id, date: saved.date, label: fileName, extractedText: extractedText.slice(0, 5000) });
  } catch (error) {
    next(error);
  }
});

router.get('/history', async (req, res, next) => {
  try {
    if (process.env.MONGODB_URI) {
      try {
        await connectMongo();
        const records = await Scan.find().sort({ createdAt: -1 }).limit(100).lean();
        return res.json(records.map((record) => ({ ...record, id: String(record._id), date: new Date(record.createdAt).toLocaleString() })));
      } catch (error) {
        console.error('MongoDB history lookup failed; returning in-memory history:', error.message);
      }
    }
    res.json(memoryHistory);
  } catch (error) {
    next(error);
  }
});

router.delete('/history', async (req, res, next) => {
  try {
    memoryHistory.length = 0;
    if (process.env.MONGODB_URI) {
      try {
        await connectMongo();
        await Promise.all([Scan.deleteMany({}), Alert.deleteMany({})]);
      } catch (error) {
        console.error('MongoDB history deletion failed:', error.message);
        return res.status(503).json({ error: 'Connected history could not be cleared. Please try again.' });
      }
    }
    res.json({ cleared: true });
  } catch (error) {
    next(error);
  }
});

router.use((error, req, res, next) => {
  console.error('Scan API request failed:', error.message);
  if (res.headersSent) return next(error);
  res.status(500).json({ error: 'The scan could not be completed. Please try again.' });
});

module.exports = router;
