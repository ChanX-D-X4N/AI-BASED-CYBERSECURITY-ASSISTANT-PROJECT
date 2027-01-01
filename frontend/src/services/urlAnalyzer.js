import { isValidUrl } from '../utils/validators.js';

export function analyzeUrl(urlString) {
  if (!isValidUrl(urlString)) {
    return { valid: false, score: 0, risk: 'INVALID', details: ['Invalid URL format'] };
  }

  let score = 0;
  const details = [];
  const parsed = new URL(urlString);

  // Check protocol
  if (parsed.protocol !== 'https:') {
    score += 40;
    details.push('Missing HTTPS protocol');
  }

  // Check IP address in hostname
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(parsed.hostname)) {
    score += 50;
    details.push('Direct IP address usage');
  }

  // Check length
  if (urlString.length > 100) {
    score += 20;
    details.push('Excessive URL length');
  }

  // Check suspicious keywords
  const keywords = ['login', 'signin', 'verify', 'bank', 'account', 'update'];
  keywords.forEach((word) => {
    if (urlString.toLowerCase().includes(word)) {
      score += 15;
    }
  });
  if (score > 15) {
    details.push('Contains sensitive phishing keywords');
  }

  const finalScore = Math.min(100, score);
  let risk = 'LOW';
  if (finalScore >= 70) risk = 'HIGH';
  else if (finalScore >= 40) risk = 'MEDIUM';

  return {
    valid: true,
    score: finalScore,
    risk,
    details
  };
}