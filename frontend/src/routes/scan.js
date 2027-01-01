import { Router } from 'express';
import { analyzeUrl } from '../services/urlAnalyzer.js';
import { analyzeUrlWithAI } from '../services/geminiService.js';

const router = Router();

router.post('/scan', async (req, res) => {
  const { url } = req.body;

  if (!url) {
    return res.status(400).json({ error: 'URL is required' });
  }

  // Run heuristic scan
  const heuristicResult = analyzeUrl(url);

  if (!heuristicResult.valid) {
    return res.status(400).json(heuristicResult);
  }

  // Run AI analysis
  const aiResult = await analyzeUrlWithAI(url);

  res.json({
    url,
    heuristic: heuristicResult,
    ai: aiResult
  });
});

export default router;