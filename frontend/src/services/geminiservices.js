import apiClient from '../api/client';

export async function analyzeUrlWithAI(url) {
  const { data } = await apiClient.post('/api/scan-url', { url, useGemini: true });
  return {
    aiAnalysis: data.aiNotice || data.detail,
    analysis: data,
  };
}
