import axios from 'axios';

// Temporary local prototype route. Vite forwards this same-origin request to
// the standalone Python service; the browser never calls Python directly.
export async function analyzeMultiStepAttack(payload) {
  try {
    const { data } = await axios.post('/ai/attack/multistep/analyze', payload, {
      headers: { 'Content-Type': 'application/json' },
      timeout: 15000,
    });
    return data;
  } catch (error) {
    const detail = error?.response?.data?.detail;
    const message = typeof detail === 'string'
      ? detail
      : Array.isArray(detail)
        ? detail.map((item) => item.msg).filter(Boolean).join('; ')
        : error?.response?.data?.error || error?.message;
    throw new Error(message || 'The standalone attack analysis service could not be reached.');
  }
}
