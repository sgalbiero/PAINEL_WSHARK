export function captureProgress(elapsedMs, durationSeconds) {
  const durationMs = Math.max(1, Number(durationSeconds) * 1000);
  const ratio = Math.min(1, Math.max(0, Number(elapsedMs) / durationMs));
  return Math.min(9, 3 + Math.floor(ratio * 7));
}

export function mapAnalysisProgress(progress, origin) {
  const value = Math.min(100, Math.max(0, Number(progress) || 0));
  const base = origin === 'live' ? 10 : 0;
  return Math.min(99, base + Math.round((value / 100) * (100 - base)));
}
