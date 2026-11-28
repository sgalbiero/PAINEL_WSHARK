import assert from 'node:assert/strict';
import test from 'node:test';
import { captureProgress, mapAnalysisProgress } from '../server/progress.js';

test('o progresso da captura avança sem ultrapassar 9%', () => {
  assert.equal(captureProgress(0, 30), 3);
  assert.equal(captureProgress(15_000, 30), 6);
  assert.equal(captureProgress(30_000, 30), 9);
});

test('a análise ao vivo nunca regride abaixo dos 10%', () => {
  assert.equal(mapAnalysisProgress(5, 'live'), 15);
  assert.equal(mapAnalysisProgress(15, 'live'), 24);
  assert.equal(mapAnalysisProgress(96, 'live'), 96);
});

test('upload mantém a escala original da análise', () => {
  assert.equal(mapAnalysisProgress(40, 'upload'), 40);
});
