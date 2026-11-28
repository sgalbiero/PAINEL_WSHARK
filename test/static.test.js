import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

test('a interface identifica o cenário sintético e oferece análise real', async () => {
  const html = await readFile(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.match(html, /CENÁRIO DIDÁTICO/);
  assert.match(html, /Nova análise/);
  assert.match(html, /Dados da demonstração são sintéticos/);
});

test('o cliente não faz afirmação de incidente sem qualificação', async () => {
  const app = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.match(app, /Candidato — requer validação/);
  assert.match(app, /também pode vir de uma auditoria autorizada/i);
});
