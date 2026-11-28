import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

test('a interface começa sem alegações e oferece captura real', async () => {
  const html = await readFile(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.match(html, /AGUARDANDO CAPTURA/);
  assert.match(html, /Iniciar captura real/);
  assert.match(html, /Nova análise/);
  assert.doesNotMatch(html, /Possível varredura SYN/);
});

test('o cliente não faz afirmação de incidente sem qualificação', async () => {
  const app = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.match(app, /Candidato — requer validação/);
  assert.match(app, /nenhuma captura foi analisada/i);
});

test('a interface distingue tempo relativo de horário do relógio', async () => {
  const app = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.match(app, /T\+\$\{Math\.round\(value\)\}s/);
});

test('uma análise sem alertas não é confundida com ausência de análise', async () => {
  const app = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.match(app, /Nenhum alerta acionável nesta captura/);
  assert.match(app, /Isso não comprova que toda a rede esteja segura/);
});

test('oferece monitoramento contínuo com limitação passiva explícita', async () => {
  const html = await readFile(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.match(html, /Dispositivos observados agora/);
  assert.match(html, /Janela móvel de 30 segundos/);
  assert.match(html, /dispositivos silenciosos.*podem não aparecer/i);
});
