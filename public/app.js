const severityMeta = {
  critical: { label: 'CRÍTICO', color: '#ff4c64' }, high: { label: 'ALTO', color: '#ff6f61' },
  medium: { label: 'MÉDIO', color: '#ffb54a' }, low: { label: 'BAIXO', color: '#46b9e8' },
  informational: { label: 'INFO', color: '#7f93a8' }
};
let findings = [];
let hasAnalysis = false;
let selectedFile;
let serviceHealth = { mode: 'unknown', canCapture: false };
let availableInterfaces = [];
let liveMonitorActive = false;
const liveDevices = new Map();
const LIVE_DEVICE_WINDOW_MS = 30_000;
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const escapeHtml = (value = '') => String(value).replace(/[&<>'"]/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' })[char]);

function showToast(message) {
  const toast = $('#toast');
  toast.textContent = message;
  toast.classList.add('show');
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => toast.classList.remove('show'), 3000);
}

function renderFindings() {
  const list = $('#finding-list');
  list.innerHTML = findings.length ? findings.slice(0, 6).map((finding) => {
    const meta = severityMeta[finding.severity] ?? severityMeta.informational;
    return `<button class="finding-row" data-finding="${escapeHtml(finding.id)}" style="--severity:${meta.color}"><i class="severity-bar"></i><span class="finding-copy"><strong>${escapeHtml(finding.title)}</strong><span>${escapeHtml(finding.subtitle ?? finding.category)}</span></span><span class="severity-pill">${meta.label}</span></button>`;
  }).join('') : hasAnalysis
    ? '<div class="findings-empty"><span>✓</span><strong>Nenhum alerta acionável nesta captura</strong><small>Os detectores concluíram sem achados de severidade baixa ou superior. Isso não comprova que toda a rede esteja segura.</small></div>'
    : '<div class="findings-empty"><span>○</span><strong>Nenhum achado para exibir</strong><small>Nenhuma captura foi analisada — ainda não existe uma conclusão sobre a rede.</small></div>';
  $('.nav-count').textContent = findings.length;
}

function normalizeEvidence(finding) {
  if (finding.evidence && !Array.isArray(finding.evidence) && typeof finding.evidence === 'object') return finding.evidence;
  const first = Array.isArray(finding.evidence) ? finding.evidence[0] : null;
  if (!first) return { Evidência: 'Consulte o resultado bruto do detector' };
  return {
    Frames: first.frame_numbers?.join(', ') ?? first.frame_number ?? first.frames ?? 'Ver resultado',
    Origem: first.src_ip ?? first.source ?? '—', Destino: first.dst_ip ?? first.destination ?? '—',
    Protocolo: first.protocol ?? finding.category ?? '—'
  };
}

function openFinding(id) {
  const finding = findings.find((item) => item.id === id);
  if (!finding) return;
  const meta = severityMeta[finding.severity] ?? severityMeta.informational;
  $('#drawer-category').textContent = `${finding.category} · ${meta.label}`;
  $('#drawer-category').style.color = meta.color;
  $('#drawer-title').textContent = finding.title;
  $('#drawer-summary').textContent = finding.summary ?? 'Valide os frames e a cobertura antes de concluir o diagnóstico.';
  $('#drawer-verdict').textContent = finding.confidence === 'confirmed' ? 'Confirmado nos pacotes' : finding.confidence === 'unresolved' ? 'Não resolvido — falta contexto' : 'Candidato — requer validação';
  $('#drawer-filter').textContent = finding.displayFilter || 'Filtro não fornecido pelo detector';
  $('#drawer-command').textContent = finding.reproduce || 'Comando não fornecido pelo detector';
  $('#drawer-impact').textContent = finding.impact ?? 'Avalie o impacto no contexto da sua rede.';
  $('#drawer-mitigation').innerHTML = (finding.mitigation ?? ['Correlacione com outros logs.', 'Documente o escopo e a cobertura.']).map((item) => `<li>${escapeHtml(item)}</li>`).join('');
  $('#drawer-evidence').innerHTML = Object.entries(normalizeEvidence(finding)).map(([key, value]) => `<div><small>${escapeHtml(key.toUpperCase())}</small><strong>${escapeHtml(Array.isArray(value) ? value.join(', ') : value)}</strong></div>`).join('');
  $('#drawer-backdrop').hidden = false;
  $('#evidence-drawer').classList.add('open');
  $('#evidence-drawer').setAttribute('aria-hidden', 'false');
}

function closeDrawer() {
  $('#evidence-drawer').classList.remove('open');
  $('#evidence-drawer').setAttribute('aria-hidden', 'true');
  setTimeout(() => { $('#drawer-backdrop').hidden = true; }, 300);
}

async function checkHealth() {
  try {
    const response = await fetch('/api/health');
    serviceHealth = await response.json();
    if (serviceHealth.mode === 'mcp') {
      $('#mcp-orb').classList.add('live');
      $('#mcp-status').textContent = serviceHealth.canCapture ? 'Captura real disponível' : 'Análise de PCAP disponível';
      $('#mcp-detail').textContent = `${serviceHealth.toolCount} ferramentas · perfil ${serviceHealth.canCapture ? 'full' : 'reduzido'}`;
      $('.environment-card small').textContent = serviceHealth.canCapture ? 'Interfaces locais disponíveis' : 'Somente arquivos PCAP';
      if (serviceHealth.canCapture) await loadLiveMonitorInterfaces();
    } else {
      $('#mcp-status').textContent = 'Serviço não configurado';
      $('#mcp-detail').textContent = 'Instale Wireshark + wireshark-mcp';
      $('.environment-card small').textContent = 'Aguardando configuração local';
    }
    if (serviceHealth.mode === 'mcp' && serviceHealth.captureAdvertised && !serviceHealth.canCapture) {
      $('#mcp-status').textContent = 'Wireshark CLI ausente';
      $('#mcp-detail').textContent = 'Instale tshark/dumpcap para capturar';
      $('.environment-card small').textContent = 'Captura real indisponível';
    }
  } catch {
    serviceHealth = { mode: 'offline', canCapture: false };
    $('#mcp-status').textContent = 'Gateway indisponível';
    $('#mcp-detail').textContent = 'Execute npm start';
  }
}

async function fetchInterfaces(force = false) {
  if (availableInterfaces.length && !force) return availableInterfaces;
  const response = await fetch('/api/interfaces');
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || 'Não foi possível listar interfaces.');
  availableInterfaces = payload.interfaces ?? [];
  return availableInterfaces;
}

async function loadInterfaces() {
  const select = $('#interface-select');
  select.disabled = true;
  $('#start-live-button').disabled = true;
  select.innerHTML = '<option>Carregando interfaces…</option>';
  try {
    const interfaces = await fetchInterfaces();
    if (!interfaces.length) throw new Error('Nenhuma interface de captura foi encontrada.');
    select.innerHTML = '<option value="">Selecione uma interface</option>' + interfaces.map((item) => `<option value="${escapeHtml(item.id)}">${escapeHtml(item.label)}</option>`).join('');
    select.disabled = false;
    updateLiveButton();
  } catch (error) {
    select.innerHTML = '<option>Interfaces indisponíveis</option>';
    showToast(error.message);
  }
}

async function loadLiveMonitorInterfaces() {
  const select = $('#live-monitor-interface');
  try {
    const interfaces = await fetchInterfaces();
    if (!interfaces.length) throw new Error('Nenhuma interface disponível.');
    select.innerHTML = interfaces.map((item) => `<option value="${escapeHtml(item.id)}">${escapeHtml(item.label)}</option>`).join('');
    const ethernet = interfaces.find((item) => /ethernet/i.test(item.label) && !/vEthernet/i.test(item.label));
    if (ethernet) select.value = ethernet.id;
    select.disabled = false;
    updateLiveMonitorButton();
  } catch (error) {
    select.innerHTML = '<option>Interfaces indisponíveis</option>';
    $('#live-monitor-status').textContent = error.message;
  }
}

function updateLiveMonitorButton() {
  if (liveMonitorActive) return;
  $('#live-monitor-button').disabled = !$('#live-monitor-interface').value || !$('#live-monitor-consent').checked;
}

function renderLiveDevices() {
  const cutoff = Date.now() - LIVE_DEVICE_WINDOW_MS;
  for (const [ip, device] of liveDevices) if (device.lastSeen < cutoff) liveDevices.delete(ip);
  const devices = [...liveDevices.values()].sort((a, b) => b.lastSeen - a.lastSeen);
  $('#live-device-count').textContent = devices.length;
  $('#live-devices-list').innerHTML = devices.length
    ? devices.map((device) => `<span class="device-chip"><strong>${escapeHtml(device.ip)}</strong><small>visto ${new Intl.DateTimeFormat('pt-BR', { timeStyle: 'medium' }).format(device.lastSeen)}</small></span>`).join('')
    : '<span>Nenhum dispositivo local observado nos últimos 30 segundos</span>';
}

async function pollMonitorJob(id) {
  while (true) {
    await new Promise((resolve) => setTimeout(resolve, 750));
    const response = await fetch(`/api/jobs/${id}`);
    const job = await response.json();
    if (!response.ok) throw new Error(job.error || 'Snapshot não encontrado.');
    $('#live-monitor-status').textContent = job.stage;
    if (job.status === 'failed') throw new Error(job.error || 'Falha no monitor ao vivo.');
    if (job.status === 'complete') return job.result;
  }
}

async function runLiveMonitor() {
  while (liveMonitorActive) {
    try {
      const response = await fetch('/api/live-monitor/snapshots', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ interface: $('#live-monitor-interface').value, durationSeconds: 5, consent: true })
      });
      const job = await response.json();
      if (!response.ok) throw new Error(job.error || 'Não foi possível iniciar o snapshot.');
      const result = await pollMonitorJob(job.id);
      const seenAt = new Date(result.observedAt).getTime();
      for (const device of result.devices ?? []) liveDevices.set(device.ip, { ...device, lastSeen: seenAt });
      renderLiveDevices();
      $('#live-monitor-status').textContent = `Atualizado às ${new Intl.DateTimeFormat('pt-BR', { timeStyle: 'medium' }).format(seenAt)} · nova leitura em instantes`;
      if (liveMonitorActive) await new Promise((resolve) => setTimeout(resolve, 750));
    } catch (error) {
      liveMonitorActive = false;
      $('#live-monitor-status').textContent = error.message;
      showToast(error.message);
    }
  }
  $('#live-indicator').classList.remove('active');
  $('#live-monitor-button').textContent = 'Iniciar ao vivo';
  $('#live-monitor-button').classList.remove('stop');
  $('#live-monitor-interface').disabled = false;
  if (!$('#live-monitor-status').textContent.includes('Falha')) $('#live-monitor-status').textContent = 'Monitor ao vivo parado';
  updateLiveMonitorButton();
}

function toggleLiveMonitor() {
  if (liveMonitorActive) {
    liveMonitorActive = false;
    $('#live-monitor-status').textContent = 'Parando após a leitura atual…';
    return;
  }
  liveMonitorActive = true;
  $('#live-indicator').classList.add('active');
  $('#live-monitor-button').textContent = 'Parar';
  $('#live-monitor-button').classList.add('stop');
  $('#live-monitor-button').disabled = false;
  $('#live-monitor-interface').disabled = true;
  $('#live-monitor-status').textContent = 'Iniciando monitoramento passivo…';
  runLiveMonitor();
}

function updateLiveButton() {
  $('#start-live-button').disabled = !$('#interface-select').value || !$('#capture-consent').checked;
}

function chooseFile(file) {
  if (!file || !/\.(pcap|pcapng|cap)$/i.test(file.name)) return showToast('Escolha um arquivo .pcap, .pcapng ou .cap.');
  selectedFile = file;
  $('#selected-file').hidden = false;
  $('#selected-file').textContent = `✓ ${file.name} · ${file.size < 1048576 ? `${(file.size / 1024).toFixed(1)} KiB` : `${(file.size / 1048576).toFixed(1)} MiB`}`;
  $('#analyze-button').disabled = false;
}

function showProgress(stage) {
  $('#upload-modal').close();
  $('#progress-modal').showModal();
  setProgress(2, stage);
}

async function uploadCapture(event) {
  event.preventDefault();
  if (!selectedFile) return;
  showProgress('Enviando a captura para o gateway local…');
  const body = new FormData();
  body.append('capture', selectedFile);
  try {
    const response = await fetch('/api/captures', { method: 'POST', body });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || 'Upload não concluído.');
    await pollJob(payload.id);
  } catch (error) { $('#progress-modal').close(); showToast(error.message); }
}

async function startLiveCapture() {
  if ($('#start-live-button').disabled) return;
  showProgress('Preparando a captura autorizada…');
  try {
    const response = await fetch('/api/live-captures', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ interface: $('#interface-select').value, durationSeconds: Number($('#capture-duration').value), captureFilter: $('#capture-filter').value.trim(), consent: $('#capture-consent').checked })
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || 'Captura não iniciada.');
    await pollJob(payload.id);
  } catch (error) { $('#progress-modal').close(); showToast(error.message); }
}

async function pollJob(id) {
  while (true) {
    await new Promise((resolve) => setTimeout(resolve, 900));
    const response = await fetch(`/api/jobs/${id}`);
    const job = await response.json();
    if (!response.ok) throw new Error(job.error || 'Análise não encontrada.');
    setProgress(job.progress, job.stage);
    if (job.status === 'failed') throw new Error(job.error || 'A análise falhou.');
    if (job.status === 'complete') {
      applyResult(job); $('#progress-modal').close();
      showToast('Captura real analisada com evidências do Wireshark MCP.');
      return;
    }
  }
}

function setProgress(progress, stage) {
  const value = Math.min(100, Math.max(0, Number(progress) || 0));
  $('#progress-bar').style.width = `${value}%`;
  $('#progress-number').textContent = `${Math.round(value)}%`;
  $('#progress-stage').textContent = stage || 'Processando a captura…';
  $('#progress-track').setAttribute('aria-valuenow', String(Math.round(value)));
}

function inferSubtitle(finding) {
  const evidence = normalizeEvidence(finding);
  return [evidence.Origem, evidence.Destino].filter((value) => value && value !== '—').join(' → ') || finding.category;
}

function extractPacketCount(opened) {
  const text = typeof opened === 'string' ? opened : JSON.stringify(opened);
  return text.match(/(?:Number of packets|packets|packets captured)\D{0,20}([\d,.]+)/i)?.[1] ?? null;
}

function protocolRows(raw) {
  const text = typeof raw === 'string' ? raw : JSON.stringify(raw ?? '');
  const seen = new Map();
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(/^\s*([\w.-]+)\s+frames:(\d+)/i);
    if (match && !seen.has(match[1])) seen.set(match[1], Number(match[2]));
  }
  return [...seen].map(([name, frames]) => ({ name, frames })).sort((a, b) => b.frames - a.frames);
}

function renderProtocols(raw) {
  const rows = protocolRows(raw);
  $('#metric-protocols').textContent = rows.length;
  $('#metric-protocols-note').textContent = rows.length ? 'hierarquia observada pelo tshark' : 'nenhum protocolo reconhecido';
  $('#protocol-count').textContent = rows.length;
  $('#protocol-donut').classList.toggle('empty', !rows.length);
  $('#protocol-donut').setAttribute('aria-label', `${rows.length} protocolos observados`);
  $('#protocol-list').innerHTML = rows.length ? rows.slice(0, 4).map((row, index) => `<div><span><i class="${['tcp', 'udp', 'tls', 'other'][index]}"></i>${escapeHtml(row.name.toUpperCase())}</span><strong>${row.frames.toLocaleString('pt-BR')} frames</strong></div>`).join('') : '<div class="empty-list-row">Nenhum protocolo reconhecido</div>';
}

function renderTraffic(groups = []) {
  const buckets = new Map();
  for (const group of groups) {
    const time = Number(group.key?.time_bucket_start);
    const count = Number(group.count);
    if (Number.isFinite(time) && Number.isFinite(count)) buckets.set(time, (buckets.get(time) ?? 0) + count);
  }
  const points = [...buckets].map(([time, count]) => ({ time, count })).sort((a, b) => a.time - b.time);
  if (!points.length) return;
  const maxCount = Math.max(...points.map((point) => point.count), 1);
  const maxTime = Math.max(...points.map((point) => point.time), 1);
  const line = points.map((point, index) => `${index ? 'L' : 'M'}${((point.time / maxTime) * 760).toFixed(1)} ${(240 - (point.count / maxCount) * 205).toFixed(1)}`).join(' ');
  $('#traffic-line').setAttribute('d', line);
  $('#traffic-area').setAttribute('d', `${line} L760 240 L0 240Z`);
  $('#chart-empty').hidden = true;
  const quarter = maxTime / 4;
  $('#traffic-labels').innerHTML = [0, quarter, quarter * 2, quarter * 3, maxTime].map((value) => `<span>T+${Math.round(value)}s</span>`).join('');
  const yLabels = $$('.y-labels span');
  [maxCount, maxCount * .75, maxCount * .5, maxCount * .25, 0].forEach((value, index) => { yLabels[index].textContent = Math.round(value).toLocaleString('pt-BR'); });
}

function renderTopology(groups = []) {
  const hostCounts = new Map();
  for (const group of groups) {
    const count = Number(group.count ?? 0);
    const addresses = String(group.key?.['ip.addr'] ?? '').split(',').map((value) => value.trim()).filter(Boolean);
    for (const ip of addresses) hostCounts.set(ip, (hostCounts.get(ip) ?? 0) + count);
  }
  const hosts = [...hostCounts].map(([ip, count]) => ({ ip, count })).sort((a, b) => b.count - a.count);
  $('#metric-hosts').textContent = hosts.length;
  $('#metric-hosts-note').textContent = hosts.length ? 'endereços IP únicos observados' : 'nenhum endereço IP observado';
  $('#network-map').innerHTML = hosts.length ? `<div class="host-grid">${hosts.slice(0, 12).map((host) => `<div class="host-card"><span>▣</span><strong>${escapeHtml(host.ip)}</strong><small>${host.count.toLocaleString('pt-BR')} pacotes relacionados</small></div>`).join('')}</div>` : '<div class="network-empty"><span>⌘</span><strong>Nenhum host observado</strong><small>A captura não contém endereços IP reconhecidos.</small></div>';
}

function applyResult(job) {
  const result = job.result;
  hasAnalysis = true;
  findings = (result.findings ?? []).map((finding) => ({ ...finding, subtitle: inferSubtitle(finding), summary: finding.raw?.observation ?? finding.title, impact: 'Valide o contexto operacional antes de classificar o achado como incidente.', mitigation: ['Inspecione os frames indicados.', 'Correlacione com logs de firewall, DNS e identidade.', 'Registre a decisão e a cobertura da análise.'] }));
  const packetCount = extractPacketCount(result.opened);
  $('#capture-name').textContent = job.name;
  $('#capture-eyebrow').innerHTML = '<span></span> CAPTURA REAL · ANALISADA VIA WIRESHARK MCP';
  $('#analysis-stamp-icon').textContent = '✓';
  $('#analysis-time').textContent = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' }).format(new Date(result.generatedAt));
  $('#analysis-coverage').textContent = job.origin === 'live' ? `Interface ${job.capture.interface} · ${job.capture.durationSeconds}s` : 'PCAP fornecido pelo usuário';
  $('#metric-packets').textContent = packetCount ?? '—';
  $('#metric-packets-note').textContent = packetCount ? 'contagem informada pelo capinfos/tshark' : 'metadado não retornado';
  $('#metric-findings').textContent = findings.length;
  $('#metric-findings-note').textContent = findings.length ? 'revise cada evidência antes de concluir' : 'nenhum detector gerou achados';
  renderProtocols(result.protocols); renderTraffic(result.traffic); renderTopology(result.endpoints); renderFindings();
  $('#achados').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function switchAnalysisTab(name) {
  $$('[data-analysis-tab]').forEach((button) => button.classList.toggle('active', button.dataset.analysisTab === name));
  $$('[data-analysis-panel]').forEach((panel) => { const active = panel.dataset.analysisPanel === name; panel.hidden = !active; panel.classList.toggle('active', active); });
  $('#analyze-button').hidden = name !== 'upload';
}

renderFindings();
checkHealth();
document.addEventListener('click', (event) => {
  const findingButton = event.target.closest('[data-finding]'); if (findingButton) openFinding(findingButton.dataset.finding);
  const nav = event.target.closest('.nav-item');
  if (nav) { $$('.nav-item').forEach((item) => item.classList.remove('active')); nav.classList.add('active'); $(`#${nav.dataset.target}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' }); $('#sidebar').classList.remove('open'); }
  const tabButton = event.target.closest('[data-analysis-tab]'); if (tabButton) switchAnalysisTab(tabButton.dataset.analysisTab);
});
$('#upload-button').addEventListener('click', async () => { $('#upload-modal').showModal(); switchAnalysisTab(serviceHealth.canCapture ? 'live' : 'upload'); if (serviceHealth.canCapture) await loadInterfaces(); });
$('#refresh-interfaces').addEventListener('click', loadInterfaces);
$('#interface-select').addEventListener('change', updateLiveButton);
$('#capture-consent').addEventListener('change', updateLiveButton);
$('#start-live-button').addEventListener('click', startLiveCapture);
$('#live-monitor-interface').addEventListener('change', updateLiveMonitorButton);
$('#live-monitor-consent').addEventListener('change', updateLiveMonitorButton);
$('#live-monitor-button').addEventListener('click', toggleLiveMonitor);
$('#capture-input').addEventListener('change', (event) => chooseFile(event.target.files[0]));
$('#upload-form').addEventListener('submit', uploadCapture);
$('#drawer-close').addEventListener('click', closeDrawer);
$('#drawer-backdrop').addEventListener('click', closeDrawer);
$('#mobile-menu').addEventListener('click', () => $('#sidebar').classList.toggle('open'));
$('#help-button').addEventListener('click', () => showToast('Use “Nova análise” para capturar uma interface autorizada ou enviar um PCAP.'));
$('#method-button').addEventListener('click', () => showToast('Observe, filtre, reproduza no tshark e só então classifique o achado.'));
$('#all-findings').addEventListener('click', () => showToast(findings.length ? `${findings.length} achados nesta captura.` : 'Nenhum achado sem uma captura analisada.'));
$$('.copy-btn').forEach((button) => button.addEventListener('click', async () => { await navigator.clipboard.writeText($(`#${button.dataset.copy}`).textContent); showToast('Copiado para a área de transferência.'); }));
const dropZone = $('#drop-zone');
['dragenter', 'dragover'].forEach((type) => dropZone.addEventListener(type, (event) => { event.preventDefault(); dropZone.classList.add('dragover'); }));
['dragleave', 'drop'].forEach((type) => dropZone.addEventListener(type, (event) => { event.preventDefault(); dropZone.classList.remove('dragover'); }));
dropZone.addEventListener('drop', (event) => chooseFile(event.dataTransfer.files[0]));
document.addEventListener('keydown', (event) => { if (event.key === 'Escape') closeDrawer(); });
