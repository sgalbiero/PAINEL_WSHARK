const demoFindings = [
  {
    id: 'scan',
    title: 'Possível varredura SYN',
    subtitle: '10.0.0.47 → 192.168.1.0/24 · 34 portas',
    severity: 'high',
    category: 'Varredura de portas',
    confidence: 'candidate',
    summary: 'O host 10.0.0.47 iniciou conexões SYN para muitas portas em um intervalo curto. O padrão é compatível com reconhecimento, mas também pode vir de uma auditoria autorizada.',
    evidence: { Frames: '14.820–15.104', Origem: '10.0.0.47', Destino: '192.168.1.0/24', Janela: '12,4 s' },
    displayFilter: 'ip.src == 10.0.0.47 && tcp.flags.syn == 1 && tcp.flags.ack == 0',
    reproduce: 'tshark -r rede-laboratorio.pcapng -Y "ip.src == 10.0.0.47 && tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e frame.number -e ip.dst -e tcp.dstport',
    impact: 'Se não for uma atividade autorizada, a origem pode estar mapeando serviços expostos antes de tentar exploração.',
    mitigation: ['Confirme se 10.0.0.47 pertence a uma ferramenta de inventário ou aula.', 'Correlacione os frames com logs do firewall e autenticação.', 'Segmente o host e limite conexões se a atividade não for reconhecida.']
  },
  {
    id: 'dns', title: 'Consultas DNS com alta entropia', subtitle: '192.168.1.31 → 8.8.8.8 · 18 consultas', severity: 'medium', category: 'Tunelamento DNS', confidence: 'candidate',
    summary: 'Subdomínios longos e variados foram consultados repetidamente. Isso merece validação, mas CDNs, telemetria e ferramentas legítimas podem gerar padrões semelhantes.',
    evidence: { Frames: '8.091, 8.133, 8.201…', Origem: '192.168.1.31', DNS: '8.8.8.8', Consultas: '18' },
    displayFilter: 'ip.src == 192.168.1.31 && dns.flags.response == 0 && dns.qry.name.len > 45',
    reproduce: 'tshark -r rede-laboratorio.pcapng -Y "ip.src == 192.168.1.31 && dns.flags.response == 0" -T fields -e frame.number -e dns.qry.name',
    impact: 'Tunelamento DNS pode ocultar comando e controle ou saída de dados em redes onde DNS é amplamente permitido.',
    mitigation: ['Valide os domínios e o processo que gerou as consultas.', 'Use um resolvedor interno com logging e bloqueio de domínios recém-observados.', 'Compare tamanho, frequência e entropia com a linha de base da rede.']
  },
  {
    id: 'http', title: 'Autenticação HTTP sem TLS', subtitle: '192.168.1.14 → 192.168.1.22:8080', severity: 'medium', category: 'Credenciais em texto claro', confidence: 'confirmed',
    summary: 'Foi observado um cabeçalho de autenticação HTTP em uma conexão sem TLS. O valor sensível é mascarado no painel, mas pode ser recuperado por qualquer observador do mesmo segmento.',
    evidence: { Frame: '6.442', Origem: '192.168.1.14:51322', Destino: '192.168.1.22:8080', Protocolo: 'HTTP' },
    displayFilter: 'frame.number == 6442 && http.authorization',
    reproduce: 'tshark -r rede-laboratorio.pcapng -Y "frame.number == 6442 && http.authorization" -V',
    impact: 'Credenciais expostas em texto claro podem permitir acesso indevido e movimento lateral.',
    mitigation: ['Migre o serviço para HTTPS com TLS atual.', 'Revogue a credencial potencialmente exposta.', 'Evite registrar ou exportar o valor do cabeçalho em relatórios.']
  },
  {
    id: 'arp', title: 'ARP gratuito fora do padrão', subtitle: '192.168.1.1 · 3 anúncios em 2 s', severity: 'low', category: 'Anomalia ARP', confidence: 'unresolved',
    summary: 'O gateway anunciou o próprio endereço repetidamente. Pode ser failover legítimo, renovação de cache ou tentativa de envenenamento; a captura isolada não resolve a intenção.',
    evidence: { Frames: '19.403–19.417', IP: '192.168.1.1', MAC: 'b8:27:eb:••:••:42', Intervalo: '2,0 s' },
    displayFilter: 'arp.isgratuitous == 1 && arp.src.proto_ipv4 == 192.168.1.1',
    reproduce: 'tshark -r rede-laboratorio.pcapng -Y "arp.isgratuitous == 1 && arp.src.proto_ipv4 == 192.168.1.1" -T fields -e frame.number -e eth.src -e arp.src.proto_ipv4',
    impact: 'Se o endereço MAC divergir do gateway real, clientes podem enviar tráfego a um intermediário malicioso.',
    mitigation: ['Compare o MAC com a tabela do switch e o inventário.', 'Verifique eventos de failover no gateway.', 'Ative Dynamic ARP Inspection onde a infraestrutura permitir.']
  }
];

const severityMeta = {
  critical: { label: 'CRÍTICO', color: '#ff4c64' },
  high: { label: 'ALTO', color: '#ff6f61' },
  medium: { label: 'MÉDIO', color: '#ffb54a' },
  low: { label: 'BAIXO', color: '#46b9e8' },
  informational: { label: 'INFO', color: '#7f93a8' }
};

let findings = [...demoFindings];
let selectedFile;
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

function showToast(message) {
  const toast = $('#toast');
  toast.textContent = message;
  toast.classList.add('show');
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => toast.classList.remove('show'), 2300);
}

function renderFindings() {
  const list = $('#finding-list');
  list.innerHTML = findings.slice(0, 4).map((finding) => {
    const meta = severityMeta[finding.severity] ?? severityMeta.informational;
    return `<button class="finding-row" data-finding="${finding.id}" style="--severity:${meta.color}">
      <i class="severity-bar"></i><span class="finding-copy"><strong>${escapeHtml(finding.title)}</strong><span>${escapeHtml(finding.subtitle ?? finding.category)}</span></span><span class="severity-pill">${meta.label}</span>
    </button>`;
  }).join('');
  $('.nav-count').textContent = findings.length;
  $('#metric-findings').textContent = findings.length;
}

function escapeHtml(value = '') {
  return String(value).replace(/[&<>'"]/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' })[char]);
}

function normalizeEvidence(finding) {
  if (finding.evidence && !Array.isArray(finding.evidence) && typeof finding.evidence === 'object') return finding.evidence;
  const first = Array.isArray(finding.evidence) ? finding.evidence[0] : null;
  if (!first) return { Evidência: 'Consulte o resultado bruto do detector' };
  return {
    Frames: first.frame_numbers?.join(', ') ?? first.frame_number ?? first.frames ?? 'Ver resultado',
    Origem: first.src_ip ?? first.source ?? '—',
    Destino: first.dst_ip ?? first.destination ?? '—',
    Protocolo: first.protocol ?? finding.category ?? '—'
  };
}

function openFinding(id) {
  const finding = findings.find((item) => item.id === id) ?? demoFindings[0];
  const meta = severityMeta[finding.severity] ?? severityMeta.informational;
  $('#drawer-category').textContent = `${finding.category} · ${meta.label}`;
  $('#drawer-category').style.color = meta.color;
  $('#drawer-title').textContent = finding.title;
  $('#drawer-summary').textContent = finding.summary ?? 'O Wireshark MCP retornou este achado. Valide os frames e a cobertura antes de concluir o diagnóstico.';
  $('#drawer-verdict').textContent = finding.confidence === 'confirmed' ? 'Confirmado nos pacotes' : finding.confidence === 'unresolved' ? 'Não resolvido — falta contexto' : 'Candidato — requer validação';
  $('#drawer-filter').textContent = finding.displayFilter || 'Filtro não fornecido pelo detector';
  $('#drawer-command').textContent = finding.reproduce || 'Comando não fornecido pelo detector';
  $('#drawer-impact').textContent = finding.impact ?? 'Avalie o impacto no contexto da sua rede e confirme se a atividade era autorizada.';
  $('#drawer-mitigation').innerHTML = (finding.mitigation ?? ['Correlacione com outros logs.', 'Documente escopo e cobertura antes de encerrar.']).map((item) => `<li>${escapeHtml(item)}</li>`).join('');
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
    const health = await response.json();
    if (health.mode === 'mcp') {
      $('#mcp-orb').classList.add('live');
      $('#mcp-status').textContent = 'Conectado';
      $('#mcp-detail').textContent = `${health.toolCount} ferramentas disponíveis`;
      $('.environment-card small').textContent = 'Pronto para PCAP real';
    } else {
      $('#mcp-status').textContent = 'Modo demonstração';
      $('#mcp-detail').textContent = 'Instale o wireshark-mcp para analisar';
    }
  } catch {
    $('#mcp-status').textContent = 'Gateway indisponível';
    $('#mcp-detail').textContent = 'Execute npm start';
  }
}

function chooseFile(file) {
  if (!file || !/\.(pcap|pcapng|cap)$/i.test(file.name)) {
    showToast('Escolha um arquivo .pcap, .pcapng ou .cap.');
    return;
  }
  selectedFile = file;
  $('#selected-file').hidden = false;
  $('#selected-file').textContent = `✓ ${file.name} · ${formatBytes(file.size)}`;
  $('#analyze-button').disabled = false;
}

function formatBytes(bytes) {
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MiB`;
}

async function uploadCapture(event) {
  event.preventDefault();
  if (!selectedFile) return;
  $('#upload-modal').close();
  $('#progress-modal').showModal();
  setProgress(2, 'Enviando a captura para o gateway local…');
  const body = new FormData();
  body.append('capture', selectedFile);

  try {
    const response = await fetch('/api/captures', { method: 'POST', body });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || 'Upload não concluído.');
    await pollJob(payload.id);
  } catch (error) {
    $('#progress-modal').close();
    showToast(error.message);
  }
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
      applyResult(job);
      $('#progress-modal').close();
      showToast('Captura analisada com evidências do Wireshark MCP.');
      return;
    }
  }
}

function setProgress(progress, stage) {
  $('#progress-bar').style.width = `${progress}%`;
  $('#progress-number').textContent = `${progress}%`;
  $('#progress-stage').textContent = stage;
}

function inferSubtitle(finding) {
  const evidence = normalizeEvidence(finding);
  return [evidence.Origem, evidence.Destino].filter((value) => value && value !== '—').join(' → ') || finding.category;
}

function applyResult(job) {
  const result = job.result;
  findings = (result.findings ?? []).map((finding) => ({
    ...finding,
    subtitle: inferSubtitle(finding),
    summary: finding.raw?.observation ?? finding.title,
    impact: 'Valide o contexto operacional antes de classificar o achado como incidente.',
    mitigation: ['Inspecione os frames indicados.', 'Correlacione com logs de firewall, DNS e identidade.', 'Registre a decisão e a cobertura da análise.']
  }));
  $('#capture-name').textContent = job.name;
  $('#analysis-time').textContent = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' }).format(new Date(result.generatedAt));
  const endpoints = result.endpoints?.length || '—';
  $('#metric-hosts').textContent = endpoints;
  $('#metric-packets').textContent = extractPacketCount(result.opened) ?? '—';
  renderFindings();
  document.querySelector('#achados').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function extractPacketCount(opened) {
  const text = JSON.stringify(opened);
  const match = text.match(/(?:Number of packets|packets)\D{0,12}([\d,.]+)/i);
  return match?.[1];
}

renderFindings();
checkHealth();

document.addEventListener('click', (event) => {
  const findingButton = event.target.closest('[data-finding]');
  if (findingButton) openFinding(findingButton.dataset.finding);
  const nav = event.target.closest('.nav-item');
  if (nav) {
    $$('.nav-item').forEach((item) => item.classList.remove('active'));
    nav.classList.add('active');
    $(`#${nav.dataset.target}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    $('#sidebar').classList.remove('open');
  }
});

$('#upload-button').addEventListener('click', () => $('#upload-modal').showModal());
$('#capture-input').addEventListener('change', (event) => chooseFile(event.target.files[0]));
$('#upload-form').addEventListener('submit', uploadCapture);
$('#drawer-close').addEventListener('click', closeDrawer);
$('#drawer-backdrop').addEventListener('click', closeDrawer);
$('#mobile-menu').addEventListener('click', () => $('#sidebar').classList.toggle('open'));
$('#help-button').addEventListener('click', () => showToast('Comece por “Nova análise” ou explore os achados sintéticos.'));
$('#method-button').addEventListener('click', () => openFinding('scan'));
$('#all-findings').addEventListener('click', () => showToast(`${findings.length} achados nesta captura.`));
$$('.copy-btn').forEach((button) => button.addEventListener('click', async () => {
  await navigator.clipboard.writeText($(`#${button.dataset.copy}`).textContent);
  showToast('Copiado para a área de transferência.');
}));

const dropZone = $('#drop-zone');
['dragenter', 'dragover'].forEach((type) => dropZone.addEventListener(type, (event) => { event.preventDefault(); dropZone.classList.add('dragover'); }));
['dragleave', 'drop'].forEach((type) => dropZone.addEventListener(type, (event) => { event.preventDefault(); dropZone.classList.remove('dragover'); }));
dropZone.addEventListener('drop', (event) => chooseFile(event.dataTransfer.files[0]));
document.addEventListener('keydown', (event) => { if (event.key === 'Escape') closeDrawer(); });
