import express from 'express';
import multer from 'multer';
import path from 'node:path';
import crypto from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, unlink } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { WiresharkMcpClient } from './mcp-client.js';
import { analyzeCapture } from './analysis.js';
import { parseInterfaceList } from './interfaces.js';
import { captureProgress, mapAnalysisProgress } from './progress.js';
import { extractObservedDevices } from './devices.js';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const captureDir = path.join(rootDir, 'data', 'captures');
await mkdir(captureDir, { recursive: true });
process.env.WIRESHARK_MCP_ALLOWED_DIRS ||= captureDir;

if (process.platform === 'win32') {
  const suiteDir = path.join(process.env.ProgramFiles || process.env.PROGRAMFILES || 'C:\\Program Files', 'Wireshark');
  const suiteTools = {
    WIRESHARK_MCP_TSHARK_PATH: 'tshark.exe',
    WIRESHARK_MCP_DUMPCAP_PATH: 'dumpcap.exe',
    WIRESHARK_MCP_CAPINFOS_PATH: 'capinfos.exe',
    WIRESHARK_MCP_MERGECAP_PATH: 'mergecap.exe',
    WIRESHARK_MCP_EDITCAP_PATH: 'editcap.exe',
    WIRESHARK_MCP_TEXT2PCAP_PATH: 'text2pcap.exe'
  };
  for (const [variable, executable] of Object.entries(suiteTools)) {
    const executablePath = path.join(suiteDir, executable);
    if (!process.env[variable] && existsSync(executablePath)) process.env[variable] = executablePath;
  }
}

const app = express();
const mcp = new WiresharkMcpClient();
const jobs = new Map();
const port = Number(process.env.PORT || 4173);
const maxCaptureMb = Number(process.env.MAX_CAPTURE_MB || 500);

function errorMessage(value, fallback = 'Operação não concluída.') {
  if (typeof value === 'string') return value;
  const nested = value?.message ?? value?.error?.message ?? value?.data?.error?.message;
  if (nested) return String(nested);
  try {
    const serialized = JSON.stringify(value);
    return serialized && serialized !== '{}' ? serialized : fallback;
  } catch {
    return fallback;
  }
}

const storage = multer.diskStorage({
  destination: captureDir,
  filename: (_request, file, callback) => {
    const clean = file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
    callback(null, `${Date.now()}-${crypto.randomUUID().slice(0, 8)}-${clean}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: maxCaptureMb * 1024 * 1024 },
  fileFilter: (_request, file, callback) => {
    callback(null, /\.(pcap|pcapng|cap)$/i.test(file.originalname));
  }
});

app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(rootDir, 'public')));

app.get('/api/health', async (_request, response) => {
  try {
    await mcp.connect();
    const captureAdvertised = mcp.hasTool('wireshark_capture');
    let canCapture = false;
    let captureError = null;
    if (captureAdvertised) {
      const probe = await mcp.call('wireshark_list_interfaces', {}, 15_000);
      const interfaces = probe?.success === false ? [] : parseInterfaceList(probe);
      canCapture = interfaces.length > 0;
      if (!canCapture) captureError = errorMessage(probe, 'Nenhuma interface de captura foi encontrada.');
    }
    response.json({ ok: true, mode: 'mcp', toolCount: mcp.toolCount, canCapture, captureAdvertised, captureError });
  } catch (error) {
    response.json({ ok: true, mode: 'demo', toolCount: 0, detail: error.message });
  }
});

app.get('/api/interfaces', async (_request, response) => {
  try {
    const result = await mcp.call('wireshark_list_interfaces', {}, 30_000);
    if (result?.success === false) {
      return response.status(503).json({ error: errorMessage(result, 'Não foi possível listar interfaces.') });
    }
    const interfaces = parseInterfaceList(result);
    response.json({ interfaces, raw: result?.data ?? result });
  } catch (error) {
    response.status(503).json({ error: `Wireshark MCP indisponível: ${error.message}` });
  }
});

function createJob({ name, bytes = null, origin, capture = null }) {
  const id = crypto.randomUUID();
  const job = {
    id,
    name,
    bytes,
    origin,
    capture,
    status: 'queued',
    progress: 0,
    stage: 'Na fila',
    updatedAt: new Date().toISOString(),
    createdAt: new Date().toISOString()
  };
  jobs.set(id, job);
  return job;
}

async function finishAnalysis(job, pcapFile) {
  job.result = await analyzeCapture(mcp, pcapFile, (progress, stage) => {
    Object.assign(job, { progress: mapAnalysisProgress(progress, job.origin), stage, updatedAt: new Date().toISOString() });
  });
  Object.assign(job, { status: 'complete', progress: 100, stage: 'Análise concluída', updatedAt: new Date().toISOString(), completedAt: new Date().toISOString() });
}

app.post('/api/captures', upload.single('capture'), async (request, response) => {
  if (!request.file) {
    return response.status(400).json({ error: 'Envie um arquivo .pcap, .pcapng ou .cap válido.' });
  }

  const job = createJob({ name: request.file.originalname, bytes: request.file.size, origin: 'upload' });
  response.status(202).json(job);

  queueMicrotask(async () => {
    try {
      Object.assign(job, { status: 'running', progress: 2, stage: 'Iniciando Wireshark MCP', updatedAt: new Date().toISOString() });
      await finishAnalysis(job, request.file.path);
    } catch (error) {
      Object.assign(job, { status: 'failed', progress: 100, stage: 'Falha na análise', error: error.message, updatedAt: new Date().toISOString() });
    }
  });
});

app.post('/api/live-captures', async (request, response) => {
  const { interface: captureInterface, durationSeconds = 30, captureFilter = '', consent } = request.body ?? {};
  const duration = Number(durationSeconds);

  if (consent !== true) return response.status(400).json({ error: 'Confirme que você tem autorização para capturar esta rede.' });
  if (typeof captureInterface !== 'string' || !captureInterface.trim() || captureInterface.length > 300) {
    return response.status(400).json({ error: 'Selecione uma interface de rede válida.' });
  }
  if (!Number.isInteger(duration) || duration < 5 || duration > 300) {
    return response.status(400).json({ error: 'A duração deve estar entre 5 e 300 segundos.' });
  }
  if (typeof captureFilter !== 'string' || captureFilter.length > 512) {
    return response.status(400).json({ error: 'O filtro BPF deve ter no máximo 512 caracteres.' });
  }
  if ([...jobs.values()].some((job) => ['live', 'monitor'].includes(job.origin) && ['queued', 'running'].includes(job.status))) {
    return response.status(409).json({ error: 'Já existe uma captura ao vivo em andamento.' });
  }

  try {
    await mcp.connect();
    if (!mcp.hasTool('wireshark_capture')) {
      return response.status(503).json({ error: 'O Wireshark MCP precisa ser iniciado com o perfil full.' });
    }
  } catch (error) {
    return response.status(503).json({ error: `Wireshark MCP indisponível: ${error.message}` });
  }

  const filename = `live-${new Date().toISOString().replace(/[:.]/g, '-')}.pcapng`;
  const outputFile = path.join(captureDir, filename);
  const job = createJob({
    name: filename,
    origin: 'live',
    capture: { interface: captureInterface, durationSeconds: duration, captureFilter: captureFilter.trim() }
  });
  response.status(202).json(job);

  queueMicrotask(async () => {
    try {
      const captureStartedAt = Date.now();
      Object.assign(job, { status: 'running', progress: 3, stage: `Capturando tráfego · ${duration}s restantes`, updatedAt: new Date().toISOString() });
      const captureTimer = setInterval(() => {
        const elapsedMs = Date.now() - captureStartedAt;
        const remaining = Math.max(0, Math.ceil(duration - elapsedMs / 1000));
        Object.assign(job, {
          progress: captureProgress(elapsedMs, duration),
          stage: `Capturando tráfego · ${remaining}s restantes`,
          updatedAt: new Date().toISOString()
        });
      }, 1000);
      let captureResult;
      try {
        captureResult = await mcp.call('wireshark_capture', {
          interface: captureInterface.trim(),
          output_file: outputFile,
          duration_seconds: duration,
          packet_count: 0,
          capture_filter: captureFilter.trim(),
          ring_buffer: ''
        }, (duration + 20) * 1000);
      } finally {
        clearInterval(captureTimer);
      }
      if (captureResult?.success === false) {
        throw new Error(errorMessage(captureResult, 'Falha desconhecida na captura.'));
      }
      Object.assign(job, { progress: 10, stage: 'Captura concluída; iniciando análise', updatedAt: new Date().toISOString() });
      await finishAnalysis(job, outputFile);
    } catch (error) {
      Object.assign(job, { status: 'failed', progress: 100, stage: 'Falha na captura ou análise', error: error.message, updatedAt: new Date().toISOString() });
    }
  });
});

app.post('/api/live-monitor/snapshots', async (request, response) => {
  const { interface: captureInterface, durationSeconds = 5, consent } = request.body ?? {};
  const duration = Number(durationSeconds);
  if (consent !== true) return response.status(400).json({ error: 'Confirme a autorização para monitorar esta interface.' });
  if (typeof captureInterface !== 'string' || !captureInterface.trim() || captureInterface.length > 300) {
    return response.status(400).json({ error: 'Selecione uma interface de rede válida.' });
  }
  if (!Number.isInteger(duration) || duration < 3 || duration > 10) {
    return response.status(400).json({ error: 'A janela ao vivo deve ter entre 3 e 10 segundos.' });
  }
  if ([...jobs.values()].some((job) => ['live', 'monitor'].includes(job.origin) && ['queued', 'running'].includes(job.status))) {
    return response.status(409).json({ error: 'Já existe uma captura em andamento.' });
  }

  try {
    await mcp.connect();
    if (!mcp.hasTool('wireshark_capture')) return response.status(503).json({ error: 'Captura ao vivo indisponível.' });
  } catch (error) {
    return response.status(503).json({ error: `Wireshark MCP indisponível: ${error.message}` });
  }

  const filename = `monitor-${Date.now()}-${crypto.randomUUID().slice(0, 8)}.pcapng`;
  const outputFile = path.join(captureDir, filename);
  const job = createJob({ name: filename, origin: 'monitor', capture: { interface: captureInterface, durationSeconds: duration } });
  response.status(202).json(job);

  queueMicrotask(async () => {
    try {
      Object.assign(job, { status: 'running', progress: 5, stage: `Observando dispositivos por ${duration}s`, updatedAt: new Date().toISOString() });
      const captureResult = await mcp.call('wireshark_capture', {
        interface: captureInterface.trim(), output_file: outputFile, duration_seconds: duration,
        packet_count: 0, capture_filter: '', ring_buffer: ''
      }, (duration + 20) * 1000);
      if (captureResult?.success === false) throw new Error(errorMessage(captureResult, 'Falha na captura do monitor.'));
      Object.assign(job, { progress: 70, stage: 'Contabilizando dispositivos observados', updatedAt: new Date().toISOString() });
      const aggregate = await mcp.call('wireshark_aggregate', { pcap_file: outputFile, group_by: 'ip.addr', top_k: 200 }, 45_000);
      if (aggregate?.success === false) throw new Error(errorMessage(aggregate, 'Falha ao contabilizar dispositivos.'));
      job.result = { observedAt: new Date().toISOString(), windowSeconds: duration, devices: extractObservedDevices(aggregate) };
      Object.assign(job, { status: 'complete', progress: 100, stage: 'Snapshot concluído', updatedAt: new Date().toISOString(), completedAt: new Date().toISOString() });
    } catch (error) {
      Object.assign(job, { status: 'failed', progress: 100, stage: 'Falha no monitor ao vivo', error: error.message, updatedAt: new Date().toISOString() });
    } finally {
      await unlink(outputFile).catch(() => {});
    }
  });
});

app.get('/api/jobs/:id', (request, response) => {
  const job = jobs.get(request.params.id);
  if (!job) return response.status(404).json({ error: 'Análise não encontrada.' });
  response.json(job);
});

app.use((error, _request, response, _next) => {
  if (error instanceof multer.MulterError && error.code === 'LIMIT_FILE_SIZE') {
    return response.status(413).json({ error: `A captura ultrapassa o limite de ${maxCaptureMb} MiB.` });
  }
  console.error(error);
  response.status(500).json({ error: 'Não foi possível processar a solicitação.' });
});

const server = app.listen(port, '127.0.0.1', () => {
  console.log(`Painel MCP disponível em http://127.0.0.1:${port}`);
});

async function shutdown() {
  server.close();
  await mcp.close();
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
