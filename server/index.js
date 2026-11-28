import express from 'express';
import multer from 'multer';
import path from 'node:path';
import crypto from 'node:crypto';
import { mkdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { WiresharkMcpClient } from './mcp-client.js';
import { analyzeCapture } from './analysis.js';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const captureDir = path.join(rootDir, 'data', 'captures');
await mkdir(captureDir, { recursive: true });
process.env.WIRESHARK_MCP_ALLOWED_DIRS ||= captureDir;

const app = express();
const mcp = new WiresharkMcpClient();
const jobs = new Map();
const port = Number(process.env.PORT || 4173);
const maxCaptureMb = Number(process.env.MAX_CAPTURE_MB || 500);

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
    response.json({ ok: true, mode: 'mcp', toolCount: mcp.toolCount });
  } catch (error) {
    response.json({ ok: true, mode: 'demo', toolCount: 0, detail: error.message });
  }
});

app.post('/api/captures', upload.single('capture'), async (request, response) => {
  if (!request.file) {
    return response.status(400).json({ error: 'Envie um arquivo .pcap, .pcapng ou .cap válido.' });
  }

  const id = crypto.randomUUID();
  const job = {
    id,
    name: request.file.originalname,
    bytes: request.file.size,
    status: 'queued',
    progress: 0,
    stage: 'Na fila',
    createdAt: new Date().toISOString()
  };
  jobs.set(id, job);
  response.status(202).json(job);

  queueMicrotask(async () => {
    try {
      Object.assign(job, { status: 'running', progress: 2, stage: 'Iniciando Wireshark MCP' });
      job.result = await analyzeCapture(mcp, request.file.path, (progress, stage) => {
        Object.assign(job, { progress, stage });
      });
      Object.assign(job, { status: 'complete', progress: 100, stage: 'Análise concluída', completedAt: new Date().toISOString() });
    } catch (error) {
      Object.assign(job, { status: 'failed', progress: 100, stage: 'Falha na análise', error: error.message });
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
