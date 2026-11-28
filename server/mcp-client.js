import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const DEFAULT_ARGS = ['serve', '--profile', 'analysis'];

function splitArgs(value) {
  if (!value) return DEFAULT_ARGS;
  return value.match(/(?:[^\s"]+|"[^"]*")+/g)?.map((item) => item.replace(/^"|"$/g, '')) ?? DEFAULT_ARGS;
}

function parseTextResult(result) {
  if (result?.structuredContent && typeof result.structuredContent === 'object') {
    return result.structuredContent;
  }

  const text = (result?.content ?? [])
    .filter((item) => item.type === 'text')
    .map((item) => item.text)
    .join('\n');

  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    return { success: !result?.isError, data: text };
  }
}

export class WiresharkMcpClient {
  #client;
  #transport;
  #connecting;
  #tools = [];

  get connected() {
    return Boolean(this.#client && this.#transport);
  }

  get toolCount() {
    return this.#tools.length;
  }

  async connect() {
    if (this.connected) return;
    if (this.#connecting) return this.#connecting;

    this.#connecting = (async () => {
      const command = process.env.WIRESHARK_MCP_COMMAND || 'wireshark-mcp';
      const args = splitArgs(process.env.WIRESHARK_MCP_ARGS);
      const client = new Client({ name: 'painel-mcp', version: '0.1.0' });
      const transport = new StdioClientTransport({
        command,
        args,
        env: {
          ...process.env,
          WIRESHARK_MCP_ALLOWED_DIRS: process.env.WIRESHARK_MCP_ALLOWED_DIRS
        }
      });

      try {
        await client.connect(transport);
        const response = await client.listTools();
        this.#client = client;
        this.#transport = transport;
        this.#tools = response.tools ?? [];
      } catch (error) {
        await transport.close().catch(() => {});
        throw error;
      } finally {
        this.#connecting = null;
      }
    })();

    return this.#connecting;
  }

  hasTool(name) {
    return this.#tools.some((tool) => tool.name === name);
  }

  async call(name, args, timeoutMs = 90_000) {
    await this.connect();
    if (!this.hasTool(name)) {
      return { success: false, skipped: true, error: `Ferramenta ${name} não disponível neste perfil.` };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const result = await this.#client.callTool(
        { name, arguments: args },
        { signal: controller.signal }
      );
      return parseTextResult(result);
    } finally {
      clearTimeout(timer);
    }
  }

  async close() {
    await this.#client?.close().catch(() => {});
    this.#client = undefined;
    this.#transport = undefined;
    this.#tools = [];
  }
}
