const DETECTORS = [
  ['wireshark_extract_credentials', 'Credenciais em texto claro'],
  ['wireshark_detect_port_scan', 'Varredura de portas'],
  ['wireshark_detect_dns_tunnel', 'Tunelamento DNS'],
  ['wireshark_detect_arp_spoofing', 'ARP spoofing'],
  ['wireshark_detect_protocol_anomalies', 'Anomalias de protocolo'],
  ['wireshark_detect_beaconing', 'Beaconing'],
  ['wireshark_detect_exfiltration', 'Exfiltração']
];

function dataOf(result) {
  if (!result || typeof result !== 'object') return result;
  return result.data ?? result;
}

function collectFindings(result, fallbackCategory) {
  const data = dataOf(result);
  const findings = data?.findings ?? result?.findings ?? [];
  if (!Array.isArray(findings)) return [];
  return findings.map((finding, index) => ({
    id: finding.id ?? `${fallbackCategory}-${index}`,
    title: finding.title ?? finding.observation ?? fallbackCategory,
    category: finding.category ?? fallbackCategory,
    severity: String(finding.severity ?? finding.level ?? 'informational').toLowerCase(),
    confidence: finding.confidence ?? 'candidate',
    evidence: finding.evidence ?? [],
    reproduce: finding.reproduce ?? finding.tshark_command ?? '',
    displayFilter: finding.display_filter ?? finding.filter ?? '',
    mitreAttack: finding.mitre_attack ?? [],
    constraints: finding.constraints ?? {},
    raw: finding
  })).filter((finding) => !['info', 'informational', 'none'].includes(finding.severity));
}

function parseRows(result) {
  const data = dataOf(result);
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.rows)) return data.rows;
  if (Array.isArray(data?.groups)) return data.groups;
  return [];
}

export function parseIoGraph(result) {
  const data = dataOf(result);
  if (typeof data !== 'string') return [];
  const buckets = [];
  for (const line of data.split(/\r?\n/)) {
    const match = line.match(/\|\s*([\d.]+)\s*<>\s*(?:([\d.]+)|Dur)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|/);
    if (!match) continue;
    buckets.push({
      key: { time_bucket_start: Number(match[1]), time_bucket_end: match[2] ? Number(match[2]) : null },
      count: Number(match[3]),
      bytes: Number(match[4])
    });
  }
  return buckets;
}

export async function analyzeCapture(mcp, pcapFile, onProgress = () => {}) {
  const call = async (name, args = {}) => mcp.call(name, { pcap_file: pcapFile, ...args });
  onProgress(5, 'Validando a captura');
  const opened = await call('wireshark_open_file');

  onProgress(15, 'Criando panorama da rede');
  const [overview, protocols, endpoints, conversations, traffic] = await Promise.all([
    call('wireshark_quick_analysis'),
    call('wireshark_stats_protocol_hierarchy'),
    call('wireshark_aggregate', { group_by: 'ip.addr', top_k: 50 }),
    call('wireshark_aggregate', { group_by: 'ip.src,ip.dst', top_k: 50 }),
    call('wireshark_stats_io_graph', { interval: 1 })
  ]);

  const detectorResults = [];
  for (let index = 0; index < DETECTORS.length; index += 1) {
    const [tool, label] = DETECTORS[index];
    onProgress(40 + Math.round((index / DETECTORS.length) * 50), `Verificando ${label.toLowerCase()}`);
    try {
      detectorResults.push({ tool, label, result: await call(tool) });
    } catch (error) {
      detectorResults.push({ tool, label, result: { success: false, error: error.message } });
    }
  }

  const findings = detectorResults.flatMap(({ label, result }) => collectFindings(result, label));
  onProgress(96, 'Organizando evidências');

  return {
    generatedAt: new Date().toISOString(),
    source: 'wireshark-mcp',
    opened,
    overview: dataOf(overview),
    protocols: dataOf(protocols),
    endpoints: parseRows(endpoints),
    conversations: parseRows(conversations),
    traffic: parseIoGraph(traffic),
    findings,
    coverage: detectorResults.map(({ tool, label, result }) => ({
      tool,
      label,
      ok: result?.success !== false,
      skipped: Boolean(result?.skipped),
      scope: dataOf(result)?.scope ?? result?.scope ?? null,
      coverage: dataOf(result)?.coverage ?? result?.coverage ?? null,
      error: result?.error ?? null
    }))
  };
}
