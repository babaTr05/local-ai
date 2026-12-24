#!/usr/bin/env node
// Local MCP server for defensive IDS dataset engineering + official MITRE ATT&CK lookup + PCAP analysis
// Zero external dependencies; reads local STIX index at %LLAMA_CPP_DIR%\data\mitre\attack-index.json

import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LLAMA_DIR = process.env.LLAMA_CPP_DIR || 'C:\\llama-cpp';
const INDEX_PATH = process.env.MITRE_INDEX_PATH || path.join(LLAMA_DIR, 'data', 'mitre', 'attack-index.json');
const HELPER_PY = path.join(__dirname, 'ids_dataset_helper.py');

function resolvePython() {
  if (process.env.PYTHON_EXE && fs.existsSync(process.env.PYTHON_EXE)) return process.env.PYTHON_EXE;
  const localApp = process.env.LOCALAPPDATA || '';
  for (const ver of ['Python313', 'Python312', 'Python311', 'Python310']) {
    const cand = path.join(localApp, 'Programs', 'Python', ver, 'python.exe');
    if (fs.existsSync(cand)) return cand;
  }
  return 'python';
}
const PYTHON_EXE = resolvePython();

let mitreCache = null;
function getMitre() {
  if (!mitreCache) {
    mitreCache = JSON.parse(fs.readFileSync(INDEX_PATH, 'utf8'));
  }
  return mitreCache;
}

const TOOLS = [
  {
    name: 'mitre_list_tactics',
    description:
      'List all official MITRE ATT&CK Enterprise tactics (ID, name, shortname, summary) from the local STIX knowledge base.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'mitre_search_techniques',
    description:
      'Search official MITRE ATT&CK Enterprise techniques and sub-techniques by keyword, tactic, IDS data source (e.g. "Network Traffic Flow", "Command", "Process"), or platform.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Optional keyword to match in ID, name, or description.' },
        tactic: { type: 'string', description: 'Optional tactic ID (e.g. TA0007) or shortname (e.g. discovery, credential-access).' },
        data_source: { type: 'string', description: 'Optional data source filter (e.g. "Network Traffic Flow", "Process", "Logon Session", "File").' },
        platform: { type: 'string', description: 'Optional platform filter (e.g. "Windows", "Linux", "Network Devices").' },
        limit: { type: 'integer', description: 'Max results to return (default 15, max 50).' },
      },
    },
  },
  {
    name: 'mitre_get_technique',
    description:
      'Get full official MITRE ATT&CK details (tactics, platforms, data sources, detection guidance, description, URL) for an exact technique ID like T1046 or T1110.001.',
    inputSchema: {
      type: 'object',
      properties: {
        technique_id: { type: 'string', description: 'Exact MITRE ATT&CK ID (e.g. T1046, T1110.001).' },
      },
      required: ['technique_id'],
    },
  },
  {
    name: 'pcap_inspect',
    description:
      'Inspect a .pcap / .pcapng file or a directory of PCAP files: returns packet counts, time span, protocol distribution, VLANs, top IPs/ports, TCP flags, packet length stats, and sample packets.',
    inputSchema: {
      type: 'object',
      properties: {
        file_path: { type: 'string', description: 'Absolute path to a .pcap/.pcapng file or directory containing PCAP files.' },
        max_packets: { type: 'integer', description: 'Maximum packets to scan (default 200000).' },
      },
      required: ['file_path'],
    },
  },
  {
    name: 'pcap_to_flows',
    description:
      'Extract bidirectional NIDS flow features (duration, fwd/bwd pkts & bytes, rates, packet length stats, IAT stats, TCP flags, VLAN) from a .pcap/.pcapng file or directory into a .parquet, .csv, or .jsonl dataset.',
    inputSchema: {
      type: 'object',
      properties: {
        input_path: { type: 'string', description: 'Absolute path to a .pcap/.pcapng file or directory of PCAP files.' },
        output_path: { type: 'string', description: 'Absolute output file path ending in .parquet, .csv, or .jsonl.' },
        idle_timeout_sec: { type: 'number', description: 'Flow idle timeout in seconds (default 60).' },
        default_label: { type: 'string', description: 'Default label value for extracted flows (default "benign").' },
      },
      required: ['input_path', 'output_path'],
    },
  },
  {
    name: 'dataset_inspect',
    description:
      'Inspect a local IDS dataset (.csv, .parquet, .jsonl, .json, or .pcap/.pcapng file/dir): returns schema, dtypes, null counts, numeric min/p50/p95/max/mean/std, top categorical values, duplicate count, and sample rows (or PCAP summary).',
    inputSchema: {
      type: 'object',
      properties: {
        file_path: { type: 'string', description: 'Absolute path to the dataset file or PCAP directory.' },
        sample_rows: { type: 'integer', description: 'Number of sample rows to include (default 5, max 20).' },
      },
      required: ['file_path'],
    },
  },
  {
    name: 'dataset_validate_labels',
    description:
      'Validate a generated/labeled IDS dataset (.csv, .parquet, .jsonl, .json): checks class balance, NaN/Inf/duplicates, official MITRE ATT&CK ID validity, and schema match against the benign reference dataset.',
    inputSchema: {
      type: 'object',
      properties: {
        file_path: { type: 'string', description: 'Absolute path to the labeled dataset to validate.' },
        label_col: { type: 'string', description: 'Label column name (default "label").' },
        mitre_col: { type: 'string', description: 'MITRE technique ID column name (default "mitre_technique_id").' },
        reference_benign_path: { type: 'string', description: 'Optional path to original benign dataset for schema comparison.' },
      },
      required: ['file_path'],
    },
  },
  {
    name: 'dataset_audit_leakage',
    description:
      'Audit a labeled IDS dataset for synthetic shortcut-learning leakage and flow/telemetry invariant violations: flags single features with ROC-AUC >= threshold (default 0.97), categorical IP/port/VLAN leakage, non-discovery (dst_ip, dst_port) unseen service-pair leakage, self-traffic (src_ip==dst_ip), VLAN-to-host mismatch, IAT-duration physics violations (iat_mean_ms vs duration/(pkts-1) and iat_max_ms > duration), split-prevalence inversion, split temporal window leakage, behavioral-only RandomForest Test ROC-AUC outside realistic band (>= 0.995 shortcut OR < 0.65 indistinguishable verbatim copies), constant attack-only feature artifacts, negative durations/counts, min>max errors, and train/test row overlap.',
    inputSchema: {
      type: 'object',
      properties: {
        file_path: { type: 'string', description: 'Absolute path to the labeled dataset to audit.' },
        label_col: { type: 'string', description: 'Label column name (default "label").' },
        auc_threshold: { type: 'number', description: 'Single-feature ROC-AUC flag threshold (default 0.97).' },
      },
      required: ['file_path'],
    },
  },
];

function runPythonHelper(payload) {
  return new Promise((resolve, reject) => {
    const child = spawn(PYTHON_EXE, [HELPER_PY], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, MITRE_INDEX_PATH: INDEX_PATH },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d.toString()));
    child.stderr.on('data', (d) => (stderr += d.toString()));
    child.on('error', reject);
    child.on('close', (code) => {
      if (code !== 0) return reject(new Error(stderr.trim() || `Python helper exited with code ${code}`));
      resolve(stdout.trim());
    });
    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();
  });
}

function handleListTactics() {
  const m = getMitre();
  const lines = [`MITRE ATT&CK Enterprise v${m.version} — ${m.tactics.length} Tactics:\n`];
  for (const t of m.tactics) {
    lines.push(`- **${t.id}** (${t.shortname}): ${t.name}`);
  }
  return lines.join('\n');
}

function handleSearchTechniques(args) {
  const m = getMitre();
  const q = String(args?.query || '').trim().toLowerCase();
  const tactic = String(args?.tactic || '').trim().toLowerCase();
  const ds = String(args?.data_source || '').trim().toLowerCase();
  const plat = String(args?.platform || '').trim().toLowerCase();
  const limit = Math.max(1, Math.min(50, Number(args?.limit) || 15));

  const matches = m.techniques.filter((t) => {
    if (q) {
      const hay = `${t.id} ${t.name} ${t.description}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (tactic) {
      const inShort = t.tactics.some((x) => x.toLowerCase().includes(tactic));
      const inId = (t.tactic_ids || []).some((x) => x.toLowerCase() === tactic);
      if (!inShort && !inId) return false;
    }
    if (ds) {
      if (!t.data_sources.some((x) => x.toLowerCase().includes(ds))) return false;
    }
    if (plat) {
      if (!t.platforms.some((x) => x.toLowerCase().includes(plat))) return false;
    }
    return true;
  });

  if (!matches.length) return 'No matching MITRE ATT&CK techniques found for the given filters.';
  const out = [`Found ${matches.length} techniques (showing ${Math.min(limit, matches.length)}):\n`];
  for (const t of matches.slice(0, limit)) {
    const tacs = t.tactics.join(', ');
    const dss = t.data_sources.slice(0, 4).join('; ');
    out.push(`- **${t.id} — ${t.name}** | Tactics: ${tacs}${dss ? ` | Data Sources: ${dss}` : ''}`);
  }
  return out.join('\n');
}

function handleGetTechnique(args) {
  const id = String(args?.technique_id || '').trim().toUpperCase();
  const m = getMitre();
  const t = m.techniques.find((x) => x.id.toUpperCase() === id);
  if (!t) return `Technique ID "${id}" not found in MITRE ATT&CK Enterprise v${m.version}.`;
  return [
    `## ${t.id}: ${t.name}`,
    `- **Tactics:** ${t.tactics.join(', ')} (${(t.tactic_ids || []).join(', ')})`,
    `- **Platforms:** ${t.platforms.join(', ') || 'N/A'}`,
    `- **Data Sources (IDS/Telemetry):** ${t.data_sources.join('; ') || 'N/A'}`,
    `- **URL:** ${t.url}`,
    `\n### Description\n${t.description}`,
    t.detection ? `\n### Detection Guidance\n${t.detection}` : '',
  ]
    .filter(Boolean)
    .join('\n');
}

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

async function handleMessage(msg) {
  if (!msg || typeof msg !== 'object') return;
  const { id, method, params } = msg;
  if (id === undefined || id === null) return;

  try {
    if (method === 'initialize') {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: params?.protocolVersion || '2024-11-05',
          capabilities: { tools: {} },
          serverInfo: { name: 'mitre-ids', version: '1.1.0' },
        },
      });
    } else if (method === 'ping') {
      send({ jsonrpc: '2.0', id, result: {} });
    } else if (method === 'tools/list') {
      send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    } else if (method === 'tools/call') {
      const name = params?.name;
      const args = params?.arguments || {};
      let text;
      if (name === 'mitre_list_tactics') text = handleListTactics();
      else if (name === 'mitre_search_techniques') text = handleSearchTechniques(args);
      else if (name === 'mitre_get_technique') text = handleGetTechnique(args);
      else if (name === 'pcap_inspect') {
        text = await runPythonHelper({ action: 'pcap_inspect', file_path: args.file_path, max_packets: args.max_packets || 200000 });
      } else if (name === 'pcap_to_flows') {
        text = await runPythonHelper({
          action: 'pcap_to_flows',
          input_path: args.input_path,
          output_path: args.output_path,
          idle_timeout_sec: args.idle_timeout_sec ?? 60.0,
          default_label: args.default_label || 'benign',
        });
      } else if (name === 'dataset_inspect') {
        text = await runPythonHelper({ action: 'inspect', file_path: args.file_path, sample_rows: args.sample_rows || 5 });
      } else if (name === 'dataset_validate_labels') {
        text = await runPythonHelper({
          action: 'validate',
          file_path: args.file_path,
          label_col: args.label_col || 'label',
          mitre_col: args.mitre_col || 'mitre_technique_id',
          reference_benign_path: args.reference_benign_path || '',
        });
      } else if (name === 'dataset_audit_leakage') {
        text = await runPythonHelper({
          action: 'audit',
          file_path: args.file_path,
          label_col: args.label_col || 'label',
          auc_threshold: args.auc_threshold ?? 0.97,
        });
      } else {
        throw new Error(`Unknown tool: ${name}`);
      }
      send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }] } });
    } else {
      send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
    }
  } catch (err) {
    if (method === 'tools/call') {
      send({
        jsonrpc: '2.0',
        id,
        result: { isError: true, content: [{ type: 'text', text: `Error: ${err?.message || String(err)}` }] },
      });
    } else {
      send({ jsonrpc: '2.0', id, error: { code: -32000, message: err?.message || String(err) } });
    }
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    handleMessage(JSON.parse(trimmed));
  } catch (err) {
    process.stderr.write(`Parse error: ${err.message}\n`);
  }
});
