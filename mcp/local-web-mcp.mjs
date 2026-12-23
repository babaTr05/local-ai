#!/usr/bin/env node
// Local zero-dependency MCP server (stdio JSON-RPC 2.0):
// Tools: web_fetch, web_search (official public APIs), llama_status

import readline from 'node:readline';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const UA = 'LocalWebMCP/1.0 (https://github.com/ggml-org/llama.cpp)';

const TOOLS = [
  {
    name: 'web_fetch',
    description:
      'Fetch a public HTTP/HTTPS web page or API endpoint and return clean readable text (HTML stripped). Use this to read documentation, articles, JSON APIs, or web pages.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Full http:// or https:// URL to fetch.' },
        max_chars: {
          type: 'integer',
          description: 'Maximum characters to return (default 15000, max 50000).',
        },
      },
      required: ['url'],
    },
  },
  {
    name: 'web_search',
    description:
      'Search public web knowledge using official zero-key APIs (DuckDuckGo Instant Answer, Wikipedia, GitHub repos, StackOverflow). Returns titles, URLs, and snippets that can be opened with web_fetch.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Search query.' },
        max_results: {
          type: 'integer',
          description: 'Maximum results per source (default 5, max 10).',
        },
      },
      required: ['query'],
    },
  },
  {
    name: 'llama_status',
    description:
      'Inspect the local llama-server (http://127.0.0.1:8080): active model, context / KV cache fullness, prompt and generation speed (tok/s), and RTX 5070 VRAM usage.',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
];

function decodeHtmlEntities(str) {
  return str
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

function htmlToText(html) {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeHtmlEntities(titleMatch[1]).replace(/\s+/g, ' ').trim() : '';
  let text = html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<svg[\s\S]*?<\/svg>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<\/(p|div|li|tr|h[1-6]|section|article|br|pre|blockquote)>/gi, '\n')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<[^>]+>/g, ' ');
  text = decodeHtmlEntities(text)
    .replace(/[ \t]+/g, ' ')
    .replace(/\n[ \t]+/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  return { title, text };
}

async function fetchWithTimeout(url, timeoutMs = 15000, extraHeaders = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, {
      redirect: 'follow',
      signal: ctrl.signal,
      headers: { 'User-Agent': UA, ...extraHeaders },
    });
  } finally {
    clearTimeout(timer);
  }
}

async function handleWebFetch(args) {
  const rawUrl = String(args?.url || '').trim();
  if (!/^https?:\/\//i.test(rawUrl)) {
    throw new Error('URL must start with http:// or https://');
  }
  const maxChars = Math.max(500, Math.min(50000, Number(args?.max_chars) || 15000));
  const res = await fetchWithTimeout(rawUrl, 15000);
  const ctype = res.headers.get('content-type') || '';
  const body = await res.text();

  let out = `URL: ${res.url}\nHTTP: ${res.status} ${res.statusText}\nContent-Type: ${ctype}\n`;
  if (/html/i.test(ctype)) {
    const { title, text } = htmlToText(body);
    if (title) out += `Title: ${title}\n`;
    out += `\n${text.slice(0, maxChars)}`;
    if (text.length > maxChars) out += `\n\n[... truncated at ${maxChars} of ${text.length} chars]`;
  } else {
    out += `\n${body.slice(0, maxChars)}`;
    if (body.length > maxChars) out += `\n\n[... truncated at ${maxChars} of ${body.length} chars]`;
  }
  return out;
}

async function handleWebSearch(args) {
  const query = String(args?.query || '').trim();
  if (!query) throw new Error('query is required');
  const limit = Math.max(1, Math.min(10, Number(args?.max_results) || 5));
  const q = encodeURIComponent(query);

  const [ddgRes, wikiEnRes, ghRes] = await Promise.allSettled([
    fetchWithTimeout(`https://api.duckduckgo.com/?q=${q}&format=json&no_html=1&skip_disambig=1`, 8000).then((r) =>
      r.ok ? r.json() : null
    ),
    fetchWithTimeout(
      `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${q}&format=json&srlimit=${limit}`,
      8000
    ).then((r) => (r.ok ? r.json() : null)),
    fetchWithTimeout(`https://api.github.com/search/repositories?q=${q}&per_page=${Math.min(limit, 5)}`, 8000, {
      Accept: 'application/vnd.github+json',
    }).then((r) => (r.ok ? r.json() : null)),
  ]);

  const sections = [];

  if (ddgRes.status === 'fulfilled' && ddgRes.value) {
    const d = ddgRes.value;
    const ddgLines = [];
    if (d.AbstractText) {
      ddgLines.push(`- **${d.Heading || query}**: ${d.AbstractText} (${d.AbstractURL || ''})`);
    }
    if (Array.isArray(d.RelatedTopics)) {
      for (const item of d.RelatedTopics.slice(0, limit)) {
        if (item.Text && item.FirstURL) ddgLines.push(`- ${item.Text} (${item.FirstURL})`);
      }
    }
    if (ddgLines.length) sections.push('### DuckDuckGo Instant Answer\n' + ddgLines.join('\n'));
  }

  if (wikiEnRes.status === 'fulfilled' && wikiEnRes.value?.query?.search?.length) {
    const lines = wikiEnRes.value.query.search.slice(0, limit).map((item) => {
      const snippet = decodeHtmlEntities(String(item.snippet || '').replace(/<[^>]+>/g, ''));
      const url = `https://en.wikipedia.org/wiki/${encodeURIComponent(item.title.replace(/ /g, '_'))}`;
      return `- **${item.title}** — ${snippet}\n  URL: ${url}`;
    });
    sections.push('### Wikipedia\n' + lines.join('\n'));
  }

  if (ghRes.status === 'fulfilled' && Array.isArray(ghRes.value?.items) && ghRes.value.items.length) {
    const lines = ghRes.value.items.slice(0, Math.min(limit, 5)).map((repo) => {
      return `- **${repo.full_name}** (${repo.stargazers_count} stars) — ${repo.description || 'No description'}\n  URL: ${repo.html_url}`;
    });
    sections.push('### GitHub Repositories\n' + lines.join('\n'));
  }

  if (!sections.length) {
    return `No results returned from public APIs for "${query}". You can also pass a specific documentation URL directly to web_fetch.`;
  }
  return `Search results for: "${query}"\n\n` + sections.join('\n\n');
}

async function handleLlamaStatus() {
  const lines = [];
  try {
    const hRes = await fetchWithTimeout('http://127.0.0.1:8080/health', 2000);
    const h = await hRes.json();
    lines.push(`Server Health: ${h.status || hRes.status}`);
  } catch {
    return 'Local llama-server (http://127.0.0.1:8080) is currently OFFLINE.';
  }

  let nCtx = 131072;
  try {
    const mRes = await fetchWithTimeout('http://127.0.0.1:8080/v1/models', 2000);
    const mj = await mRes.json();
    const first = mj?.data?.[0];
    if (first?.id) lines.push(`Active Model: ${first.id.split(/[\\/]/).pop()}`);
    if (first?.meta?.n_ctx) nCtx = Number(first.meta.n_ctx);
  } catch {}

  let slotTokens = 0;
  let cachedTokens = 0;
  let activeSlots = 0;
  try {
    const sRes = await fetchWithTimeout('http://127.0.0.1:8080/slots', 2000);
    if (sRes.ok) {
      const slots = await sRes.json();
      if (Array.isArray(slots)) {
        for (const sl of slots) {
          if (sl.n_ctx) nCtx = Number(sl.n_ctx);
          if (sl.is_processing) activeSlots++;
          const pt = Number(sl.n_prompt_tokens) || 0;
          const pc = Number(sl.n_prompt_tokens_cache) || 0;
          const dec = Number(sl.next_token?.[0]?.n_decoded) || 0;
          if (pt + dec > slotTokens) slotTokens = pt + dec;
          if (pc > cachedTokens) cachedTokens = pc;
        }
      }
    }
  } catch {}

  try {
    const metRes = await fetchWithTimeout('http://127.0.0.1:8080/metrics', 2000);
    if (metRes.ok) {
      const text = await metRes.text();
      const getM = (name) => {
        const m = text.match(new RegExp('^' + name + '(?:\\{[^}]*\\})?\\s+([0-9.eE+-]+)', 'm'));
        return m ? Number(m[1]) : null;
      };
      const nMax = getM('llamacpp:n_tokens_max') || 0;
      const dispTok = slotTokens > 0 ? slotTokens : nMax;
      const pct = nCtx > 0 ? ((dispTok / nCtx) * 100).toFixed(1) : '0.0';
      const label = slotTokens > 0 ? 'live' : 'session peak / idle';
      lines.push(`Context / KV Cache: ${dispTok} / ${nCtx} tokens (${pct}%, ${label}; active slots: ${activeSlots})`);
      if (cachedTokens > 0) lines.push(`Active KV Cache Hit: ${cachedTokens} tokens`);

      const eLive = getM('llamacpp:predicted_tokens_seconds');
      const eTot = getM('llamacpp:tokens_predicted_total');
      const eSec = getM('llamacpp:tokens_predicted_seconds_total');
      const pTot = getM('llamacpp:prompt_tokens_total');
      const pSec = getM('llamacpp:prompt_seconds_total');
      if (pTot && pSec && pSec > 0) lines.push(`Prompt Eval Speed (session avg): ${(pTot / pSec).toFixed(2)} tok/s`);
      if (eLive && eLive > 0) lines.push(`Generation Speed (live): ${eLive.toFixed(2)} tok/s`);
      if (eTot && eSec && eSec > 0) lines.push(`Generation Speed (session avg): ${(eTot / eSec).toFixed(2)} tok/s (${eTot} tokens)`);
    }
  } catch {}

  try {
    const { stdout } = await execFileAsync(
      'nvidia-smi',
      ['--query-gpu=name,memory.used,memory.total,utilization.gpu,temperature.gpu', '--format=csv,noheader'],
      { timeout: 3000 }
    );
    if (stdout.trim()) lines.push(`GPU: ${stdout.trim()}`);
  } catch {}

  return lines.join('\n');
}

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

async function handleMessage(msg) {
  if (!msg || typeof msg !== 'object') return;
  const { id, method, params } = msg;

  // Notifications have no id
  if (id === undefined || id === null) return;

  try {
    if (method === 'initialize') {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: params?.protocolVersion || '2024-11-05',
          capabilities: { tools: {} },
          serverInfo: { name: 'local-web', version: '1.0.0' },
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
      if (name === 'web_fetch') text = await handleWebFetch(args);
      else if (name === 'web_search') text = await handleWebSearch(args);
      else if (name === 'llama_status') text = await handleLlamaStatus();
      else throw new Error(`Unknown tool: ${name}`);

      send({
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text }] },
      });
    } else {
      send({
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      });
    }
  } catch (err) {
    if (method === 'tools/call') {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: `Error: ${err?.message || String(err)}` }],
        },
      });
    } else {
      send({
        jsonrpc: '2.0',
        id,
        error: { code: -32000, message: err?.message || String(err) },
      });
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
