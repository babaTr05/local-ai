#!/usr/bin/env node
// Claude Code statusLine: shows active model, context fill bar, and live llama-server tok/s

async function readStdin() {
  if (process.stdin.isTTY) return '';
  let data = '';
  for await (const chunk of process.stdin) data += chunk;
  return data.replace(/^\uFEFF/, '').trim();
}

function makeBar(pct, width = 10) {
  const clamped = Math.max(0, Math.min(100, Math.round(pct)));
  const filled = Math.round((clamped / 100) * width);
  return '[' + '#'.repeat(filled) + '-'.repeat(width - filled) + ']';
}

function fmtK(n) {
  if (!Number.isFinite(n) || n <= 0) return '0';
  return n >= 1000 ? (n / 1000).toFixed(1) + 'k' : String(Math.round(n));
}

async function fetchWithTimeout(url, ms = 600) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function fetchLlamaStats() {
  try {
    const res = await fetchWithTimeout('http://127.0.0.1:8080/metrics', 600);
    if (res.ok) {
      const text = await res.text();
      const getMetric = (name) => {
        const m = text.match(new RegExp('^' + name + '(?:\\{[^}]*\\})?\\s+([0-9.eE+-]+)', 'm'));
        return m ? Number(m[1]) : null;
      };
      return {
        online: true,
        evalTps: getMetric('llamacpp:predicted_tokens_seconds'),
        kvRatio: getMetric('llamacpp:kv_cache_usage_ratio'),
        kvTokens: getMetric('llamacpp:kv_cache_tokens'),
      };
    }
    const h = await fetchWithTimeout('http://127.0.0.1:8080/health', 600);
    if (h.ok) return { online: true, evalTps: null, kvRatio: null, kvTokens: null };
    return null;
  } catch {
    return null;
  }
}

async function main() {
  const [raw, stats] = await Promise.all([readStdin(), fetchLlamaStats()]);
  let input = {};
  try {
    if (raw) input = JSON.parse(raw);
  } catch {}

  const model = input?.model?.display_name || input?.model?.id || 'Local Qwen';
  const cw = input?.context_window || {};
  const ctxSize = Number(cw.context_window_size) || 131072;

  let pct = typeof cw.used_percentage === 'number' ? cw.used_percentage : null;
  let usedTokens = null;
  if (cw.current_usage) {
    const u = cw.current_usage;
    usedTokens =
      (Number(u.input_tokens) || 0) +
      (Number(u.cache_creation_input_tokens) || 0) +
      (Number(u.cache_read_input_tokens) || 0);
    if (pct === null && ctxSize > 0) pct = (usedTokens / ctxSize) * 100;
  }
  if (pct === null && stats && stats.kvRatio !== null) {
    pct = stats.kvRatio * 100;
    usedTokens = stats.kvTokens;
  }

  const parts = [model];
  if (pct !== null) {
    const tokPart = usedTokens !== null ? ` (${fmtK(usedTokens)}/${fmtK(ctxSize)})` : '';
    parts.push(`Ctx ${makeBar(pct)} ${Math.round(pct)}%${tokPart}`);
  } else {
    parts.push(`Ctx ${fmtK(ctxSize)}`);
  }

  if (stats?.online) {
    if (stats.evalTps && stats.evalTps > 0) {
      parts.push(`${stats.evalTps.toFixed(1)} t/s`);
    } else {
      parts.push('Server OK');
    }
  } else {
    parts.push('Server OFF');
  }

  process.stdout.write(parts.join(' | '));
}

main().catch(() => process.stdout.write('Local Qwen'));
