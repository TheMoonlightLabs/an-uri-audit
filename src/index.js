const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

function parseRfc3986(input) {
  const re = /^(?:([^:/?#]+):)?(?:\/\/([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/;
  const m = re.exec(input);
  if (!m) return null;
  const authority = m[2] ?? null;
  let userinfo = null;
  let host = null;
  let port = null;
  if (authority !== null) {
    const atIdx = authority.lastIndexOf('@');
    const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
    if (atIdx >= 0) userinfo = authority.slice(0, atIdx);
    if (hostPort.startsWith('[')) {
      const closeIdx = hostPort.indexOf(']');
      if (closeIdx >= 0) {
        host = hostPort.slice(0, closeIdx + 1);
        if (hostPort[closeIdx + 1] === ':') port = hostPort.slice(closeIdx + 2);
      } else {
        host = hostPort;
      }
    } else {
      const colonIdx = hostPort.lastIndexOf(':');
      if (colonIdx >= 0) {
        host = hostPort.slice(0, colonIdx);
        port = hostPort.slice(colonIdx + 1);
      } else {
        host = hostPort;
      }
    }
  }
  return {
    scheme: m[1] ?? null,
    authority,
    userinfo,
    host,
    port,
    path: m[3] ?? '',
    query: m[4] ?? null,
    fragment: m[5] ?? null
  };
}

function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function detectObfuscatedIp(rawHost) {
  if (!rawHost) return false;
  const h = rawHost.toLowerCase();
  if (/^0x[0-9a-f]+$/.test(h)) return true;
  if (/^\d{8,10}$/.test(h)) return true;
  if (/^0[0-7]+(\.0?[0-7]+){0,3}$/.test(h)) return true;
  if (h.includes('::ffff:') || h === '[::1]' || h === '[::]' || h.startsWith('[fc') || h.startsWith('[fd') || h.startsWith('[fe80:')) return true;
  return false;
}

async function sha256Hex(text) {
  const buf = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function inspectUri(rawInput, allowlistRaw = '') {
  const input = String(rawInput || '').trim();
  if (!input) {
    return { error: 'Please provide a URI to inspect.' };
  }
  if (input.length > 4096) {
    return { error: 'URI exceeds maximum length of 4096 characters.' };
  }

  const findings = [];
  const addFinding = (severity, code, title, detail) => {
    findings.push({ severity, code, title, detail });
  };

  if (/[\r\n\t\x00-\x1f\x7f]/.test(input)) {
    addFinding('CRITICAL', 'CTRL_CHAR', 'Control / CRLF characters detected', 'Raw URI contains ASCII control characters or line breaks that can enable header injection or parser desync.');
  }

  if (input.includes('\\')) {
    addFinding('HIGH', 'BACKSLASH_DESYNC', 'Backslash in URI authority or path', 'RFC 3986 treats backslashes as path/data characters while WHATWG normalizes them to forward slashes, causing host-confusion bypasses.');
  }

  const rfc = parseRfc3986(input);
  let whatwg = null;
  let whatwgError = null;
  try {
    const u = new URL(input);
    whatwg = {
      href: u.href,
      origin: u.origin,
      protocol: u.protocol.replace(/:$/, ''),
      username: u.username || null,
      password: u.password ? '[REDACTED]' : null,
      hostname: u.hostname,
      port: u.port || null,
      pathname: u.pathname,
      search: u.search || null,
      hash: u.hash || null
    };
  } catch (err) {
    whatwgError = err.message || 'Invalid URL under WHATWG standard';
    addFinding('MEDIUM', 'WHATWG_INVALID', 'Invalid under WHATWG URL parser', whatwgError);
  }

  const scheme = (whatwg?.protocol || rfc?.scheme || '').toLowerCase();
  if (scheme && !['http', 'https'].includes(scheme)) {
    const sev = ['javascript', 'data', 'vbscript', 'file', 'gopher', 'dict'].includes(scheme) ? 'CRITICAL' : 'MEDIUM';
    addFinding(sev, 'NON_HTTP_SCHEME', `Non-HTTP(S) scheme: ${scheme}`, 'Unexpected URI schemes can trigger XSS, local file reads, or protocol smuggling.');
  }

  if (rfc && whatwg) {
    const rfcHost = (rfc.host || '').toLowerCase().replace(/^\[|\]$/g, '');
    const wHost = (whatwg.hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
    if (rfcHost && wHost && rfcHost !== wHost) {
      addFinding('CRITICAL', 'HOST_DIFFERENTIAL', 'RFC 3986 vs WHATWG host mismatch', `RFC 3986 host "${rfcHost}" differs from WHATWG hostname "${wHost}". Classic SSRF / open-redirect bypass vector.`);
    }
  }

  if ((rfc && rfc.userinfo) || (whatwg && (whatwg.username || whatwg.password))) {
    addFinding('HIGH', 'USERINFO_PRESENT', 'Embedded userinfo (@) in authority', 'Userinfo in URLs is deprecated by RFC 9110 and frequently abused to spoof trusted domains (e.g. https://trusted.com@evil.com).');
  }

  const effectiveHost = (whatwg?.hostname || rfc?.host || '').toLowerCase();
  if (effectiveHost) {
    if (effectiveHost === 'localhost' || effectiveHost.endsWith('.localhost') || effectiveHost.endsWith('.internal') || effectiveHost === 'metadata.google.internal') {
      addFinding('CRITICAL', 'INTERNAL_HOST', 'Internal / loopback hostname', `Host "${effectiveHost}" targets local or cloud-metadata infrastructure.`);
    }
    if (isPrivateIpv4(effectiveHost) || detectObfuscatedIp(effectiveHost) || detectObfuscatedIp(rfc?.host || '')) {
      addFinding('CRITICAL', 'PRIVATE_OR_OBFUSCATED_IP', 'Private or obfuscated IP address', `Host "${effectiveHost}" resolves to a private, loopback, link-local, or obfuscated IP range.`);
    }
    if (effectiveHost.includes('xn--') || /[^\x00-\x7f]/.test(rfc?.host || '')) {
      addFinding('MEDIUM', 'IDN_PUNYCODE', 'Internationalized domain (IDN / Punycode)', 'Host contains non-ASCII or punycode labels; verify against homograph spoofing.');
    }
  }

  const rawPath = rfc?.path || '';
  if (/(^|\/)\.\.(\/|$)/.test(rawPath) || /%2e%2e/i.test(rawPath)) {
    addFinding('HIGH', 'DOT_SEGMENT_TRAVERSAL', 'Path traversal dot-segments detected', 'Path contains ".." or encoded "%2e%2e" segments that may bypass reverse-proxy ACLs.');
  }
  if (/%25[0-9a-f]{2}/i.test(input)) {
    addFinding('MEDIUM', 'DOUBLE_ENCODING', 'Double percent-encoding detected', 'Sequence like %25XX can cause validation and backend decoding to disagree.');
  }

  const queryParams = [];
  const keyCounts = Object.create(null);
  const rawQuery = rfc?.query ?? (whatwg?.search ? whatwg.search.slice(1) : null);
  if (rawQuery !== null && rawQuery.length > 0) {
    for (const pair of rawQuery.split('&')) {
      const eqIdx = pair.indexOf('=');
      const rawK = eqIdx >= 0 ? pair.slice(0, eqIdx) : pair;
      const rawV = eqIdx >= 0 ? pair.slice(eqIdx + 1) : '';
      let k = rawK;
      let v = rawV;
      try { k = decodeURIComponent(rawK.replace(/\+/g, ' ')); } catch {}
      try { v = decodeURIComponent(rawV.replace(/\+/g, ' ')); } catch {}
      keyCounts[k] = (keyCounts[k] || 0) + 1;
      queryParams.push({ key: k, value: v });
    }
    const dupes = Object.keys(keyCounts).filter((k) => keyCounts[k] > 1);
    if (dupes.length > 0) {
      addFinding('MEDIUM', 'HPP_DUPLICATE_KEYS', 'HTTP Parameter Pollution (duplicate query keys)', `Duplicate keys found: ${dupes.join(', ')}. Different frameworks pick first, last, or array values.`);
    }
  }

  const allowlist = allowlistRaw
    .split(/[\s,]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  let allowlistResult = null;
  if (allowlist.length > 0) {
    const matched = allowlist.some((rule) => {
      if (rule.startsWith('*.')) {
        const suffix = rule.slice(1);
        return effectiveHost.endsWith(suffix) && effectiveHost.length > suffix.length;
      }
      return effectiveHost === rule;
    });
    allowlistResult = { allowed: matched, rules: allowlist, checkedHost: effectiveHost || null };
    if (!matched) {
      addFinding('HIGH', 'ALLOWLIST_MISS', 'Host not in allowlist', `Effective host "${effectiveHost || '(none)'}" did not match allowlist: ${allowlist.join(', ')}.`);
    }
  }

  const weights = { CRITICAL: 35, HIGH: 22, MEDIUM: 12, INFO: 0 };
  const riskScore = Math.min(100, findings.reduce((sum, f) => sum + (weights[f.severity] || 0), 0));
  const verdict = riskScore >= 50 ? 'BLOCK' : riskScore >= 20 ? 'REVIEW' : 'PASS';
  const canonical = whatwg ? whatwg.href : input;
  const sha256 = await sha256Hex(canonical);

  return {
    input,
    canonical,
    sha256,
    riskScore,
    verdict,
    findings,
    rfc3986: rfc,
    whatwg,
    whatwgError,
    queryParams,
    allowlist: allowlistResult
  };
}

const HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>URI Audit — RFC 3986 &amp; WHATWG Parser-Differential Inspector</title>
<style>
:root {
  --bg: #0b0f17;
  --panel: #131a26;
  --panel-2: #1a2333;
  --border: #263248;
  --text: #e6edf7;
  --muted: #93a4bd;
  --accent: #38bdf8;
  --accent-2: #0284c7;
  --pass: #22c55e;
  --review: #f59e0b;
  --block: #ef4444;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
}
@media (prefers-color-scheme: light) {
  :root {
    --bg: #f4f7fb;
    --panel: #ffffff;
    --panel-2: #eef2f8;
    --border: #d5dfec;
    --text: #0f172a;
    --muted: #475569;
    --accent: #0284c7;
    --accent-2: #0369a1;
  }
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; max-width: 100%; overflow-x: hidden; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.5; }
.wrap { width: 100%; max-width: 980px; margin: 0 auto; padding: 20px 16px 48px; }
header { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 8px; margin-bottom: 18px; border-bottom: 1px solid var(--border); padding-bottom: 14px; }
h1 { margin: 0; font-size: 1.45rem; letter-spacing: -0.02em; }
.badge { font-family: var(--mono); font-size: 0.75rem; color: var(--accent); background: var(--panel-2); border: 1px solid var(--border); padding: 3px 8px; border-radius: 999px; }
.subtitle { margin: 4px 0 0; color: var(--muted); font-size: 0.92rem; width: 100%; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin-bottom: 16px; }
label { display: block; font-size: 0.82rem; font-weight: 600; color: var(--muted); margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.04em; }
input[type="text"], textarea {
  width: 100%; max-width: 100%; background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
  border-radius: 8px; padding: 10px 12px; font-family: var(--mono); font-size: 0.9rem; outline: none;
}
input[type="text"]:focus, textarea:focus { border-color: var(--accent); }
.row { display: grid; grid-template-columns: 1fr; gap: 12px; margin-top: 12px; }
@media (min-width: 680px) { .row-2 { grid-template-columns: 1fr 1fr; } }
.actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
button {
  cursor: pointer; border: 1px solid var(--border); background: var(--panel-2); color: var(--text);
  padding: 8px 14px; border-radius: 8px; font-size: 0.85rem; font-weight: 600;
}
button.primary { background: var(--accent); color: #04121f; border-color: var(--accent); }
button.primary:hover { background: var(--accent-2); color: #fff; }
button.chip { font-family: var(--mono); font-size: 0.76rem; padding: 6px 10px; }
.summary { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }
.verdict { font-family: var(--mono); font-weight: 800; font-size: 1.05rem; padding: 4px 12px; border-radius: 8px; }
.v-PASS { background: rgba(34,197,94,0.16); color: var(--pass); border: 1px solid var(--pass); }
.v-REVIEW { background: rgba(245,158,11,0.16); color: var(--review); border: 1px solid var(--review); }
.v-BLOCK { background: rgba(239,68,68,0.16); color: var(--block); border: 1px solid var(--block); }
.finding { border-left: 3px solid var(--border); background: var(--panel-2); padding: 10px 12px; border-radius: 0 8px 8px 0; margin-top: 8px; }
.f-CRITICAL { border-left-color: var(--block); }
.f-HIGH { border-left-color: #f97316; }
.f-MEDIUM { border-left-color: var(--review); }
.f-title { font-weight: 700; font-size: 0.9rem; }
.f-meta { font-family: var(--mono); font-size: 0.75rem; color: var(--muted); }
.kv { width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 0.82rem; table-layout: fixed; }
.kv th, .kv td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); vertical-align: top; word-break: break-word; overflow-wrap: anywhere; }
.kv th { width: 34%; color: var(--muted); font-weight: 600; }
.mono-box { font-family: var(--mono); font-size: 0.8rem; background: var(--panel-2); padding: 10px; border-radius: 8px; word-break: break-all; overflow-wrap: anywhere; margin-top: 6px; }
.hidden { display: none; }
.err { color: var(--block); font-weight: 600; margin-top: 10px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>URI Audit</h1>
    <span class="badge">RFC 3986 vs WHATWG</span>
    <p class="subtitle">Detect parser differentials, SSRF private-IP bypasses, open-redirect tricks, and HTTP parameter pollution at the edge.</p>
  </header>

  <section class="card">
    <label for="uriInput">Target URI / Redirect URL</label>
    <input id="uriInput" type="text" value="https://trusted.example.com\\@169.254.169.254/latest/meta-data/?next=/app&amp;next=https://evil.test" spellcheck="false" autocomplete="off">
    <div class="row">
      <div>
        <label for="allowInput">Optional Host Allowlist (comma or space separated, supports *.domain.com)</label>
        <input id="allowInput" type="text" placeholder="trusted.example.com, *.internal.dev" spellcheck="false" autocomplete="off">
      </div>
    </div>
    <div class="actions">
      <button id="inspectBtn" class="primary" type="button">Inspect URI</button>
      <button class="chip" type="button" data-sample="https://trusted.example.com\\@169.254.169.254/latest/meta-data/?next=/app&amp;next=https://evil.test">Backslash + SSRF</button>
      <button class="chip" type="button" data-sample="http://0x7f000001:8080/admin/..%2fsecret">Hex Loopback</button>
      <button class="chip" type="button" data-sample="https://api.github.com/repos/denoland/deno?per_page=10#releases">Clean HTTPS</button>
      <button class="chip" type="button" data-sample="javascript://trusted.com/%0aalert(1)">Scheme Smuggle</button>
    </div>
    <div id="errBox" class="err hidden"></div>
  </section>

  <section id="results" class="hidden">
    <div class="card">
      <div class="summary">
        <div>
          <div class="f-meta">SECURITY VERDICT &amp; RISK SCORE</div>
          <div id="scoreText" style="font-size:1.25rem;font-weight:700;margin-top:2px;"></div>
        </div>
        <div id="verdictBadge" class="verdict"></div>
      </div>
      <div style="margin-top:12px;">
        <div class="f-meta">CANONICAL URI &amp; SHA-256</div>
        <div id="canonicalBox" class="mono-box"></div>
      </div>
      <div id="findingsList" style="margin-top:12px;"></div>
    </div>

    <div class="row row-2">
      <div class="card">
        <label>RFC 3986 Decomposition</label>
        <table class="kv" id="rfcTable"></table>
      </div>
      <div class="card">
        <label>WHATWG URL Decomposition</label>
        <table class="kv" id="whatwgTable"></table>
      </div>
    </div>

    <div class="card">
      <label>Query Parameters</label>
      <table class="kv" id="queryTable"></table>
    </div>
  </section>
</div>
<script>
(function () {
  const uriInput = document.getElementById('uriInput');
  const allowInput = document.getElementById('allowInput');
  const inspectBtn = document.getElementById('inspectBtn');
  const errBox = document.getElementById('errBox');
  const results = document.getElementById('results');
  const scoreText = document.getElementById('scoreText');
  const verdictBadge = document.getElementById('verdictBadge');
  const canonicalBox = document.getElementById('canonicalBox');
  const findingsList = document.getElementById('findingsList');
  const rfcTable = document.getElementById('rfcTable');
  const whatwgTable = document.getElementById('whatwgTable');
  const queryTable = document.getElementById('queryTable');

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function renderKv(table, obj) {
    if (!obj) {
      table.innerHTML = '<tr><td colspan="2" style="color:var(--muted)">Unavailable</td></tr>';
      return;
    }
    table.innerHTML = Object.entries(obj).map(([k, v]) =>
      '<tr><th>' + esc(k) + '</th><td>' + esc(v === null ? 'null' : v) + '</td></tr>'
    ).join('');
  }

  async function runInspect() {
    errBox.classList.add('hidden');
    inspectBtn.disabled = true;
    inspectBtn.textContent = 'Inspecting...';
    try {
      const res = await fetch('/api/inspect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ uri: uriInput.value, allowlist: allowInput.value })
      });
      const data = await res.json();
      if (!res.ok || data.error) {
        errBox.textContent = data.error || ('Request failed: ' + res.status);
        errBox.classList.remove('hidden');
        results.classList.add('hidden');
        return;
      }
      results.classList.remove('hidden');
      scoreText.textContent = 'Risk Score: ' + data.riskScore + ' / 100';
      verdictBadge.textContent = data.verdict;
      verdictBadge.className = 'verdict v-' + data.verdict;
      canonicalBox.innerHTML = esc(data.canonical) + '<br><span style="color:var(--muted)">sha256: ' + esc(data.sha256) + '</span>';

      if (data.findings.length === 0) {
        findingsList.innerHTML = '<div class="finding" style="border-left-color:var(--pass)"><div class="f-title">No security anomalies detected</div><div class="f-meta">RFC 3986 and WHATWG parsers agree on authority and host.</div></div>';
      } else {
        findingsList.innerHTML = data.findings.map((f) =>
          '<div class="finding f-' + esc(f.severity) + '">' +
          '<div class="f-title">[' + esc(f.severity) + '] ' + esc(f.title) + '</div>' +
          '<div class="f-meta">' + esc(f.code) + ' — ' + esc(f.detail) + '</div>' +
          '</div>'
        ).join('');
      }

      renderKv(rfcTable, data.rfc3986);
      renderKv(whatwgTable, data.whatwg || { error: data.whatwgError });
      if (data.queryParams.length === 0) {
        queryTable.innerHTML = '<tr><td colspan="2" style="color:var(--muted)">No query parameters</td></tr>';
      } else {
        queryTable.innerHTML = data.queryParams.map((p) =>
          '<tr><th>' + esc(p.key) + '</th><td>' + esc(p.value) + '</td></tr>'
        ).join('');
      }
    } catch (e) {
      errBox.textContent = 'Network error: ' + (e.message || e);
      errBox.classList.remove('hidden');
    } finally {
      inspectBtn.disabled = false;
      inspectBtn.textContent = 'Inspect URI';
    }
  }

  inspectBtn.addEventListener('click', runInspect);
  uriInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') runInspect(); });
  document.querySelectorAll('[data-sample]').forEach((btn) => {
    btn.addEventListener('click', () => {
      uriInput.value = btn.getAttribute('data-sample');
      runInspect();
    });
  });
  runInspect();
})();
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true }, 200);
    }
    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(HTML, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...SECURITY_HEADERS
        }
      });
    }
    if (request.method === 'POST' && url.pathname === '/api/inspect') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid JSON body.' }, 400);
      }
      const result = await inspectUri(body?.uri, body?.allowlist || '');
      return jsonResponse(result, result.error ? 400 : 200);
    }
    return jsonResponse({ error: 'Not Found' }, 404);
  }
};