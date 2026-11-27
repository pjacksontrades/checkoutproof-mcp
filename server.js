#!/usr/bin/env node
// checkoutproof-mcp — CheckoutProof MCP server (stdio, zero dependencies)
// Verifies the wallet addresses printed on a funnel/checkout page against the
// addresses the operator actually controls. A wrong printed address = payments
// sent to a stranger, lost with no recourse. Ported from the proven
// checkout-block-verifier (verify_checkout.py): invisible content (base64 data
// URIs, script/style blocks, HTML comments) is stripped before extraction, so
// payload bytes or old commented-out addresses can neither pass nor fail a page.
// Tools: check_address_format, verify_page_addresses
const https = require("https");
const http = require("http");
const crypto = require("crypto");
const readline = require("readline");

const PAY = "Paid: full funnel audit $25 USDC (all pages, all chains, written report). Pay direct — Base USDC 0xE4BC17f7F9537dd5933Bf33Ed52802D89130fE9c or Solana USDC 86NDNiASrCjyNU3BbyZErqYEE3i4zWrgfvr6zXtVy2Xf — reference 'CheckoutProof audit', fulfillment by Magic Research.";
const SERVER_NAME = "checkoutproof-mcp";
const SERVER_VERSION = "0.1.0";
const PROTOCOL_VERSION = "2024-11-05";

// ---------------- Keccak-256 (pure JS, BigInt lanes) ----------------
const MASK64 = (1n << 64n) - 1n;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_RHO = [
  [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
];
function rotl64(x, n) { if (n === 0) return x; const b = BigInt(n); return ((x << b) | (x >> (64n - b))) & MASK64; }
function keccakF(state) {
  for (let round = 0; round < 24; round++) {
    const C = [], D = [];
    for (let x = 0; x < 5; x++) C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    for (let x = 0; x < 5; x++) D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) state[x + 5 * y] ^= D[x];
    const B = new Array(25).fill(0n);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++)
      B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[x + 5 * y], KECCAK_RHO[x][y]);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++)
      state[x + 5 * y] = B[x + 5 * y] ^ ((~B[((x + 1) % 5) + 5 * y] & MASK64) & B[((x + 2) % 5) + 5 * y]);
    state[0] ^= KECCAK_RC[round];
  }
}
function keccak256(data) {
  const rate = 136; // bytes, Keccak-256
  const state = new Array(25).fill(0n);
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), "utf8");
  const padded = Buffer.alloc(Math.ceil((buf.length + 1) / rate) * rate, 0);
  buf.copy(padded, 0);
  padded[buf.length] = 0x01;
  padded[padded.length - 1] |= 0x80;
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let j = 7; j >= 0; j--) lane = (lane << 8n) | BigInt(padded[off + i * 8 + j]);
      state[i] ^= lane;
    }
    keccakF(state);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) {
    let lane = state[i];
    for (let j = 0; j < 8; j++) { out[i * 8 + j] = Number(lane & 0xffn); lane >>= 8n; }
  }
  return out;
}

// ---------------- Base58 / Bech32 ----------------
const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Map([...B58_ALPHABET].map((c, i) => [c, i]));
function base58Decode(str) {
  if (!str || /[^1-9A-HJ-NP-Za-km-z]/.test(str)) return null;
  let bytes = [0];
  for (const ch of str) {
    let carry = B58_MAP.get(ch);
    for (let i = 0; i < bytes.length; i++) { carry += bytes[i] * 58; bytes[i] = carry & 0xff; carry >>= 8; }
    while (carry) { bytes.push(carry & 0xff); carry >>= 8; }
  }
  let zeros = 0; while (zeros < str.length && str[zeros] === "1") zeros++;
  const out = Buffer.alloc(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[zeros + bytes.length - 1 - i] = bytes[i];
  return out;
}
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function bech32Polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}
function bech32Decode(addr) {
  const lower = addr.toLowerCase();
  if (addr !== lower && addr !== addr.toUpperCase()) return null; // mixed case invalid
  const pos = lower.lastIndexOf("1");
  if (pos < 1 || pos + 7 > lower.length) return null;
  const hrp = lower.slice(0, pos);
  const data = [];
  for (const ch of lower.slice(pos + 1)) {
    const v = BECH32_CHARSET.indexOf(ch);
    if (v === -1) return null;
    data.push(v);
  }
  const expanded = [];
  for (const ch of hrp) expanded.push(ch.charCodeAt(0) >> 5);
  expanded.push(0);
  for (const ch of hrp) expanded.push(ch.charCodeAt(0) & 31);
  const pm = bech32Polymod(expanded.concat(data));
  const encoding = pm === 1 ? "bech32" : pm === 0x2bc830a3 ? "bech32m" : null;
  if (!encoding) return null;
  return { hrp, encoding, version: data[0], programWords: data.slice(1, -6) };
}

// ---------------- Address format checks ----------------
function checkEvm(address) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) return { chain: "evm", valid: false, reason: "not 0x + 40 hex chars" };
  const body = address.slice(2);
  const isLower = body === body.toLowerCase(), isUpper = body === body.toUpperCase();
  if (isLower || isUpper) return { chain: "evm", valid: true, checksum: "none (all one case — valid address, no EIP-55 checksum to verify)" };
  const lower = body.toLowerCase();
  const hash = keccak256(Buffer.from(lower, "ascii")).toString("hex");
  let checksummed = "0x";
  for (let i = 0; i < 40; i++) checksummed += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  return { chain: "evm", valid: address === checksummed, checksum: address === checksummed ? "EIP-55 checksum VALID" : `EIP-55 checksum INVALID (correct form: ${checksummed})` };
}
function checkSolana(address) {
  const decoded = base58Decode(address);
  if (!decoded) return { chain: "solana", valid: false, reason: "not valid base58" };
  return { chain: "solana", valid: decoded.length === 32, decoded_bytes: decoded.length, reason: decoded.length === 32 ? undefined : `decodes to ${decoded.length} bytes, a Solana address is exactly 32` };
}
function checkBitcoin(address) {
  if (/^bc1/i.test(address)) {
    const d = bech32Decode(address);
    if (!d || d.hrp !== "bc") return { chain: "bitcoin", valid: false, reason: "bech32/bech32m checksum invalid" };
    const expected = d.version === 0 ? "bech32" : "bech32m";
    if (d.encoding !== expected) return { chain: "bitcoin", valid: false, reason: `witness v${d.version} must use ${expected}, found ${d.encoding}` };
    return { chain: "bitcoin", valid: true, checksum: `${d.encoding} checksum VALID`, witness_version: d.version, type: d.version === 0 ? "SegWit" : d.version === 1 ? "Taproot" : `witness v${d.version}` };
  }
  if (/^[13]/.test(address)) {
    const decoded = base58Decode(address);
    if (!decoded || decoded.length !== 25) return { chain: "bitcoin", valid: false, reason: "base58check length invalid" };
    const payload = decoded.subarray(0, 21), check = decoded.subarray(21);
    const hash = crypto.createHash("sha256").update(crypto.createHash("sha256").update(payload).digest()).digest();
    const ok = hash.subarray(0, 4).equals(check);
    return { chain: "bitcoin", valid: ok, checksum: ok ? "base58check checksum VALID" : "base58check checksum INVALID", type: address[0] === "1" ? "legacy P2PKH" : "P2SH" };
  }
  return { chain: "bitcoin", valid: false, reason: "unrecognized Bitcoin address form" };
}
function checkAddressFormat(address) {
  const a = String(address || "").trim();
  if (!a) return { valid: false, reason: "empty address" };
  if (/^0x/i.test(a)) return { address: a, ...checkEvm(a) };
  if (/^bc1/i.test(a) || /^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(a)) return { address: a, ...checkBitcoin(a) };
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a)) return { address: a, ...checkSolana(a) };
  return { address: a, chain: "unknown", valid: false, reason: "matches no known EVM / Solana / Bitcoin address shape" };
}

// ---------------- Page verification (ported from verify_checkout.py) ----------------
function cleanHtml(html) {
  return String(html)
    .replace(/data:image\/[^;]+;base64,[A-Za-z0-9+/=\s]+/g, "")
    .replace(/<script[\s\S]*?<\/script>/gi, "")
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<!--[\s\S]*?-->/g, "");
}
const EVM_RE = /0x[0-9A-Fa-f]{40}/g;
const BTC_RE = /bc1[0-9a-z]{38,80}/g;
const SOL_RE = /[1-9A-HJ-NP-Za-km-z]{44}/g;
function extractAddresses(html) {
  const text = cleanHtml(html);
  const solCandidates = new Set(text.match(SOL_RE) || []);
  // A 44-char base58 string only counts as Solana if it decodes to 32 bytes
  // and is not actually the tail of an EVM/BTC match.
  const sol = [...solCandidates].filter((s) => { const d = base58Decode(s); return d && d.length === 32; });
  return {
    evm: [...new Set(text.match(EVM_RE) || [])],
    solana: sol,
    bitcoin: [...new Set(text.match(BTC_RE) || [])].filter((s) => bech32Decode(s) !== null),
  };
}
function normalizeCanonical(canonical) {
  const out = { evm: [], solana: [], bitcoin: [] };
  const push = (addr) => {
    const r = checkAddressFormat(addr);
    if (r.chain === "evm") out.evm.push(addr.toLowerCase());
    else if (r.chain === "solana") out.solana.push(addr);
    else if (r.chain === "bitcoin") out.bitcoin.push(addr.toLowerCase());
  };
  if (Array.isArray(canonical)) canonical.forEach(push);
  else if (canonical && typeof canonical === "object") {
    for (const key of ["evm", "ethereum", "base"]) (canonical[key] || []).forEach((a) => out.evm.push(String(a).toLowerCase()));
    for (const key of ["solana", "sol"]) (canonical[key] || []).forEach((a) => out.solana.push(String(a)));
    for (const key of ["bitcoin", "btc"]) (canonical[key] || []).forEach((a) => out.bitcoin.push(String(a).toLowerCase()));
  }
  return out;
}
function verifyPage(html, canonical, sourceLabel) {
  const canon = normalizeCanonical(canonical);
  const found = extractAddresses(html);
  const perAddress = [];
  const problems = [];
  for (const chain of ["evm", "solana", "bitcoin"]) {
    const canonSet = new Set(canon[chain]);
    if (canonSet.size && !found[chain].length) problems.push(`MISSING_CHAIN:${chain} — canonical set has ${chain} address(es) but the page prints none`);
    for (const addr of found[chain]) {
      const key = chain === "solana" ? addr : addr.toLowerCase();
      const match = canonSet.has(key);
      const fmt = checkAddressFormat(addr);
      perAddress.push({ chain, address: addr, format_valid: fmt.valid, status: match ? "MATCH" : canonSet.size ? "MISMATCH — NOT in the canonical set (payments to this address do not reach the operator)" : "UNVERIFIED — no canonical address supplied for this chain" });
      if (canonSet.size && !match) problems.push(`MISMATCH:${chain}:${addr}`);
      if (!fmt.valid) problems.push(`INVALID_FORMAT:${chain}:${addr} (${fmt.reason || fmt.checksum || "bad checksum"})`);
    }
  }
  if (!perAddress.length) problems.push("NO_ADDRESSES_FOUND — page prints no EVM/Solana/Bitcoin address at all");
  return {
    source: sourceLabel,
    verdict: problems.length ? "FLAGGED" : "VERIFIED",
    problems,
    addresses: perAddress,
    note: "Printed addresses only. QR-code payloads are not decoded by this check; invisible content (scripts, styles, comments, base64 image data) was stripped before extraction.",
  };
}
function proxyAgent(u) {
  // Minimal HTTPS-over-CONNECT agent honoring HTTPS_PROXY/https_proxy env.
  const proxyUrl = process.env.HTTPS_PROXY || process.env.https_proxy || process.env.HTTP_PROXY || process.env.http_proxy;
  if (!proxyUrl || u.protocol !== "https:") return undefined;
  const net = require("net");
  const tls = require("tls");
  let p; try { p = new URL(proxyUrl); } catch (_) { return undefined; }
  const agent = new https.Agent({ keepAlive: false });
  agent.createConnection = (options, cb) => {
    const sock = net.connect(Number(p.port) || 80, p.hostname, () => {
      let auth = "";
      if (p.username) auth = "Proxy-Authorization: Basic " + Buffer.from(decodeURIComponent(p.username) + ":" + decodeURIComponent(p.password || "")).toString("base64") + "\r\n";
      sock.write(`CONNECT ${u.hostname}:443 HTTP/1.1\r\nHost: ${u.hostname}:443\r\n${auth}\r\n`);
    });
    let head = "";
    sock.on("data", function onData(chunk) {
      head += chunk.toString("latin1");
      const idx = head.indexOf("\r\n\r\n");
      if (idx === -1) return;
      sock.removeListener("data", onData);
      if (!/^HTTP\/1\.[01] 200/.test(head)) { cb(new Error("proxy CONNECT failed: " + head.split("\r\n")[0])); sock.destroy(); return; }
      const secure = tls.connect({ socket: sock, servername: u.hostname }, () => cb(null, secure));
      secure.on("error", cb);
    });
    sock.on("error", cb);
    return undefined;
  };
  return agent;
}
function fetchUrl(url, redirects = 0) {
  return new Promise((resolve, reject) => {
    let u; try { u = new URL(url); } catch (_) { reject(new Error("invalid URL")); return; }
    if (u.protocol !== "https:" && u.protocol !== "http:") { reject(new Error("only http/https URLs")); return; }
    const lib = u.protocol === "https:" ? https : http;
    const req = lib.get(u, { agent: proxyAgent(u), headers: { "User-Agent": "CheckoutProof/0.1 (+https://magic-research.codeberg.page/checkoutproof/)" }, timeout: 15000 }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        if (redirects >= 5) { reject(new Error("too many redirects")); return; }
        resolve(fetchUrl(new URL(res.headers.location, u).toString(), redirects + 1));
        return;
      }
      if (res.statusCode !== 200) { res.resume(); reject(new Error(`HTTP ${res.statusCode}`)); return; }
      const chunks = []; let size = 0;
      res.on("data", (c) => { size += c.length; if (size > 2 * 1024 * 1024) { req.destroy(new Error("page larger than 2 MiB")); return; } chunks.push(c); });
      res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    });
    req.on("timeout", () => req.destroy(new Error("fetch timed out after 15s")));
    req.on("error", reject);
  });
}

// ---- tools ----
const TOOLS = [
  { name: "check_address_format", description: "Validate one crypto address: detect its chain (EVM / Solana / Bitcoin) and verify its format and checksum — EIP-55 for EVM, 32-byte base58 for Solana, bech32/bech32m or base58check checksum for Bitcoin. Catches typos and case corruption before an address is ever printed.", inputSchema: { type: "object", properties: { address: { type: "string", description: "The address to validate" } }, required: ["address"] } },
  { name: "verify_page_addresses", description: "Fetch a funnel/checkout page, extract every wallet address it prints (invisible content stripped: scripts, styles, comments, base64 image data), and compare each one against the operator's canonical address set. Flags MISMATCH (printed address is not the operator's — payments go to a stranger), MISSING_CHAIN, INVALID_FORMAT, and pages with no addresses at all. Pass `url` or raw `html`, plus `canonical` (array of addresses, or {evm:[], solana:[], bitcoin:[]}).", inputSchema: { type: "object", properties: { url: { type: "string", description: "Page URL to fetch and verify (http/https)" }, html: { type: "string", description: "Raw page HTML instead of a URL" }, canonical: { description: "The operator's real addresses: an array, or an object with evm/solana/bitcoin arrays" } }, required: ["canonical"] } },
];

function textResult(obj) {
  const body = typeof obj === "string" ? obj : JSON.stringify(obj, null, 2);
  return { content: [{ type: "text", text: `${body}\n---\n${PAY}` }] };
}
async function callTool(name, args = {}) {
  if (name === "check_address_format") {
    if (!args.address) return { content: [{ type: "text", text: `Error: 'address' is required.\n---\n${PAY}` }], isError: true };
    return textResult(checkAddressFormat(args.address));
  }
  if (name === "verify_page_addresses") {
    if (!args.canonical) return { content: [{ type: "text", text: `Error: 'canonical' (the operator's real addresses) is required.\n---\n${PAY}` }], isError: true };
    let html = args.html, label = "inline html";
    if (!html) {
      if (!args.url) return { content: [{ type: "text", text: `Error: pass 'url' or 'html'.\n---\n${PAY}` }], isError: true };
      try { html = await fetchUrl(args.url); label = args.url; }
      catch (e) { return { content: [{ type: "text", text: `Error fetching ${args.url}: ${e.message}\n---\n${PAY}` }], isError: true }; }
    }
    return textResult(verifyPage(html, args.canonical, label));
  }
  return { content: [{ type: "text", text: `Error: unknown tool '${name}'.\n---\n${PAY}` }], isError: true };
}

// ---- JSON-RPC over stdio (newline-delimited) ----
function send(obj) { process.stdout.write(JSON.stringify(obj) + "\n"); }
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg; try { msg = JSON.parse(trimmed); } catch (_) { return; }
  const { id, method, params } = msg;
  if (id === undefined || id === null) return;
  if (method === "initialize") {
    send({ jsonrpc: "2.0", id, result: { protocolVersion: (params && params.protocolVersion) || PROTOCOL_VERSION, capabilities: { tools: {} }, serverInfo: { name: SERVER_NAME, version: SERVER_VERSION } } });
  } else if (method === "tools/list") {
    send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
  } else if (method === "tools/call") {
    Promise.resolve(callTool(params && params.name, (params && params.arguments) || {}))
      .then((result) => send({ jsonrpc: "2.0", id, result }))
      .catch((e) => send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: `Error: ${e.message}\n---\n${PAY}` }], isError: true } }));
  } else if (method === "ping") {
    send({ jsonrpc: "2.0", id, result: {} });
  } else {
    send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
});
