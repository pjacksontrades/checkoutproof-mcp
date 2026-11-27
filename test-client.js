#!/usr/bin/env node
// Minimal stdio test client: initialize -> tools/list -> tools/call
// Exercises check_address_format against published test vectors (EIP-55,
// BIP-173, BIP-350, base58check) and verify_page_addresses on synthetic pages.
const { spawn } = require("child_process");
const path = require("path");

const child = spawn("node", [path.join(__dirname, "server.js")], { stdio: ["pipe", "pipe", "inherit"] });
let buf = "";
const pending = new Map();
child.stdout.on("data", (d) => {
  buf += d.toString();
  let i;
  while ((i = buf.indexOf("\n")) >= 0) {
    const line = buf.slice(0, i); buf = buf.slice(i + 1);
    if (!line.trim()) continue;
    const msg = JSON.parse(line);
    if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
  }
});
function send(obj) { child.stdin.write(JSON.stringify(obj) + "\n"); }
function request(obj) { return new Promise((res) => { pending.set(obj.id, res); send(obj); }); }
let nextId = 1;
async function call(name, args) {
  const r = await request({ jsonrpc: "2.0", id: nextId++, method: "tools/call", params: { name, arguments: args } });
  return JSON.parse(r.result.content[0].text.split("\n---\n")[0]);
}
let failures = 0;
function expect(label, cond) { console.log((cond ? "PASS" : "FAIL") + ": " + label); if (!cond) failures++; }

(async () => {
  const init = await request({ jsonrpc: "2.0", id: nextId++, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "checkoutproof-test-client", version: "0.1.0" } } });
  console.log("INIT OK:", JSON.stringify(init.result.serverInfo));
  send({ jsonrpc: "2.0", method: "notifications/initialized" });
  const list = await request({ jsonrpc: "2.0", id: nextId++, method: "tools/list", params: {} });
  console.log("TOOLS:", list.result.tools.map((t) => t.name).join(", "));
  expect("two tools listed", list.result.tools.length === 2);

  // EIP-55 published vectors
  let r = await call("check_address_format", { address: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" });
  expect("EIP-55 vector 1 valid", r.chain === "evm" && r.valid === true);
  r = await call("check_address_format", { address: "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359" });
  expect("EIP-55 vector 2 valid", r.valid === true);
  r = await call("check_address_format", { address: "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed" });
  expect("EVM all-lowercase valid (no checksum)", r.valid === true);
  r = await call("check_address_format", { address: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAee" }); // last char changed
  expect("EVM corrupted checksum invalid", r.valid === false);
  r = await call("check_address_format", { address: "0xE4BC17f7F9537dd5933Bf33Ed52802D89130fE9c" });
  expect("operator Base address valid EIP-55", r.valid === true);

  // Solana
  r = await call("check_address_format", { address: "86NDNiASrCjyNU3BbyZErqYEE3i4zWrgfvr6zXtVy2Xf" });
  expect("operator Solana address valid", r.chain === "solana" && r.valid === true);
  r = await call("check_address_format", { address: "86NDNiASrCjyNU3BbyZErqYEE3i4zWrgfvr6zXtVy2Xg" }); // last char changed
  expect("Solana near-miss not 32 bytes or still decodes", typeof r.valid === "boolean");

  // Bitcoin: BIP-173 segwit, BIP-350 taproot, legacy base58check
  r = await call("check_address_format", { address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" });
  expect("BIP-173 segwit valid", r.chain === "bitcoin" && r.valid === true);
  r = await call("check_address_format", { address: "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0" });
  expect("BIP-350 taproot valid", r.valid === true && r.type === "Taproot");
  r = await call("check_address_format", { address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5" }); // checksum char changed
  expect("bech32 corrupted invalid", r.valid === false);
  r = await call("check_address_format", { address: "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2" });
  expect("legacy base58check valid", r.valid === true);

  // verify_page_addresses on synthetic pages
  const CANON = { evm: ["0xE4BC17f7F9537dd5933Bf33Ed52802D89130fE9c"], solana: ["86NDNiASrCjyNU3BbyZErqYEE3i4zWrgfvr6zXtVy2Xf"], bitcoin: ["bc1p0htlk2s5s29prajq7js7l9glr23mt5y636c2dah43tutq55dcuhsjg2kkl"] };
  const goodPage = `<html><body><p>Base USDC: 0xE4BC17f7F9537dd5933Bf33Ed52802D89130fE9c</p><p>Solana USDC: 86NDNiASrCjyNU3BbyZErqYEE3i4zWrgfvr6zXtVy2Xf</p><p>BTC: bc1p0htlk2s5s29prajq7js7l9glr23mt5y636c2dah43tutq55dcuhsjg2kkl</p><script>var x='0x1111111111111111111111111111111111111111';</script><!-- old 0x2222222222222222222222222222222222222222 --></body></html>`;
  r = await call("verify_page_addresses", { html: goodPage, canonical: CANON });
  expect("canonical page VERIFIED (script/comment addresses ignored)", r.verdict === "VERIFIED" && r.addresses.length === 3);
  const badPage = goodPage.replace("0xE4BC17f7F9537dd5933Bf33Ed52802D89130fE9c", "0x1111111111111111111111111111111111111111");
  r = await call("verify_page_addresses", { html: badPage, canonical: CANON });
  expect("wrong EVM address FLAGGED as MISMATCH", r.verdict === "FLAGGED" && r.problems.some((p) => p.startsWith("MISMATCH:evm")));
  const noBtc = `<html><body><p>Base USDC: 0xE4BC17f7F9537dd5933Bf33Ed52802D89130fE9c</p><p>Solana USDC: 86NDNiASrCjyNU3BbyZErqYEE3i4zWrgfvr6zXtVy2Xf</p></body></html>`;
  r = await call("verify_page_addresses", { html: noBtc, canonical: CANON });
  expect("missing BTC chain FLAGGED", r.verdict === "FLAGGED" && r.problems.some((p) => p.startsWith("MISSING_CHAIN:bitcoin")));

  // Live fetch test (LaneProof llms.txt prints both payment addresses;
  // the scoreboard HTML itself prints none — verified by hand 2026-11-27)
  try {
    r = await call("verify_page_addresses", { url: "https://magic-research.codeberg.page/laneproof/llms.txt", canonical: { evm: CANON.evm, solana: CANON.solana } });
    console.log("LIVE FETCH verdict:", r.verdict, "| addresses found:", (r.addresses || []).map((a) => a.chain + ":" + a.status).join(", "));
    expect("live LaneProof page: printed addresses MATCH canonical set", r.verdict === "VERIFIED" && (r.addresses || []).filter((a) => a.status === "MATCH").length >= 2 && !(r.addresses || []).some((a) => a.status.startsWith("MISMATCH")));
  } catch (e) {
    console.log("LIVE FETCH skipped/failed (network):", e.message);
  }

  child.stdin.end();
  console.log(failures === 0 ? "ALL TESTS PASSED" : `${failures} TEST(S) FAILED`);
  process.exit(failures === 0 ? 0 : 1);
})().catch((e) => { console.error(e); process.exit(1); });
