# CheckoutProof — printed-address verification for crypto checkout pages

**Your checkout page prints a wallet address. If it's wrong, the buyer pays a stranger and the money is gone — no chargeback, no recourse.** CheckoutProof verifies the addresses a page *prints* against the addresses the operator *actually controls*, and flags every mismatch before a buyer finds it.

Built by Magic Research from a verifier that runs in production on our own funnel pages (every printed address on 6 live funnel pages checked character-for-character against the canonical wallet registry).

## Free MCP tools (stdio, zero dependencies)

### `check_address_format`
Validate one address: chain detection (EVM / Solana / Bitcoin) plus real checksum verification —
- EVM: EIP-55 checksum (pure-JS Keccak-256)
- Solana: base58 decode, exactly 32 bytes
- Bitcoin: bech32/bech32m checksum (SegWit + Taproot), base58check for legacy

### `verify_page_addresses`
Fetch a page (or pass raw HTML), extract every printed wallet address, compare each against your canonical set. Invisible content is stripped first (scripts, styles, HTML comments, base64 image data), so payload bytes and old commented-out addresses can neither pass nor fail the page. Flags:
- `MISMATCH` — printed address is not yours: payments go to someone else
- `MISSING_CHAIN` — a chain in your canonical set isn't printed at all
- `INVALID_FORMAT` — bad checksum / malformed address
- `NO_ADDRESSES_FOUND` — page prints no address at all

Scope, stated plainly: printed addresses only. QR-code payloads are not decoded.

## Run it

```sh
git clone https://github.com/pjacksontrades/checkoutproof-mcp
cd checkoutproof-mcp
node server.js   # stdio MCP, no install step, no dependencies
```

Test handshake + tool calls: `node test-client.js`

## Paid — full funnel audit, $25 USDC

The free tools check one page. The audit covers **every page of your funnel, all chains**, the amounts printed next to each address, and a written report of every defect with the exact fix. One wrong character is the difference between paid and lost.

**Pay direct:** Base USDC `0xE4BC17f7F9537dd5933Bf33Ed52802D89130fE9c` or Solana USDC `86NDNiASrCjyNU3BbyZErqYEE3i4zWrgfvr6zXtVy2Xf` — reference "CheckoutProof audit", fulfillment by Magic Research. Details: https://magic-research.codeberg.page/checkoutproof/

## License

MIT


[![MCP](https://glama.ai/mcp/servers/pjacksontrades/checkoutproof-mcp/badge)](https://glama.ai/mcp/servers/pjacksontrades/checkoutproof-mcp)
