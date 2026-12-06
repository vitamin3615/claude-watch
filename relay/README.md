# Claude Watch Zero-Knowledge Cloudflare Relay (`$0` Free Plan, No Credit Card)

Replaces Tailscale completely using **Cloudflare Workers + SQLite Durable Objects (WebSocket Hibernation API)**.

## Security Properties
- **Zero-Knowledge:** Cloudflare terminates outer TLS, while every application message (voice PTT, Claude replies, approval cards, signed decisions) is wrapped in **app-layer per-connection X25519 + HKDF-SHA256 + AES-256-GCM E2EE** signed by your Watch's hardware TEE ECDSA P-256 key and your Host's ECDSA P-256 key.
- **Stateless Edge Anti-Probe Gate:** Every WebSocket upgrade carries a time-bucketed HMAC-SHA256 token in `Sec-WebSocket-Protocol` verified in `fetch()` *before* any Durable Object lookup. Random scanners get an instant `404` with 0 DO wake-ups.
- **Free Tier Headroom:** With Watch-native `TextToSpeech` (text-only downlink) and 60 ms packed Opus PTT uplink, 10 minutes/day of active speaking is ~10,000 incoming frames/day (≤10% of the 100k Free cap even at 1:1; ~0.5% at Cloudflare's 20:1 WebSocket Hibernation ratio).

## 2-Minute Deploy (`$0`, No Credit Card)
```bash
cd relay
# 1. Optional but recommended: change `name` in wrangler.toml to a random unguessable string
npm install
npx wrangler login

# 2. Generate a random 32-byte gate secret & room ID and save them on your Host PC
python3 ../host/scripts/setup_relay.py --init

# 3. Upload the printed RELAY_GATE_SECRET to Cloudflare Workers Secrets
npx wrangler secret put RELAY_GATE_SECRET

# 4. Deploy to your free *.workers.dev subdomain
npx wrangler deploy
```
Then pass `--relay-url wss://<your-worker>.workers.dev/r/<room_id>` (or save it via `setup_relay.py --relay-url ...`) to the host daemon and pair your Watch!
