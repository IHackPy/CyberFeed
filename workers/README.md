# CyberFeed Shodan Count Proxy (Cloudflare Worker)

Deploy this tiny Cloudflare Worker (free tier: 100,000 requests/day) to enable **live Organization, Port, Country, and Product exposure lookups** directly inside the CyberFeed dashboard without exposing your `SHODAN_API_KEY`.

## Why It Is Safe & Credit-Free
- Calls **only** `https://api.shodan.io/shodan/host/count`, which consumes **0 Shodan query credits** (preserving your Membership credits).
- Returns **aggregate totals and facet summaries only** (`org`, `port`, `country`, `product`) — never raw host banners or individual target IPs.
- Caches responses at the Cloudflare edge for **1 hour**.

## 3-Minute Setup

### Option A: Cloudflare Dashboard (No CLI Needed)
1. Log in to [Cloudflare Dashboard](https://dash.cloudflare.com/) → **Workers & Pages** → **Create** → **Create Worker**.
2. Name it `cyberfeed-shodan-proxy`, click **Deploy**, then **Edit code**.
3. Paste the contents of [`shodan-count-worker.js`](shodan-count-worker.js) and click **Deploy**.
4. Go to **Settings → Variables and Secrets**:
   - Add Secret: `SHODAN_API_KEY` = your Shodan API key.
   - Add Variable: `ALLOWED_ORIGIN` = `https://ihackpy.github.io` (or `*` for local testing).
5. Copy your Worker URL (e.g. `https://cyberfeed-shodan-proxy.<your-subdomain>.workers.dev`).

### Option B: Wrangler CLI
```powershell
cd workers
npx wrangler secret put SHODAN_API_KEY
npx wrangler deploy
```

## Connect to CyberFeed
1. Either paste your Worker URL into **Exposure Lookup → Proxy Settings** inside the CyberFeed UI, **or** set `DEFAULT_SHODAN_WORKER_URL` in `js/app.js` and push to `main` so all visitors use it automatically.
2. Also add `SHODAN_API_KEY` to your GitHub repo (**Settings → Secrets and variables → Actions**) so the daily Brain Map update enriches vendors and pre-indexes common exposed ports automatically.
