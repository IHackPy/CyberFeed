/**
 * CyberFeed Shodan Count Proxy (Cloudflare Worker)
 *
 * Exposes ONLY Shodan's /shodan/host/count endpoint (0 query credits consumed)
 * so the static CyberFeed GitHub Pages dashboard can run live Organization,
 * Port, Country, and Product aggregate lookups without exposing SHODAN_API_KEY.
 *
 * Secrets required (set via `wrangler secret put SHODAN_API_KEY` or Cloudflare Dashboard):
 *   - SHODAN_API_KEY
 * Optional vars (wrangler.toml):
 *   - ALLOWED_ORIGIN (default "*" or "https://ihackpy.github.io")
 */

const DEFAULT_FACETS = 'org:8,port:8,country:8,product:8';
const CACHE_TTL_SECONDS = 3600;
const MAX_QUERY_LEN = 220;

// Restrict advanced/paid-only filters that require higher Shodan API tiers or leak host lists.
const BLOCKED_FILTERS = /\b(vuln|tag|has_screenshot|has_ipv6|scan):/i;

function buildCorsHeaders(origin, allowedOrigin) {
  let allow = '*';
  if (allowedOrigin && allowedOrigin !== '*') {
    const allowedList = allowedOrigin.split(',').map((s) => s.trim()).filter(Boolean);
    if (origin && (allowedList.includes(origin) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin))) {
      allow = origin;
    } else {
      allow = allowedList[0] || '*';
    }
  }
  return {
    'Access-Control-Allow-Origin': allow,
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin'
  };
}

function jsonResponse(payload, status, corsHeaders, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...corsHeaders,
      ...extraHeaders
    }
  });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const origin = request.headers.get('Origin') || '';
    const corsHeaders = buildCorsHeaders(origin, env.ALLOWED_ORIGIN || '*');

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (request.method !== 'GET') {
      return jsonResponse({ error: 'Method not allowed. Use GET.' }, 405, corsHeaders);
    }

    if (url.pathname === '/health' || url.pathname === '/') {
      return jsonResponse(
        {
          ok: true,
          service: 'cyberfeed-shodan-count',
          configured: Boolean(env.SHODAN_API_KEY)
        },
        200,
        corsHeaders
      );
    }

    if (url.pathname !== '/count') {
      return jsonResponse({ error: 'Not found. Use GET /count?q=<query>' }, 404, corsHeaders);
    }

    if (!env.SHODAN_API_KEY) {
      return jsonResponse(
        { error: 'Worker is missing SHODAN_API_KEY secret.' },
        503,
        corsHeaders
      );
    }

    const rawQuery = (url.searchParams.get('q') || '').trim();
    if (!rawQuery) {
      return jsonResponse({ error: 'Missing required query parameter "q".' }, 400, corsHeaders);
    }
    if (rawQuery.length > MAX_QUERY_LEN) {
      return jsonResponse(
        { error: `Query exceeds ${MAX_QUERY_LEN} characters.` },
        400,
        corsHeaders
      );
    }
    if (BLOCKED_FILTERS.test(rawQuery)) {
      return jsonResponse(
        {
          error: 'Query uses a restricted Shodan filter not supported on Membership aggregate mode (try org:, port:, product:, country:, or http.title:).'
        },
        400,
        corsHeaders
      );
    }

    const facetsParam = (url.searchParams.get('facets') || DEFAULT_FACETS).trim();
    const cleanFacets = /^[a-z0-9_.:,]+$/i.test(facetsParam) ? facetsParam : DEFAULT_FACETS;

    const cacheKeyUrl = new URL(request.url);
    cacheKeyUrl.search = new URLSearchParams({ q: rawQuery, facets: cleanFacets }).toString();
    const cacheKey = new Request(cacheKeyUrl.toString(), { method: 'GET' });
    const cache = caches.default;

    const cached = await cache.match(cacheKey);
    if (cached) {
      const hitHeaders = new Headers(cached.headers);
      Object.entries(corsHeaders).forEach(([k, v]) => hitHeaders.set(k, v));
      hitHeaders.set('X-CyberFeed-Cache', 'HIT');
      return new Response(cached.body, { status: cached.status, headers: hitHeaders });
    }

    const shodanUrl = new URL('https://api.shodan.io/shodan/host/count');
    shodanUrl.searchParams.set('key', env.SHODAN_API_KEY);
    shodanUrl.searchParams.set('query', rawQuery);
    shodanUrl.searchParams.set('facets', cleanFacets);

    let upstreamResp;
    try {
      upstreamResp = await fetch(shodanUrl.toString(), {
        headers: { 'User-Agent': 'CyberFeed-Shodan-Proxy/1.0' }
      });
    } catch (err) {
      return jsonResponse(
        { error: 'Failed to reach Shodan API.', detail: String(err) },
        502,
        corsHeaders
      );
    }

    const upstreamText = await upstreamResp.text();
    let data;
    try {
      data = JSON.parse(upstreamText);
    } catch (_) {
      return jsonResponse(
        { error: 'Unexpected non-JSON response from Shodan.' },
        502,
        corsHeaders
      );
    }

    if (!upstreamResp.ok) {
      return jsonResponse(
        {
          error: data.error || `Shodan returned HTTP ${upstreamResp.status}`,
          status: upstreamResp.status
        },
        upstreamResp.status,
        corsHeaders
      );
    }

    const resultPayload = {
      query: rawQuery,
      total: Number(data.total || 0),
      facets: data.facets || {},
      cached_at: new Date().toISOString()
    };

    const response = jsonResponse(
      resultPayload,
      200,
      corsHeaders,
      {
        'Cache-Control': `public, max-age=${CACHE_TTL_SECONDS}`,
        'X-CyberFeed-Cache': 'MISS'
      }
    );

    ctx.waitUntil(cache.put(cacheKey, response.clone()));
    return response;
  }
};
