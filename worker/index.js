// Flight Load Estimator: Cloudflare Worker
// - Serves the app (static files from ./public, copied from index.html at build time).
// - /api/health and /api/estimate, reachable only through Cloudflare Access.
// The Anthropic API key is a Worker secret and never reaches the browser.
import Anthropic from "@anthropic-ai/sdk";
import { createRemoteJWKSet, jwtVerify } from "jose";

const MODEL = "claude-opus-5-5";
const MAX_LEGS = 8;
const CARRIER = ["lcc", "leisure", "fsc", "regional"];
const ROUTE = ["business", "mixed", "leisure", "ski"];

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });

// ---------- Cloudflare Access check (defence in depth: fails closed if not configured) ----------
let jwks, jwksTeam;
const teamHost = (env) =>
  String(env.ACCESS_TEAM_DOMAIN || "").trim().replace(/^https?:\/\//, "").replace(/\/.*$/, "");

async function accessUser(request, env) {
  const team = teamHost(env), aud = String(env.ACCESS_AUD || "").trim();
  if (!team || !aud) return { error: "Cloudflare Access is not configured on the Worker (ACCESS_TEAM_DOMAIN / ACCESS_AUD missing).", status: 503 };
  const token = request.headers.get("cf-access-jwt-assertion");
  if (!token) return { error: "Not signed in through Cloudflare Access.", status: 401 };
  if (!jwks || jwksTeam !== team) {
    jwks = createRemoteJWKSet(new URL(`https://${team}/cdn-cgi/access/certs`));
    jwksTeam = team;
  }
  try {
    const { payload } = await jwtVerify(token, jwks, { issuer: `https://${team}`, audience: aud });
    return { email: payload.email || payload.sub };
  } catch {
    return { error: "Cloudflare Access token is invalid.", status: 403 };
  }
}

// ---------- Input sanitising ----------
const str = (v, max = 60) => String(v ?? "").replace(/[\u0000-\u001f]/g, " ").trim().slice(0, max);
const num = (v, lo, hi) => {
  const x = Number(v);
  return Number.isFinite(x) ? Math.min(hi, Math.max(lo, x)) : null;
};

function cleanLeg(l, i) {
  const b = l && typeof l.baseline === "object" ? l.baseline : {};
  return {
    index: i,
    flight: str(l.flight, 12),
    airline: str(l.airline, 60),
    dep: str(l.dep, 40),
    arr: str(l.arr, 40),
    date: /^\d{4}-\d{2}-\d{2}$/.test(l.date) ? l.date : "",
    timeUtc: /^\d{2}:\d{2}$/.test(l.time) ? l.time : "",
    aircraft: str(l.aircraft, 30),
    seats: str(l.seats, 40),
    baseline: {
      loadFactorPct: num(b.loadFactorPct, 0, 100),
      pax: num(b.pax, 0, 900),
      bagsPerPax: num(b.bagsPerPax, 0, 3),
      avgBagKg: num(b.avgBagKg, 0, 40),
      adultKg: num(b.adultKg, 0, 150),
      cargoKg: num(b.cargoKg, 0, 60000),
      carrierType: CARRIER.includes(b.carrierType) ? b.carrierType : "",
      routeType: ROUTE.includes(b.routeType) ? b.routeType : "",
      maxPayloadKg: num(b.maxPayloadKg, 0, 200000),
    },
  };
}

// ---------- Prompt ----------
const SYSTEM = `You estimate realistic passenger and payload loads for flights that a flight-simulation pilot is planning. The pilot wants numbers that match what the real airline would carry on that day, so use current, real-world information.

Use web search to check, where it helps:
- whether the airline operates the route, with which aircraft and cabin layout, and how full such flights usually are (published load factors, traffic statistics, news);
- the airline's current checked-baggage rules (is a bag included in the fare, typical weight allowances);
- school and public holidays in the main source markets on that date, local events, season;
- whether the airline carries belly cargo or mail on such flights.
Keep it to a few targeted searches. If nothing specific turns up, reason from comparable routes and say so.

Each flight comes with a baseline from a simple rule-based model. Correct it where your research gives a better answer; keep it where you have no better information.

Answer with one JSON object only, no other text, exactly in this shape:
{"legs":[{"index":0,"loadFactorPct":0,"childPct":0,"bagsPerPax":0,"avgBagKg":0,"adultKg":0,"cargoKg":0,"carrierType":"lcc|leisure|fsc|regional","routeType":"business|mixed|leisure|ski","summary":"","notes":[""]}],"sources":[{"title":"","url":""}]}
Field meanings: loadFactorPct = share of seats sold, in percent. childPct = children (2-11) as percent of passengers. bagsPerPax = checked bags per passenger. avgBagKg = average checked bag weight. adultKg = adult standard mass incl. hand baggage (EASA standard is 84 kg; only change it with a reason). cargoKg = belly freight plus mail in kg (0 if the airline sells none). summary = 1 to 3 sentences in English on who is on board and why. notes = up to 4 short English bullet points naming what you found and changed against the baseline. sources = the pages you actually relied on.
Include one entry in "legs" for every flight, with the same index.`;

// ---------- Response parsing ----------
function extractJson(text) {
  const start = text.search(/\{\s*"legs"/);
  const end = text.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  try { return JSON.parse(text.slice(start, end + 1)); } catch { return null; }
}

function cleanResult(raw, legs, citations) {
  const out = [];
  for (const l of Array.isArray(raw?.legs) ? raw.legs : []) {
    const i = Number(l?.index);
    if (!Number.isInteger(i) || i < 0 || i >= legs.length || out.some((o) => o.index === i)) continue;
    out.push({
      index: i,
      loadFactorPct: num(l.loadFactorPct, 5, 100),
      childPct: num(l.childPct, 0, 40),
      bagsPerPax: num(l.bagsPerPax, 0.05, 2),
      avgBagKg: num(l.avgBagKg, 5, 32),
      adultKg: num(l.adultKg, 60, 110),
      cargoKg: num(l.cargoKg, 0, 60000),
      carrierType: CARRIER.includes(l.carrierType) ? l.carrierType : null,
      routeType: ROUTE.includes(l.routeType) ? l.routeType : null,
      summary: str(l.summary, 600),
      notes: (Array.isArray(l.notes) ? l.notes : []).map((n) => str(n, 300)).filter(Boolean).slice(0, 4),
    });
  }
  const seen = new Set(), sources = [];
  for (const s of [...(Array.isArray(raw?.sources) ? raw.sources : []), ...citations]) {
    const url = str(s?.url, 500);
    if (!/^https?:\/\//.test(url) || seen.has(url)) continue;
    seen.add(url);
    sources.push({ title: str(s.title, 120) || url, url });
    if (sources.length >= 8) break;
  }
  return { legs: out, sources };
}

async function askClaude(env, legs) {
  const client = new Anthropic({ apiKey: env.ANTHROPIC_API_KEY, maxRetries: 1, timeout: 170_000 });
  const messages = [{
    role: "user",
    content: `Today is ${new Date().toISOString().slice(0, 10)}. Estimate the load for these flights (times are UTC):\n${JSON.stringify(legs, null, 1)}`,
  }];
  let res;
  // Web search runs a server-side loop; resume a paused turn a couple of times at most.
  for (let turn = 0; turn < 3; turn++) {
    res = await client.beta.messages.create({
      model: MODEL,
      max_tokens: 8000,
      betas: ["server-side-fallback-2026-07-01"],
      fallbacks: "default",
      output_config: { effort: "medium" },
      system: SYSTEM,
      tools: [{ type: "web_search_20260318", name: "web_search", max_uses: 5 }],
      messages,
    });
    if (res.stop_reason !== "pause_turn") break;
    messages.push({ role: "assistant", content: res.content });
  }
  if (res.stop_reason === "refusal") throw Object.assign(new Error("Claude declined this request."), { status: 422 });
  if (res.stop_reason === "pause_turn") throw Object.assign(new Error("Claude did not finish its research in time. Try again."), { status: 504 });

  let text = "";
  const citations = [];
  for (const block of res.content) {
    if (block.type !== "text") continue;
    text += block.text;
    for (const c of block.citations || []) if (c.url) citations.push({ url: c.url, title: c.title });
  }
  const parsed = extractJson(text);
  if (!parsed) throw Object.assign(new Error("Claude's answer could not be read. Try again."), { status: 502 });
  const result = cleanResult(parsed, legs, citations);
  result.model = res.model;
  result.usage = { input: res.usage?.input_tokens, output: res.usage?.output_tokens, searches: res.usage?.server_tool_use?.web_search_requests ?? 0 };
  return result;
}

// ---------- Router ----------
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);

    const user = await accessUser(request, env);
    if (user.error) return json({ ok: false, error: user.error }, user.status);

    if (url.pathname === "/api/health" && request.method === "GET")
      return json({ ok: true, claude: !!env.ANTHROPIC_API_KEY, model: MODEL, user: user.email || null });

    if (url.pathname === "/api/estimate" && request.method === "POST") {
      const origin = request.headers.get("origin");
      if (origin && origin !== url.origin) return json({ ok: false, error: "Wrong origin." }, 403);
      if (!env.ANTHROPIC_API_KEY) return json({ ok: false, error: "ANTHROPIC_API_KEY is not set on the Worker." }, 503);
      const body = await request.text();
      if (body.length > 20000) return json({ ok: false, error: "Request too large." }, 413);
      let data;
      try { data = JSON.parse(body); } catch { return json({ ok: false, error: "Invalid JSON." }, 400); }
      const legs = (Array.isArray(data?.legs) ? data.legs : []).slice(0, MAX_LEGS).map(cleanLeg);
      if (!legs.length) return json({ ok: false, error: "No flights sent." }, 400);
      try {
        return json({ ok: true, ...(await askClaude(env, legs)) });
      } catch (e) {
        if (e instanceof Anthropic.AuthenticationError) return json({ ok: false, error: "The Anthropic API key was rejected." }, 502);
        if (e instanceof Anthropic.RateLimitError) return json({ ok: false, error: "Anthropic rate limit or spending limit reached." }, 429);
        if (e instanceof Anthropic.APIError) return json({ ok: false, error: `Anthropic API error ${e.status ?? ""}: ${e.message}`.slice(0, 300) }, 502);
        return json({ ok: false, error: e.message || "Unknown error." }, e.status || 500);
      }
    }
    return json({ ok: false, error: "Not found." }, 404);
  },
};
