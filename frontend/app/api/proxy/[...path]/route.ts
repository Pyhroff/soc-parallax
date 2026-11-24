// Server-side proxy: the browser talks to this route, which adds the API key.
// The key lives only in server env (BACKEND_API_KEY), never in client JS.
// Only an allowlist of read paths (plus /investigate) is forwarded, and the
// key held here is the read-only analyst key.
import { NextRequest, NextResponse } from "next/server";

const BACKEND = process.env.BACKEND_URL || "http://localhost:8000";
const KEY = process.env.BACKEND_API_KEY || "";

// Requests must come from the UI itself: a page on another site (or a DNS-rebinding name that
// resolves to 127.0.0.1) must not be able to drive the analyst key held here.
const ALLOWED_HOSTS = (process.env.ALLOWED_HOSTS || "localhost:3000,127.0.0.1:3000")
  .split(",").map((h) => h.trim().toLowerCase()).filter(Boolean);

function crossSiteError(req: NextRequest): NextResponse | null {
  const forbidden = NextResponse.json({ error: "forbidden" }, { status: 403 });
  const host = (req.headers.get("host") || "").toLowerCase();
  if (!ALLOWED_HOSTS.includes(host)) return forbidden;
  const site = req.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") return forbidden;
  const origin = req.headers.get("origin");
  if (origin !== null) {
    try {
      if (new URL(origin).host.toLowerCase() !== host) return forbidden;
    } catch {
      return forbidden;                   // includes Origin: null
    }
  }
  return null;
}

const GET_ALLOWED = [/^overview$/, /^incidents(\/[0-9a-f-]{36})?$/, /^detections$/, /^predict\/next$/,
  /^graph\/blast-radius$/, /^health$/];
const POST_ALLOWED = [/^investigate$/];

async function forward(req: NextRequest, path: string[], allowed: RegExp[]) {
  const joined = path.join("/");
  if (!allowed.some((r) => r.test(joined))) {
    return NextResponse.json({ error: "not found" }, { status: 404 });
  }
  const denied = crossSiteError(req);
  if (denied) return denied;
  // Only JSON bodies: a cross-site form or text/plain POST is a "simple" request that skips the
  // CORS preflight, so it must not be relabelled as JSON and forwarded.
  if (req.method === "POST" && !(req.headers.get("content-type") || "").toLowerCase().startsWith("application/json")) {
    return NextResponse.json({ error: "expected application/json" }, { status: 415 });
  }
  const url = `${BACKEND}/${joined}${req.nextUrl.search}`;
  const init: RequestInit = {
    method: req.method,
    headers: { "Content-Type": "application/json", "X-API-Key": KEY },
    cache: "no-store",
  };
  if (req.method === "POST") init.body = await req.text();
  try {
    const res = await fetch(url, init);
    return new NextResponse(res.body, {
      status: res.status,
      headers: { "Content-Type": res.headers.get("Content-Type") || "application/json" },
    });
  } catch {
    return NextResponse.json({ error: "backend unavailable" }, { status: 502 });
  }
}

// Next.js 15+ passes route params as a Promise.
type Ctx = { params: Promise<{ path: string[] }> };

export async function GET(req: NextRequest, ctx: Ctx) {
  return forward(req, (await ctx.params).path, GET_ALLOWED);
}
export async function POST(req: NextRequest, ctx: Ctx) {
  return forward(req, (await ctx.params).path, POST_ALLOWED);
}
