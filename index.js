import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import dns from "node:dns/promises";
import ipaddr from "ipaddr.js";
import { randomUUID } from "node:crypto";

dotenv.config();
const app = express();
const PORT = Number(process.env.PORT || 4000);
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || "http://localhost:5173";
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE_TARGETS === "true";
const ALLOWLIST = (process.env.TARGET_ALLOWLIST || "")
  .split(",")
  .map((x) => x.trim().toLowerCase())
  .filter(Boolean);

const allowedOrigins = [
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  "https://shreeram.tail902341.ts.net",
  "https://server-sdo6.vercel.app"
  "https://client-chi-neon-92.vercel.app/"
];

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }

      return callback(new Error(`CORS blocked origin: ${origin}`));
    },
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: ["Content-Type"],
    exposedHeaders: ["X-Run-Id"],
    credentials: false,
    maxAge: 86400,
  }),
);

app.use(express.json({ limit: "64kb" }));

const activeRuns = new Map();
const MAX_REQUESTS = 500;
const MAX_CONCURRENCY = 10;
const MAX_RPS = 20;
const MAX_DURATION_MS = 120_000;

function isPrivateAddress(address) {
  try {
    const parsed = ipaddr.parse(address);
    return parsed.range() !== "unicast";
  } catch {
    return true;
  }
}

async function validateTarget(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("Enter a valid absolute URL.");
  }
  if (!["http:", "https:"].includes(url.protocol))
    throw new Error("Only HTTP and HTTPS URLs are supported.");
  if (url.username || url.password)
    throw new Error("Credentials in URLs are not allowed.");
  if (url.port && !/^\d{1,5}$/.test(url.port)) throw new Error("Invalid port.");
  const hostname = url.hostname.toLowerCase();
  if (ALLOWLIST.length && !ALLOWLIST.includes(hostname))
    throw new Error("Target hostname is not in TARGET_ALLOWLIST.");
  if (!ALLOW_PRIVATE) {
    if (hostname === "localhost" || hostname.endsWith(".localhost"))
      throw new Error(
        "Local targets are disabled. Set ALLOW_PRIVATE_TARGETS=true on your trusted machine to test your own local API.",
      );
    let records;
    try {
      records = await dns.lookup(hostname, { all: true, verbatim: true });
    } catch {
      throw new Error("Could not resolve target hostname.");
    }
    if (!records.length || records.some((r) => isPrivateAddress(r.address))) {
      throw new Error(
        "Private, local, or reserved IP targets are disabled. Enable ALLOW_PRIVATE_TARGETS only for trusted testing.",
      );
    }
  }
  return url;
}

function parseHeaders(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const result = {};
  for (const [key, value] of Object.entries(raw)) {
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(key))
      throw new Error("Invalid header name.");
    if (
      ["host", "content-length", "connection", "transfer-encoding"].includes(
        key.toLowerCase(),
      )
    )
      continue;
    if (
      typeof value !== "string" ||
      value.length > 4000 ||
      /[\r\n]/.test(value)
    )
      throw new Error("Invalid header value.");
    result[key] = value;
  }
  return result;
}

app.get("/api/health", (_req, res) => res.json({ ok: true }));

app.post("/api/test", async (req, res) => {
  const {
    url: rawUrl,
    method = "GET",
    totalRequests = 20,
    concurrency = 2,
    delayMs = 100,
    timeoutMs = 10000,
    headers = {},
    body,
  } = req.body || {};
  const methodUpper = String(method).toUpperCase();
  if (
    !["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].includes(
      methodUpper,
    )
  )
    return res.status(400).json({ error: "Unsupported HTTP method." });
  const total = Number(totalRequests),
    workers = Number(concurrency),
    delay = Number(delayMs),
    timeout = Number(timeoutMs);
  if (!Number.isInteger(total) || total < 1 || total > MAX_REQUESTS)
    return res
      .status(400)
      .json({ error: `Requests must be between 1 and ${MAX_REQUESTS}.` });
  if (!Number.isInteger(workers) || workers < 1 || workers > MAX_CONCURRENCY)
    return res
      .status(400)
      .json({ error: `Concurrency must be between 1 and ${MAX_CONCURRENCY}.` });
  if (!Number.isInteger(delay) || delay < 0 || delay > 5000)
    return res
      .status(400)
      .json({ error: "Delay must be between 0 and 5000 ms." });
  if (!Number.isInteger(timeout) || timeout < 1000 || timeout > 30000)
    return res
      .status(400)
      .json({ error: "Timeout must be between 1000 and 30000 ms." });
  if (body !== undefined && typeof body !== "string")
    return res.status(400).json({ error: "Request body must be a string." });
  if (body && body.length > 16000)
    return res
      .status(400)
      .json({ error: "Request body is too large (16 KB max)." });

  let target, safeHeaders;
  try {
    target = await validateTarget(rawUrl);
    safeHeaders = parseHeaders(headers);
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  const runId = randomUUID();
  res.setHeader("X-Run-Id", runId);
  const controller = new AbortController();
  const startedAt = Date.now();
  const run = { controller, stopped: false };
  activeRuns.set(runId, run);
  res.setHeader("Content-Type", "application/x-ndjson; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders?.();

  const send = (obj) => {
    if (!res.writableEnded) res.write(JSON.stringify(obj) + "\n");
  };
  const results = [];
  let nextIndex = 0;
  const gap = Math.max(delay, Math.ceil((workers * 1000) / MAX_RPS));
  const deadline = startedAt + MAX_DURATION_MS;

  async function worker() {
    while (!controller.signal.aborted && Date.now() < deadline) {
      const index = nextIndex++;
      if (index >= total) return;
      const t0 = Date.now();
      let record;
      try {
        const perRequest = AbortSignal.timeout(timeout);
        const response = await fetch(target, {
          method: methodUpper,
          headers: safeHeaders,
          body: ["GET", "HEAD"].includes(methodUpper)
            ? undefined
            : body || undefined,
          signal: AbortSignal.any([controller.signal, perRequest]),
          redirect: "manual",
        });
        const elapsed = Date.now() - t0;
        record = {
          index: index + 1,
          status: response.status,
          ok: response.ok,
          latencyMs: elapsed,
          category:
            response.status === 429
              ? "rate_limited"
              : response.status >= 500
                ? "server_error"
                : response.status >= 400
                  ? "client_error"
                  : response.status >= 300
                    ? "redirect"
                    : "success",
          headers: {
            "ratelimit-limit": response.headers.get("ratelimit-limit"),
            "ratelimit-remaining": response.headers.get("ratelimit-remaining"),
            "ratelimit-reset": response.headers.get("ratelimit-reset"),
            "retry-after": response.headers.get("retry-after"),
            "x-ratelimit-limit": response.headers.get("x-ratelimit-limit"),
            "x-ratelimit-remaining": response.headers.get(
              "x-ratelimit-remaining",
            ),
            "x-ratelimit-reset": response.headers.get("x-ratelimit-reset"),
          },
        };
        await response.body?.cancel().catch(() => {});
      } catch (e) {
        record = {
          index: index + 1,
          status: null,
          ok: false,
          latencyMs: Date.now() - t0,
          category: controller.signal.aborted ? "stopped" : "network_error",
          error: e.name === "TimeoutError" ? "Request timed out" : e.message,
        };
      }
      results.push(record);
      send({
        type: "result",
        result: record,
        completed: results.length,
        total,
      });
      if (gap > 0 && nextIndex < total && !controller.signal.aborted)
        await new Promise((resolve) => setTimeout(resolve, gap));
    }
  }

  try {
    await Promise.all(Array.from({ length: workers }, () => worker()));
    const counts = {
      success: 0,
      rate_limited: 0,
      client_error: 0,
      server_error: 0,
      redirect: 0,
      network_error: 0,
      stopped: 0,
    };
    for (const r of results) counts[r.category] = (counts[r.category] || 0) + 1;
    const latencies = results.map((r) => r.latencyMs).sort((a, b) => a - b);
    const avg = latencies.length
      ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length)
      : 0;
    const p95 = latencies.length
      ? latencies[
          Math.min(latencies.length - 1, Math.ceil(latencies.length * 0.95) - 1)
        ]
      : 0;
    send({
      type: "complete",
      summary: {
        runId,
        total,
        completed: results.length,
        counts,
        averageLatencyMs: avg,
        p95LatencyMs: p95,
        durationMs: Date.now() - startedAt,
        stopped: run.stopped || results.length < total,
      },
    });
  } finally {
    activeRuns.delete(runId);
    res.end();
  }
});

app.post("/api/stop/:runId", (req, res) => {
  const run = activeRuns.get(req.params.runId);
  if (!run)
    return res
      .status(404)
      .json({ error: "Run not found or already completed." });
  run.stopped = true;
  run.controller.abort();
  res.json({ ok: true });
});

app.listen(PORT, "127.0.0.1", () =>
  console.log(`Rate Limit Tester API listening on http://127.0.0.1:${PORT}`),
);
