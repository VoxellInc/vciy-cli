#!/usr/bin/env node
// @vciy/cli: check a repository's lockfiles against published affected ranges and, with --otel,
// send two metrics to your own OpenTelemetry collector. Zero dependencies, Node 18+.
//
// What leaves this machine:
//   to vciy     the lockfiles and VEX files named below (credentials in URLs are removed first),
//               the repository name, and with --otel the run's workflow, id, branch and commit;
//   to your     the two metrics, over OTLP/HTTP JSON, with your headers. vciy never sees the
//   collector   endpoint or its headers.
//
// The same file runs inside the GitHub Action (ops/github-action/vciy-ci.mjs).

import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

export const VERSION = "0.1.0";
const DEFAULT_ENDPOINT = "https://app.vciy.com";
const LOCKFILES = new Set([
  "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
  "Pipfile.lock", "uv.lock", "requirements.txt", "gradle.lockfile", "go.mod", "go.sum",
  "Cargo.lock", "Gemfile.lock", "composer.lock", "packages.lock.json",
]);
const SKIP_DIRS = new Set([".git", "node_modules", "vendor", "target", "dist", "build", ".venv", "venv", "third_party", "testdata"]);
const MAX_FILES = 20;
const MAX_VEX = 10;
const MAX_BYTES = 7 * 1024 * 1024;

const USAGE = `vciy scan [options]

  --otel                  send vciy.cves.suppressed and vciy.premise.broken over OTLP/HTTP
  --otel-endpoint <url>   your collector (implies --otel). Default: OTEL_EXPORTER_OTLP_METRICS_ENDPOINT,
                          OTEL_EXPORTER_OTLP_ENDPOINT, then http://localhost:4318
  --lockfile <path>       a lockfile or a directory to search (repeatable; default: this directory)
  --vex <path>            a CycloneDX, OpenVEX or CSAF file (repeatable; default: .vciy/, openvex.json,
                          vex.json, *.openvex.json, *.vex.json here and in security/)
  --repo <name>           repository name (default: GITHUB_REPOSITORY, the git remote, the directory)
  --token <token>         a vciy CI token (default: VCIY_TOKEN; without one, a token is requested)
  --fail-on-kev           exit 1 when a finding inside a range, or a not-affected VEX statement,
                          is on CISA's Known Exploited list
  --output <file>         write the answer as JSON
  --no-report             do not tell vciy that your collector accepted the metrics
  --endpoint <url>        vciy (default: VCIY_API_URL, then ${DEFAULT_ENDPOINT})

vciy token [--repo <name>] [--endpoint <url>]
  print the saved local CI token for this repository so you can attach it on /ci/claim.

Exit status: 0 checked, 1 --fail-on-kev found something (or could not read CISA's list),
2 the files could not be checked, 3 vciy could not be reached.
`;

export function parseArgs(argv) {
  const o = { command: "", lockfiles: [], vex: [], otel: false, report: true };
  const take = (i, flag) => {
    if (i + 1 >= argv.length) throw new Error(`${flag} needs a value`);
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i++) {
    let a = argv[i];
    let inline = null;
    if (a.startsWith("--") && a.includes("=")) {
      inline = a.slice(a.indexOf("=") + 1);
      a = a.slice(0, a.indexOf("="));
    }
    const value = () => {
      if (inline !== null) return inline;
      const v = take(i, a);
      i++;
      return v;
    };
    switch (a) {
      case "--otel": o.otel = true; break;
      case "--otel-endpoint": { const v = value(); if (v) { o.otelEndpoint = v; o.otel = true; } break; }
      case "--lockfile": { const v = value(); if (v) o.lockfiles.push(v); break; }
      case "--vex": { const v = value(); if (v) o.vex.push(v); break; }
      case "--repo": o.repo = value(); break;
      case "--token": o.token = value(); break;
      case "--endpoint": o.endpoint = value(); break;
      case "--output": o.output = value(); break;
      case "--fail-on-kev": o.failOnKev = inline === null ? true : inline === "true"; break;
      case "--no-report": o.report = false; break;
      case "--help": case "-h": o.help = true; break;
      case "--version": o.version = true; break;
      default:
        if (!a.startsWith("-") && !o.command) o.command = a;
        else throw new Error(`unknown option ${argv[i]}`);
    }
  }
  return o;
}

// stripCredentials removes user:password@ from every URL in a file before it is sent, and the value
// of any query parameter that names a token, a key or a signature. pip's index lines go whole:
// a private index can carry its token in the path.
export function stripCredentials(text) {
  return text
    .replace(/^[ \t]*(?:-[if]|--(?:index-url|extra-index-url|find-links))[^\n]*$/gm, "")
    .replace(/\b([a-z][a-z0-9+.-]*:\/\/)[^/\s"'@?#]+@/gi, "$1")
    .replace(/([?&](?:[\w.-]*(?:token|secret|password|signature|api_?key|access_?key)|key|sig|auth)=)[^&#\s"']+/gi, "$1removed");
}

function walk(dir, depth, out) {
  if (depth > 5 || out.length >= MAX_FILES * 3) return;
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name) && !e.name.startsWith(".")) walk(join(dir, e.name), depth + 1, out);
    } else if (e.isFile() && LOCKFILES.has(e.name)) {
      out.push(join(dir, e.name));
    }
  }
}

// named resolves a path the command line names. A link inside this directory is followed only to a
// file of the same name inside it (never into .git): in CI a pull request can plant a link, and the
// runner holds files that must not be sent. A path outside, named outright, is taken as named.
export function named(cwd, given) {
  const p = resolve(cwd, given);
  const root = realpathSync(cwd);
  // Where the path enters this directory. The way there may be a link (a runner's work folder);
  // what is inside it may not lead elsewhere.
  let base = p;
  while (!(existsSync(base) && realpathSync(base) === root)) {
    if (base === dirname(base)) return p;
    base = dirname(base);
  }
  const rel = relative(base, p);
  const real = realpathSync(p);
  const realRel = relative(root, real);
  if (realRel === rel) return p;
  if (realRel === ".." || realRel.startsWith(`..${sep}`) || isAbsolute(realRel) || realRel.split(sep).includes(".git") ||
    (statSync(real).isFile() && basename(real) !== basename(p))) {
    throw new Error(`${rel} is a link and is not followed`);
  }
  return p;
}

export function findLockfiles(cwd, given) {
  const out = [];
  if (!given.length) {
    walk(cwd, 0, out);
  } else {
    for (const g of given.flatMap((s) => s.split(/[\n,]+/)).map((s) => s.trim()).filter(Boolean)) {
      const p = named(cwd, g);
      if (statSync(p).isDirectory()) walk(p, 0, out);
      else out.push(p);
    }
  }
  return [...new Set(out)].sort((a, b) => a.split("/").length - b.split("/").length || a.localeCompare(b));
}

export function findVex(cwd, given) {
  if (given.length) {
    return given.flatMap((s) => s.split(/[\n,]+/)).map((s) => s.trim()).filter(Boolean).map((p) => named(cwd, p));
  }
  const out = [];
  for (const dir of [cwd, join(cwd, "security"), join(cwd, ".vciy")]) {
    let names;
    try {
      // Found, not named: a link is never followed, so a pull request cannot point one outside.
      if (dir !== cwd && !lstatSync(dir).isDirectory()) continue;
      names = readdirSync(dir).sort();
    } catch {
      continue;
    }
    for (const n of names) {
      const isVex = n === "openvex.json" || n === "vex.json" || n.endsWith(".openvex.json") || n.endsWith(".vex.json") ||
        (basename(dir) === ".vciy" && n.endsWith(".json"));
      if (isVex && lstatSync(join(dir, n)).isFile()) out.push(join(dir, n));
    }
  }
  return out;
}

function git(cwd, args) {
  try {
    return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 3000 }).trim();
  } catch {
    return "";
  }
}

export function repoName(remote) {
  let r = remote.trim().replace(/\.git$/, "").replace(/\/$/, "");
  if (!r) return "";
  const scp = r.match(/^[^/:]+@([^:/]+):(.+)$/);
  if (scp) r = `https://${scp[1]}/${scp[2]}`;
  try {
    const u = new URL(r);
    const path = u.pathname.replace(/^\/+/, "");
    return u.host === "github.com" ? path : `${u.host}/${path}`;
  } catch {
    return "";
  }
}

export function detectRepo(cwd, env) {
  return env.GITHUB_REPOSITORY || repoName(git(cwd, ["config", "--get", "remote.origin.url"])) || basename(cwd);
}

function pipeline(cwd, env) {
  const p = {
    name: env.GITHUB_WORKFLOW || "local",
    run_id: env.GITHUB_RUN_ID || randomUUID(),
    ref: env.GITHUB_HEAD_REF || env.GITHUB_REF_NAME || git(cwd, ["rev-parse", "--abbrev-ref", "HEAD"]),
    sha: env.GITHUB_SHA || git(cwd, ["rev-parse", "HEAD"]),
  };
  if (env.GITHUB_SERVER_URL && env.GITHUB_REPOSITORY && env.GITHUB_RUN_ID) {
    p.run_url = `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}`;
  }
  return p;
}

// parseHeaders reads OTEL_EXPORTER_OTLP_HEADERS: key=value pairs, comma separated, values
// percent-encoded.
export function parseHeaders(s) {
  const out = {};
  for (const pair of (s || "").split(",")) {
    const i = pair.indexOf("=");
    if (i <= 0) continue;
    const key = pair.slice(0, i).trim();
    let value = pair.slice(i + 1).trim();
    try {
      value = decodeURIComponent(value);
    } catch {
      // A value that is not percent-encoded is used as written.
    }
    if (key) out[key] = value;
  }
  return out;
}

export function otlpTarget(flag, env) {
  if (flag) return flag.replace(/\/+$/, "").replace(/(\/v1\/metrics)?$/, "/v1/metrics");
  if (env.OTEL_EXPORTER_OTLP_METRICS_ENDPOINT) return env.OTEL_EXPORTER_OTLP_METRICS_ENDPOINT;
  return (env.OTEL_EXPORTER_OTLP_ENDPOINT || "http://localhost:4318").replace(/\/+$/, "") + "/v1/metrics";
}

// shownURL is an address as printed: no user, password, query or fragment.
export function shownURL(raw) {
  try {
    const u = new URL(raw);
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return "(an address that could not be read)";
  }
}

// withResource applies OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES, which stay on this machine.
export function withResource(body, env) {
  const extra = parseHeaders(env.OTEL_RESOURCE_ATTRIBUTES);
  if (env.OTEL_SERVICE_NAME) extra["service.name"] = env.OTEL_SERVICE_NAME;
  for (const rm of body.resourceMetrics) {
    for (const [key, v] of Object.entries(extra)) {
      const attr = { key, value: { stringValue: v } };
      const i = rm.resource.attributes.findIndex((a) => a.key === key);
      if (i >= 0) rm.resource.attributes[i] = attr;
      else rm.resource.attributes.push(attr);
    }
  }
  return body;
}

const isLoopback = (host) => host === "localhost" || host === "127.0.0.1" || host === "[::1]";

export async function exportMetrics(body, target, env, warn) {
  const headers = { ...parseHeaders(env.OTEL_EXPORTER_OTLP_HEADERS), ...parseHeaders(env.OTEL_EXPORTER_OTLP_METRICS_HEADERS) };
  const u = new URL(target);
  if (u.protocol === "http:" && !isLoopback(u.hostname) && Object.keys(headers).length) {
    warn("your OTLP headers are being sent over plain http");
  }
  const res = await fetch(target, {
    method: "POST",
    headers: { ...headers, "Content-Type": "application/json", "User-Agent": `vciy-cli/${VERSION}` },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(Number(env.OTEL_EXPORTER_OTLP_TIMEOUT) || 10000),
    redirect: "error",
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`the collector answered ${res.status}`);
  let rejected = 0;
  let why = "";
  try {
    const p = JSON.parse(text || "{}").partialSuccess;
    rejected = Number(p?.rejectedDataPoints || 0);
    why = p?.errorMessage || "";
  } catch {
    // A collector may answer 200 with a body that is not JSON.
  }
  if (rejected > 0) throw new Error(`the collector rejected ${rejected} data points${why ? `: ${why}` : ""}`);
}

async function postJSON(url, body, token, timeout = 15000) {
  const headers = { "Content-Type": "application/json", "User-Agent": `vciy-cli/${VERSION}` };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(url, { method: "POST", headers, body: body === null ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(timeout) });
  const text = await res.text();
  let json = {};
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    json = {};
  }
  return { status: res.status, json };
}

const readFiles = (cwd, paths) => paths.map((p) => ({ path: relative(cwd, p) || basename(p), content: stripCredentials(readFileSync(p, "utf8")) }));

const plural = (n, one, many) => (n === 1 ? one : many);

// clean keeps a file name or a server string on its own line, so it cannot pass for a line of the
// report or for a CI workflow command.
const clean = (v) => String(v).replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, " ");

// report is the text printed for one answer: the three counts, what the VEX check found, and the
// links behind the numbers.
export function report(a, failures) {
  const n = a.counts;
  const width = String(n.findings).length;
  const row = (v, label) => `  ${String(v).padStart(width)}  ${label}`;
  const lines = [
    `vciy · ${n.findings} ${plural(n.findings, "finding", "findings")} checked against records as of ${a.records_as_of}`,
    row(n.outside, "outside the published affected range"),
    row(n.unknown, "could not be placed against a range"),
    row(n.inside, "inside the affected range" + (n.kev_inside ? ` (${n.kev_inside} on CISA's KEV list)` : "")),
  ];
  const vex = a.vex;
  if (vex.premise_broken === null) {
    lines.push("  CISA's KEV list could not be read, so no VEX statement was checked against it");
  } else if (vex.statements > 0) {
    const calls = plural(vex.premise_broken, "CVE your VEX calls not affected is", "CVEs your VEX calls not affected are");
    lines.push(row(vex.premise_broken, `${calls} on CISA's KEV list (your VEX speaks about ${vex.statements})`));
    for (const b of vex.broken || []) lines.push(`      ${clean(b.cve)}  ${clean(b.file)}${b.kev_added ? `  listed ${clean(b.kev_added)}` : ""}`);
  }
  if (n.kev_inside === null) lines.push("  findings are not marked for CISA's KEV list in this run");
  for (const u of a.unread || []) lines.push(`  not read: ${clean(u.path)} (${clean(u.reason)})`);
  if (a.rows_url) lines.push(`full rows: ${clean(a.rows_url)}`);
  if (a.claim) lines.push(`claim this repository: ${clean(a.claim.url)} (works until ${clean(a.claim.expires_at).slice(0, 10)})`);
  const state = a.token?.status;
  if (state === "recorded" && !a.claim) lines.push("claim link: printed by the first run of this token");
  if (state === "claimed") lines.push("filed on the account that claimed this repository");
  if (state === "expired") lines.push("the vciy token has expired; this run was not filed under it");
  if (state === "unknown" || state === "removed") lines.push("the vciy token is not valid; this run was not filed under it");
  if (state === "other_repo") lines.push(`the vciy token is recorded for ${clean(a.token.repo)}; this run was not filed under it`);
  for (const f of failures) lines.push(`check fails: ${f}`);
  return lines.join("\n");
}

export function failuresOf(a) {
  const out = [];
  const inside = a.counts.kev_inside;
  if (inside) out.push(`${inside} ${plural(inside, "finding", "findings")} inside the affected range ${plural(inside, "is", "are")} on CISA's KEV list`);
  const broken = a.vex.premise_broken;
  if (broken) out.push(`${broken} ${plural(broken, "CVE your VEX calls not affected is", "CVEs your VEX calls not affected are")} on CISA's KEV list`);
  if (inside === null) out.push("CISA's KEV list could not be read, so the KEV gate could not run");
  return out;
}

export async function scan(o, { cwd = process.cwd(), env = process.env, out = console.log, warn = (m) => console.error(`vciy: ${clean(m)}`) } = {}) {
  const started = Date.now();
  const endpoint = (o.endpoint || env.VCIY_API_URL || DEFAULT_ENDPOINT).replace(/\/+$/, "");
  const files = findLockfiles(cwd, o.lockfiles);
  if (!files.length) {
    warn("no lockfile found. Name one with --lockfile (the lockfile input of the Action).");
    return 2;
  }
  if (files.length > MAX_FILES) warn(`${files.length} lockfiles found; the first ${MAX_FILES} are checked. Name others with --lockfile.`);
  const lock = readFiles(cwd, files.slice(0, MAX_FILES));
  const vex = readFiles(cwd, findVex(cwd, o.vex).slice(0, MAX_VEX));
  if ([...lock, ...vex].reduce((n, f) => n + Buffer.byteLength(f.content), 0) > MAX_BYTES) {
    warn("the files are over the 7 MB limit for one check. Name fewer with --lockfile.");
    return 2;
  }

  let token = o.token || env.VCIY_TOKEN || "";
  const repo = o.repo || detectRepo(cwd, env);
  const inCI = Boolean(env.CI || env.GITHUB_ACTIONS);
  const cacheFile = !inCI ? tokenCachePath(env) : "";
  const cacheKey = `${endpoint}|${repo || cwd}`;
  let fromCache = false;
  if (!token && cacheFile) {
    token = readCachedToken(cacheFile, cacheKey);
    fromCache = Boolean(token);
  }
  if (!token && !inCI) {
    try {
      const r = await postJSON(`${endpoint}/ci/token`, null, "", 5000);
      if (r.status === 201 && r.json?.token) {
        token = r.json.token;
        if (cacheFile) writeCachedToken(cacheFile, cacheKey, token);
      }
    } catch {
      // The check runs without a token; it only goes without a claim link.
    }
  }

  const body = { repo, files: lock, vex };
  if (o.otel) body.pipeline = pipeline(cwd, env);
  let res;
  try {
    res = await postJSON(`${endpoint}/api/v1/ci/evaluate`, body, token);
    if (fromCache && res.status === 200 && ["expired", "removed", "unknown", "other_repo"].includes(res.json?.token?.status)) {
      let fresh = "";
      try {
        const r = await postJSON(`${endpoint}/ci/token`, null, "", 5000);
        if (r.status === 201 && r.json?.token) fresh = r.json.token;
      } catch {}
      if (fresh) {
        token = fresh;
        writeCachedToken(cacheFile, cacheKey, token);
        res = await postJSON(`${endpoint}/api/v1/ci/evaluate`, body, token);
      }
    }
  } catch (e) {
    warn(`nothing was checked: ${shownURL(endpoint)} did not answer (${e.name === "TimeoutError" ? "timed out" : e.cause?.code || e.cause?.message || e.message})`);
    return 3;
  }
  if (res.status !== 200) {
    warn(`nothing was checked: ${res.json.message || `vciy answered ${res.status}`}`);
    for (const u of res.json.unread || []) warn(`not read: ${u.path} (${u.reason})`);
    return res.status === 429 || res.status >= 500 ? 3 : 2;
  }
  const answer = res.json;
  const failures = failuresOf(answer);
  out(report(answer, o.failOnKev ? failures : []));
  out(`checked in ${((Date.now() - started) / 1000).toFixed(2)} s`);

  if (o.otel && answer.otlp) {
    const target = otlpTarget(o.otelEndpoint, env);
    try {
      await exportMetrics(withResource(answer.otlp, env), target, env, warn);
      const sent = answer.otlp.resourceMetrics[0].scopeMetrics[0].metrics.map((m) => `${m.name}=${m.gauge.dataPoints[0].asInt}`);
      answer.otlp_sent_ms = Date.now() - started;
      out(`sent ${sent.join(" ")} to ${shownURL(target)}, ${(answer.otlp_sent_ms / 1000).toFixed(2)} s after start`);
      if (o.report && token) {
        await postJSON(`${endpoint}/api/v1/ci/metric`, null, token, 3000).catch(() => {});
      }
    } catch (e) {
      warn(`the metrics were not sent to ${shownURL(target)}: ${e.cause?.code || e.message}`);
    }
  }
  if (o.output) writeFileSync(resolve(cwd, o.output), JSON.stringify(answer, null, 2));
  return o.failOnKev && failures.length ? 1 : 0;
}

export async function main(argv) {
  let o;
  try {
    o = parseArgs(argv);
  } catch (e) {
    console.error(`vciy: ${e.message}\n\n${USAGE}`);
    return 2;
  }
  if (o.version) {
    console.log(VERSION);
    return 0;
  }
  if (!o.help && o.command === "token") {
    const endpoint = (o.endpoint || process.env.VCIY_API_URL || DEFAULT_ENDPOINT).replace(/\/+$/, "");
    const repo = o.repo || detectRepo(process.cwd(), process.env);
    const cacheFile = tokenCachePath(process.env);
    const tok = cacheFile ? readCachedToken(cacheFile, `${endpoint}|${repo || process.cwd()}`) : "";
    if (!tok) {
      console.error("vciy: no saved token for this repository yet. Run `vciy scan` first.");
      return 2;
    }
    console.log(tok);
    return 0;
  }
  if (o.help || o.command !== "scan") {
    console.log(USAGE);
    return o.help ? 0 : 2;
  }
  try {
    return await scan(o);
  } catch (e) {
    console.error(`vciy: nothing was checked: ${e.message}`);
    return 2;
  }
}

function tokenCachePath(env) {
  const base = env.XDG_CONFIG_HOME || (env.HOME ? join(env.HOME, ".config") : "");
  return base ? join(base, "vciy", "ci-tokens.json") : "";
}

function readCachedToken(file, key) {
  try {
    const data = JSON.parse(readFileSync(file, "utf8"));
    const v = data && typeof data === "object" ? data[key] : "";
    return typeof v === "string" && /^vciyci_[0-9a-f]{40}$/.test(v) ? v : "";
  } catch {
    return "";
  }
}

function writeCachedToken(file, key, token) {
  if (typeof token !== "string" || !/^vciyci_[0-9a-f]{40}$/.test(token)) return;
  try {
    const dir = dirname(file);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    let data = {};
    try { data = JSON.parse(readFileSync(file, "utf8")) || {}; } catch {}
    data[key] = token;
    writeFileSync(file, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
    chmodSync(file, 0o600);
  } catch {}
}

// npm installs the command as a link, so the file run is compared by where it really is.
function runDirectly() {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (runDirectly()) {
  main(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
