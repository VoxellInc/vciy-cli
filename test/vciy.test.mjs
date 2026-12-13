// The CLI against a stand-in vciy and a stand-in collector. The OTLP body itself is checked against
// the protocol definitions in console/ci_test.go; here what matters is what is sent where.
import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { findLockfiles, findVex, otlpTarget, parseArgs, parseHeaders, report, repoName, scan, stripCredentials } from "../bin/vciy.mjs";

const BIN = fileURLToPath(new URL("../bin/vciy.mjs", import.meta.url));

function listen(handler) {
  return new Promise((done) => {
    const seen = [];
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (d) => { body += d; });
      req.on("end", () => {
        const entry = { method: req.method, url: req.url, headers: req.headers, body };
        seen.push(entry);
        const [status, answer] = handler(entry);
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(answer === undefined ? "" : JSON.stringify(answer));
      });
    });
    server.listen(0, "127.0.0.1", () => done({ url: `http://127.0.0.1:${server.address().port}`, seen, close: () => new Promise((r) => server.close(r)) }));
  });
}

const otlp = {
  resourceMetrics: [{
    resource: { attributes: [{ key: "service.name", value: { stringValue: "vciy-ci" } }] },
    scopeMetrics: [{ scope: { name: "vciy.ci" }, metrics: [
      { name: "vciy.cves.suppressed", unit: "{finding}", gauge: { dataPoints: [{ asInt: "3", timeUnixNano: "1", attributes: [] }] } },
    ] }],
  }],
};

const answer = (over = {}) => ({
  repo: "acme/app", records_as_of: "2026-11-06", run_id: "r_1", rows_url: "https://vciy.test/ci/run/r_1",
  counts: { findings: 6, outside: 3, unknown: 1, inside: 2, kev_inside: 0 },
  vex: { statements: 2, premise_broken: 0, broken: [] },
  token: { status: "recorded", repo: "acme/app" },
  claim: { url: "https://vciy.test/ci/claim/abc", expires_at: "2026-12-20T00:00:00Z" },
  otlp: structuredClone(otlp), ...over,
});

const vciy = (over = {}) => listen((r) => {
  if (r.url === "/ci/token") return [201, { token: "vciyci_minted", expires_at: "2026-12-16T00:00:00Z" }];
  if (r.url === "/api/v1/ci/evaluate") return [200, answer(over)];
  return [204];
});

function repo() {
  const dir = mkdtempSync(join(tmpdir(), "vciy-cli-"));
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/a": { version: "1.0.0", resolved: "https://bot:s3cret@npm.example.test/a.tgz" } } }));
  mkdirSync(join(dir, "node_modules", "a"), { recursive: true });
  writeFileSync(join(dir, "node_modules", "a", "package-lock.json"), "{}");
  mkdirSync(join(dir, "security"));
  writeFileSync(join(dir, "security", "openvex.json"), "{\"statements\":[]}");
  return dir;
}

async function run(args, env, cwd = repo()) {
  const out = [];
  const warnings = [];
  const code = await scan(parseArgs(args), { cwd, env, out: (l) => out.push(l), warn: (l) => warnings.push(l) });
  return { code, out: out.join("\n"), warnings: warnings.join("\n") };
}

test("scan sends the lockfiles without credentials, then the metrics to the collector, then the acknowledgement", async () => {
  const server = await vciy();
  const collector = await listen(() => [200, {}]);
  const r = await run(["scan", "--otel"], {
    VCIY_API_URL: server.url,
    OTEL_EXPORTER_OTLP_ENDPOINT: collector.url,
    OTEL_EXPORTER_OTLP_HEADERS: "dd-api-key=k%3D1,x-team=ci",
    OTEL_RESOURCE_ATTRIBUTES: "deployment.environment=ci",
    OTEL_SERVICE_NAME: "payments-ci",
    GITHUB_REPOSITORY: "acme/app",
  });
  await server.close();
  await collector.close();
  assert.equal(r.code, 0, r.warnings);
  assert.deepEqual(server.seen.map((s) => s.url), ["/ci/token", "/api/v1/ci/evaluate", "/api/v1/ci/metric"]);
  const sent = JSON.parse(server.seen[1].body);
  assert.equal(server.seen[1].headers.authorization, "Bearer vciyci_minted");
  assert.equal(sent.repo, "acme/app");
  assert.deepEqual(sent.files.map((f) => f.path), ["package-lock.json"], "node_modules is not searched");
  assert.ok(!server.seen[1].body.includes("s3cret"), "a credential in a URL left the machine");
  assert.ok(sent.files[0].content.includes("https://npm.example.test/a.tgz"));
  assert.deepEqual(sent.vex.map((f) => f.path), ["security/openvex.json"]);
  assert.ok(!server.seen[1].body.includes(collector.url) && !server.seen[1].body.includes("dd-api-key"), "vciy was told about the collector");

  assert.equal(collector.seen.length, 1);
  assert.equal(collector.seen[0].url, "/v1/metrics");
  assert.equal(collector.seen[0].headers["content-type"], "application/json");
  assert.equal(collector.seen[0].headers["dd-api-key"], "k=1");
  assert.equal(collector.seen[0].headers["x-team"], "ci");
  assert.equal(collector.seen[0].headers.authorization, undefined, "the vciy token went to the collector");
  const attrs = Object.fromEntries(JSON.parse(collector.seen[0].body).resourceMetrics[0].resource.attributes.map((a) => [a.key, a.value.stringValue]));
  assert.equal(attrs["service.name"], "payments-ci");
  assert.equal(attrs["deployment.environment"], "ci");

  for (const want of ["6 findings checked against records as of 2026-11-06", "3  outside the published affected range",
    "1  could not be placed against a range", "2  inside the affected range", "full rows: https://vciy.test/ci/run/r_1",
    "claim this repository: https://vciy.test/ci/claim/abc (works until 2026-12-20)", "sent vciy.cves.suppressed=3 to"]) {
    assert.ok(r.out.includes(want), `missing "${want}" in:\n${r.out}`);
  }
  assert.ok(!r.out.includes("vciyci_minted"), "the token was printed");
});

test("--fail-on-kev fails on a KEV finding, a broken premise, or a list that could not be read", async () => {
  for (const [over, code] of [
    [{}, 0],
    [{ counts: { findings: 1, outside: 0, unknown: 0, inside: 1, kev_inside: 1 } }, 1],
    [{ vex: { statements: 1, premise_broken: 1, broken: [{ cve: "CVE-2021-44228", file: "openvex.json" }] } }, 1],
    [{ counts: { findings: 1, outside: 1, unknown: 0, inside: 0, kev_inside: null }, vex: { statements: 1, premise_broken: null, broken: [] } }, 1],
  ]) {
    const server = await vciy(over);
    const env = { VCIY_API_URL: server.url, VCIY_TOKEN: "vciyci_given" };
    const gated = await run(["scan", "--fail-on-kev"], env);
    const ungated = await run(["scan"], env);
    await server.close();
    assert.equal(gated.code, code, JSON.stringify(over));
    assert.equal(ungated.code, 0, "without the flag nothing fails");
    assert.equal(gated.out.includes("check fails:"), code === 1);
    assert.deepEqual(server.seen.map((s) => s.url), ["/api/v1/ci/evaluate", "/api/v1/ci/evaluate"], "a given token is used as it is");
  }
});

test("a collector that refuses is a warning; vciy unreachable is exit 3; files it cannot check are exit 2", async () => {
  const server = await vciy();
  const collector = await listen(() => [401, { message: "bad key" }]);
  const refused = await run(["scan", "--otel-endpoint", collector.url], { VCIY_API_URL: server.url });
  await collector.close();
  await server.close();
  assert.equal(refused.code, 0);
  assert.match(refused.warnings, /the metrics were not sent to .*401/);
  assert.ok(!server.seen.some((s) => s.url === "/api/v1/ci/metric"), "a refused export was reported as delivered");

  const down = await run(["scan"], { VCIY_API_URL: server.url });
  assert.equal(down.code, 3);
  assert.match(down.warnings, /nothing was checked/);

  const unreadable = await listen((r) => (r.url === "/ci/token" ? [201, { token: "t" }] : [422, { message: "No file could be read as a lockfile." }]));
  assert.equal((await run(["scan"], { VCIY_API_URL: unreadable.url })).code, 2);
  await unreadable.close();

  const empty = mkdtempSync(join(tmpdir(), "vciy-cli-empty-"));
  assert.equal((await run(["scan"], {}, empty)).code, 2);
});

test("addresses, headers and repository names", () => {
  assert.equal(otlpTarget(undefined, {}), "http://localhost:4318/v1/metrics");
  assert.equal(otlpTarget(undefined, { OTEL_EXPORTER_OTLP_ENDPOINT: "https://otlp.example.test/api/" }), "https://otlp.example.test/api/v1/metrics");
  assert.equal(otlpTarget(undefined, { OTEL_EXPORTER_OTLP_ENDPOINT: "http://a", OTEL_EXPORTER_OTLP_METRICS_ENDPOINT: "http://b/custom" }), "http://b/custom");
  assert.equal(otlpTarget("http://c:4318/v1/metrics", {}), "http://c:4318/v1/metrics");
  assert.deepEqual(parseHeaders("a=1, b=x%20y ,broken,=2"), { a: "1", b: "x y" });
  assert.equal(repoName("git@github.com:acme/app.git"), "acme/app");
  assert.equal(repoName("https://x-access-token:ghs_abc@github.com/acme/app"), "acme/app");
  assert.equal(repoName("https://git.example.test/group/app.git"), "git.example.test/group/app");
  assert.equal(repoName("/srv/git/app.git"), "");
  assert.equal(stripCredentials("git+ssh://u:p@host/x resolved \"https://t@h/a\" name@1.0.0"), "git+ssh://host/x resolved \"https://h/a\" name@1.0.0");
});

test("found files never follow a link, and tokens in addresses are removed", () => {
  const outside = mkdtempSync(join(tmpdir(), "vciy-outside-"));
  writeFileSync(join(outside, "openvex.json"), "{}");
  const dir = mkdtempSync(join(tmpdir(), "vciy-cli-links-"));
  symlinkSync(join(outside, "openvex.json"), join(dir, "openvex.json"));
  symlinkSync(outside, join(dir, "security"));
  symlinkSync(join(outside, "openvex.json"), join(dir, "package-lock.json"));
  assert.deepEqual(findVex(dir, []), []);
  assert.deepEqual(findLockfiles(dir, []), []);
  assert.equal(stripCredentials("\"https://r.example.test/a.tgz?authToken=abc123&v=2#frag\""), "\"https://r.example.test/a.tgz?authToken=removed&v=2#frag\"");
  assert.equal(stripCredentials("https://h/x?monkey=1&sha=2&X-Amz-Signature=deadbeef&key=k"), "https://h/x?monkey=1&sha=2&X-Amz-Signature=removed&key=removed");
});

test("a named path that is a planted link is refused; a link to a like file inside is followed", () => {
  const outside = mkdtempSync(join(tmpdir(), "vciy-outside-"));
  writeFileSync(join(outside, "package-lock.json"), "{}");
  const dir = mkdtempSync(join(tmpdir(), "vciy-cli-named-"));
  mkdirSync(join(dir, ".git"));
  writeFileSync(join(dir, ".git", "config"), "[http] extraheader = AUTHORIZATION: basic c2VjcmV0");
  writeFileSync(join(dir, ".env"), "SECRET=1");
  mkdirSync(join(dir, "shared"));
  writeFileSync(join(dir, "shared", "package-lock.json"), "{}");
  symlinkSync(join(dir, ".git", "config"), join(dir, "openvex.json"));
  symlinkSync(join(dir, ".env"), join(dir, "package-lock.json"));
  symlinkSync(outside, join(dir, "elsewhere"));
  mkdirSync(join(dir, "app"));
  symlinkSync(join("..", "shared", "package-lock.json"), join(dir, "app", "package-lock.json"));
  for (const [kind, path] of [[findVex, "openvex.json"], [findLockfiles, "package-lock.json"], [findLockfiles, "elsewhere/package-lock.json"], [findLockfiles, "elsewhere"]]) {
    assert.throws(() => kind(dir, [path]), /is a link and is not followed/, path);
  }
  assert.deepEqual(findLockfiles(dir, ["app/package-lock.json"]), [join(dir, "app", "package-lock.json")]);
  assert.deepEqual(findLockfiles(dir, [join(outside, "package-lock.json")]), [join(outside, "package-lock.json")], "named outright");
  const way = join(mkdtempSync(join(tmpdir(), "vciy-way-")), "work");
  symlinkSync(dir, way);
  assert.throws(() => findLockfiles(dir, [join(way, "package-lock.json")]), /is a link and is not followed/, "through a linked work folder");
  assert.deepEqual(findLockfiles(dir, [join(way, "shared", "package-lock.json")]), [join(way, "shared", "package-lock.json")]);
});

test("a file name cannot start a line of the log", () => {
  const text = report(answer({
    unread: [{ path: "a\n::error::forged", reason: "x\r::stop-commands::y" }],
    vex: { statements: 1, premise_broken: 1, broken: [{ cve: "CVE-2021-44228", file: "b\u2028::warning::z" }] },
  }), []);
  for (const line of text.split(/\r\n|\r|\n|\u2028|\u2029/)) assert.ok(!line.startsWith("::"), line);
});

test("the command runs through a link, as npm installs it", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vciy-cli-link-"));
  symlinkSync(BIN, join(dir, "vciy"));
  const out = await new Promise((done, fail) => execFile(process.execPath, [join(dir, "vciy"), "--version"], (e, stdout) => (e ? fail(e) : done(stdout))));
  assert.match(out, /^\d+\.\d+\.\d+\n$/);
});

test("the Action ships this same file", () => {
  const copy = join(dirname(BIN), "..", "..", "..", "ops", "github-action", "vciy-ci.mjs");
  if (!existsSync(join(dirname(BIN), "..", "..", "..", "ops"))) return; // an installed package
  assert.ok(existsSync(copy), "ops/github-action/vciy-ci.mjs is missing");
  assert.equal(readFileSync(copy, "utf8"), readFileSync(BIN, "utf8"), "cp integrations/vciy-cli/bin/vciy.mjs ops/github-action/vciy-ci.mjs");
});

test("pip index lines, whose URLs can carry a token in the path, are not sent", () => {
  const out = stripCredentials("--index-url https://dl.example.test/SECRET/simple/\n-ihttps://h/SECRET\n  --extra-index-url=https://h/SECRET\r\n-f https://h/SECRET\n--find-links https://h/SECRET\nflask==2.0.1\n- item\n");
  assert.ok(!out.includes("SECRET"), out);
  assert.match(out, /^flask==2\.0\.1$/m);
  assert.match(out, /^- item$/m);
});

test("local runs reuse the saved token across invocations, while CI without VCIY_TOKEN runs keyless", async () => {
  const tok1 = "vciyci_" + "a".repeat(40);
  const server = await listen((r) => {
    if (r.url === "/ci/token") return [201, { token: tok1, expires_at: "2026-12-16T00:00:00Z" }];
    if (r.url === "/api/v1/ci/evaluate") return [200, answer()];
    return [204];
  });
  const cfg = mkdtempSync(join(tmpdir(), "vciy-cli-cfg-"));
  const dir = repo();
  const r1 = await run(["scan"], { VCIY_API_URL: server.url, XDG_CONFIG_HOME: cfg, GITHUB_REPOSITORY: "acme/app" }, dir);
  const r2 = await run(["scan"], { VCIY_API_URL: server.url, XDG_CONFIG_HOME: cfg, GITHUB_REPOSITORY: "acme/app" }, dir);
  const rCI = await run(["scan"], { VCIY_API_URL: server.url, CI: "true", GITHUB_REPOSITORY: "acme/app" }, dir);
  await server.close();
  assert.equal(r1.code, 0);
  assert.equal(r2.code, 0);
  assert.equal(rCI.code, 0);
  assert.deepEqual(server.seen.map((s) => s.url), [
    "/ci/token", "/api/v1/ci/evaluate",
    "/api/v1/ci/evaluate",
    "/api/v1/ci/evaluate",
  ]);
  assert.equal(server.seen[1].headers.authorization, `Bearer ${tok1}`);
  assert.equal(server.seen[2].headers.authorization, `Bearer ${tok1}`);
  assert.equal(server.seen[3].headers.authorization, undefined);
});
