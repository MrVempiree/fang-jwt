import { test } from "node:test";
import assert from "node:assert/strict";
import { base64UrlDecode, parseJwt, analyzeJwt, buildSummary, formatDuration, isSensitiveKey } from "../jwt.js";

function b64url(text) {
  return Buffer.from(text, "utf-8").toString("base64")
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function makeToken(header, payload, signature = "c2ln") {
  return `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}.${signature}`;
}

const NOW = 1_800_000_000; // fixed reference time for deterministic tests

test("base64UrlDecode decodes unpadded base64url", () => {
  assert.equal(base64UrlDecode(b64url('{"alg":"HS256"}')), '{"alg":"HS256"}');
});

test("base64UrlDecode handles UTF-8 content", () => {
  assert.equal(base64UrlDecode(b64url("héllo ✓")), "héllo ✓");
});

test("base64UrlDecode rejects invalid characters", () => {
  assert.throws(() => base64UrlDecode("not valid!"), /base64url alphabet/);
});

test("parseJwt decodes header, payload and signature", () => {
  const token = makeToken({ alg: "RS256", typ: "JWT" }, { sub: "42" });
  const parsed = parseJwt(token);
  assert.equal(parsed.header.alg, "RS256");
  assert.equal(parsed.payload.sub, "42");
  assert.equal(parsed.signature, "c2ln");
});

test("parseJwt accepts a Bearer prefix", () => {
  const token = makeToken({ alg: "RS256" }, { sub: "42" });
  assert.equal(parseJwt(`Bearer ${token}`).payload.sub, "42");
});

test("parseJwt rejects malformed tokens", () => {
  assert.throws(() => parseJwt("only.two"), /3 dot-separated parts/);
  assert.throws(() => parseJwt(""), /No token/);
  assert.throws(() => parseJwt(`${b64url("not json")}.${b64url("{}")}.x`), /Header is not valid/);
  assert.throws(() => parseJwt(`${b64url("{}")}.${b64url("[1,2]")}.x`), /not an object/);
});

test("analyzeJwt flags alg=none as critical", () => {
  const token = makeToken({ alg: "none" }, { sub: "42", exp: NOW + 3600 }, "");
  const { findings } = analyzeJwt(token, NOW);
  assert.ok(findings.some((f) => f.severity === "critical" && /alg=none/.test(f.title)));
});

test("analyzeJwt flags a missing exp claim", () => {
  const token = makeToken({ alg: "RS256", typ: "JWT" }, { sub: "42", iss: "x", aud: "y" });
  const { findings, expiry } = analyzeJwt(token, NOW);
  assert.ok(findings.some((f) => /No expiry/.test(f.title)));
  assert.equal(expiry.status, "none");
});

test("analyzeJwt reports expired tokens", () => {
  const token = makeToken({ alg: "RS256", typ: "JWT" },
    { sub: "42", iss: "x", aud: "y", iat: NOW - 7200, exp: NOW - 3600 });
  const { findings, expiry } = analyzeJwt(token, NOW);
  assert.equal(expiry.status, "expired");
  assert.ok(findings.some((f) => /expired/i.test(f.title)));
});

test("analyzeJwt flags long-lived tokens and sensitive payload fields", () => {
  const token = makeToken({ alg: "HS256", typ: "JWT" },
    { sub: "42", password: "hunter2", iat: NOW, exp: NOW + 86400 * 365 });
  const { findings } = analyzeJwt(token, NOW);
  assert.ok(findings.some((f) => /Long-lived/.test(f.title)));
  assert.ok(findings.some((f) => f.severity === "high" && /Sensitive data/.test(f.title)));
});

test("analyzeJwt flags suspicious kid values", () => {
  const token = makeToken({ alg: "RS256", typ: "JWT", kid: "../../keys/dev.key" },
    { sub: "42", iss: "x", aud: "y", exp: NOW + 600 });
  const { findings } = analyzeJwt(token, NOW);
  assert.ok(findings.some((f) => /kid/.test(f.title)));
});

test("analyzeJwt gives a clean bill for a well-formed short-lived token", () => {
  const token = makeToken({ alg: "RS256", typ: "JWT", kid: "2026-key-1" },
    { sub: "42", iss: "https://auth.example.com", aud: "api.example.com", iat: NOW - 60, exp: NOW + 900 });
  const { findings, expiry } = analyzeJwt(token, NOW);
  assert.equal(expiry.status, "valid");
  assert.ok(!findings.some((f) => ["critical", "high", "medium"].includes(f.severity)));
});

test("analyzeJwt flags a future iat beyond clock-skew tolerance", () => {
  const token = makeToken({ alg: "RS256", typ: "JWT" },
    { sub: "42", iss: "x", aud: "y", iat: NOW + 3600, exp: NOW + 7200 });
  const { findings } = analyzeJwt(token, NOW);
  assert.ok(findings.some((f) => /Issued-at time is in the future/.test(f.title)));
});

test("analyzeJwt flags a future nbf", () => {
  const token = makeToken({ alg: "RS256", typ: "JWT" },
    { sub: "42", iss: "x", aud: "y", iat: NOW - 60, nbf: NOW + 3600, exp: NOW + 7200 });
  const { findings } = analyzeJwt(token, NOW);
  assert.ok(findings.some((f) => /not yet valid/.test(f.title)));
});

test("isSensitiveKey matches whole words, not substrings", () => {
  // The old substring check flagged "secretary"; it must not.
  assert.equal(isSensitiveKey("secretary"), false);
  assert.equal(isSensitiveKey("mysecret"), false);
  assert.equal(isSensitiveKey("pinball"), false);
  assert.equal(isSensitiveKey("hotpot"), false); // "otp" inside, no word boundary
  assert.equal(isSensitiveKey("otpService"), true); // "otp" IS a whole word here
  // Exact and word-boundary matches still flag.
  assert.equal(isSensitiveKey("secret"), true);
  assert.equal(isSensitiveKey("user_secret"), true);
  assert.equal(isSensitiveKey("passwordHash"), true);
  assert.equal(isSensitiveKey("apiKey"), true);
  assert.equal(isSensitiveKey("api_key"), true);
  assert.equal(isSensitiveKey("apikey"), true);
  assert.equal(isSensitiveKey("creditCard"), true);
  assert.equal(isSensitiveKey("socialSecurityNumber"), true);
  assert.equal(isSensitiveKey("private_key"), true);
  assert.equal(isSensitiveKey("sub"), false);
});

test("analyzeJwt does not flag a secretary field as sensitive", () => {
  const token = makeToken(
    { alg: "HS256" },
    { sub: "42", iss: "x", aud: "y", secretary: "Ms. Patel", exp: NOW + 600 });
  const { findings } = analyzeJwt(token, NOW);
  assert.ok(!findings.some((f) => /Sensitive data/.test(f.title)));
});

test("analyzeJwt parses string-typed exp/iat/nbf", () => {
  const token = makeToken(
    { alg: "HS256" },
    { sub: "42", iss: "x", aud: "y", iat: String(NOW - 60), exp: String(NOW + 600) });
  const { findings, expiry } = analyzeJwt(token, NOW);
  assert.equal(expiry.status, "valid");
  assert.ok(!findings.some((f) => /No expiry/.test(f.title)));

  const expired = makeToken(
    { alg: "HS256" },
    { sub: "42", iss: "x", aud: "y", iat: String(NOW - 7200), exp: String(NOW - 3600) });
  const expiredResult = analyzeJwt(expired, NOW);
  assert.equal(expiredResult.expiry.status, "expired");
  assert.ok(expiredResult.findings.some((f) => /expired/i.test(f.title)));

  const futureNbf = makeToken(
    { alg: "HS256" },
    { sub: "42", iss: "x", aud: "y", nbf: String(NOW + 3600), exp: String(NOW + 7200) });
  assert.ok(analyzeJwt(futureNbf, NOW).findings.some((f) => /not yet valid/.test(f.title)));

  // Non-numeric strings are still treated as missing, not as a crash.
  const garbage = makeToken(
    { alg: "HS256" },
    { sub: "42", iss: "x", aud: "y", exp: "soon" });
  const garbageResult = analyzeJwt(garbage, NOW);
  assert.equal(garbageResult.expiry.status, "none");
  assert.ok(garbageResult.findings.some((f) => /No expiry/.test(f.title)));
});

test("buildSummary states the signature was not verified", () => {
  const token = makeToken({ alg: "RS256", typ: "JWT" },
    { sub: "42", iss: "x", aud: "y", exp: NOW + 600 });
  const summary = buildSummary(analyzeJwt(token, NOW));
  assert.match(summary, /NOT verified/);
  assert.match(summary, /alg: RS256/);
});

test("formatDuration renders human-readable spans", () => {
  assert.equal(formatDuration(3661), "1h 1m 1s");
  assert.equal(formatDuration(-90), "-1m 30s");
  assert.equal(formatDuration(90061), "1d 1h 1m 1s");
});
