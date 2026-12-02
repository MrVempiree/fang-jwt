// fang-jwt — pure JWT decoding and weakness analysis.
// No verification is performed: decoding a JWT proves nothing about who
// issued it. Everything here is local string handling — no network calls.

const SINGLE_WORD_SENSITIVE_KEYS = new Set(
  ["password", "passwd", "pwd", "secret", "ssn", "pin", "otp", "cvv"],
);
const MULTI_WORD_SENSITIVE_KEYS = new Set(
  ["social_security", "credit_card", "card_number", "api_key", "private_key"],
);

/** Split a claim name into words on separators and camelCase boundaries,
 * so "apiKey" -> ["api", "key"] but "secretary" stays ["secretary"]. */
function splitKeyTokens(key) {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

/**
 * True when a payload claim name is a sensitive field. Matching is on
 * whole words, not substrings: "secretary" or "mysecret" are NOT flagged,
 * but "user_secret", "passwordHash", "apiKey" and "apikey" are.
 */
export function isSensitiveKey(rawKey) {
  if (typeof rawKey !== "string") return false;
  const lower = rawKey.toLowerCase();
  if (lower === "apikey") return true; // no separator to split on
  const tokens = splitKeyTokens(rawKey);
  if (tokens.some((token) => SINGLE_WORD_SENSITIVE_KEYS.has(token))) return true;
  const joined = tokens.join("_");
  return [...MULTI_WORD_SENSITIVE_KEYS].some((key) =>
    joined === key
    || joined.startsWith(`${key}_`)
    || joined.endsWith(`_${key}`)
    || joined.includes(`_${key}_`));
}

/** Parse a NumericDate claim: a finite number, or a numeric string
 * ("1735689600") as some issuers emit. Anything else is "missing". */
function asEpochSeconds(value) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (/^-?\d+(\.\d+)?$/.test(trimmed)) {
      const parsed = Number(trimmed);
      if (Number.isFinite(parsed)) return parsed;
    }
  }
  return null;
}

export function base64UrlDecode(segment) {
  if (typeof segment !== "string" || segment.length === 0) {
    throw new Error("Empty base64url segment.");
  }
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error("Segment contains characters outside the base64url alphabet.");
  }
  const base64 = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);

  let bytes;
  if (typeof Buffer !== "undefined") {
    bytes = Buffer.from(padded, "base64");
  } else {
    const binary = atob(padded);
    bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

export function parseJwt(token) {
  if (typeof token !== "string") {
    throw new Error("Token must be a string.");
  }
  const cleaned = token.trim().replace(/^Bearer\s+/i, "");
  if (!cleaned) {
    throw new Error("No token provided.");
  }
  const parts = cleaned.split(".");
  if (parts.length !== 3) {
    throw new Error(`A JWT has 3 dot-separated parts; found ${parts.length}.`);
  }

  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecode(parts[0]));
  } catch (err) {
    throw new Error(`Header is not valid base64url JSON: ${err.message}`);
  }
  try {
    payload = JSON.parse(base64UrlDecode(parts[1]));
  } catch (err) {
    throw new Error(`Payload is not valid base64url JSON: ${err.message}`);
  }
  if (header === null || typeof header !== "object" || Array.isArray(header)) {
    throw new Error("Header JSON is not an object.");
  }
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("Payload JSON is not an object.");
  }

  return { header, payload, signature: parts[2] };
}

function finding(severity, title, detail) {
  return { severity, title, detail };
}

export function analyzeJwt(token, nowSeconds = Math.floor(Date.now() / 1000)) {
  const { header, payload, signature } = parseJwt(token);
  const findings = [];

  const alg = typeof header.alg === "string" ? header.alg : null;
  if (!alg) {
    findings.push(finding("high", "Missing alg header",
      "The header does not declare a signing algorithm. Verifiers that guess or default the algorithm can be confused into accepting unsigned tokens."));
  } else if (alg.toLowerCase() === "none") {
    findings.push(finding("critical", "alg=none — unsigned token",
      "This token declares no signature algorithm. Any verifier that accepts alg=none will trust attacker-written claims. Reject none at the verifier and require a real signature."));
  } else if (alg === "HS256") {
    findings.push(finding("low", "HS256 (symmetric) signing",
      "HS256 security rests entirely on the shared secret's strength. Use a long random secret (256+ bits) and never reuse it across services."));
  }

  if (alg && alg.toLowerCase() !== "none" && !signature) {
    findings.push(finding("high", "Empty signature segment",
      "The header claims a signing algorithm but the signature part is empty. A correct verifier must reject this token."));
  }

  if (typeof header.kid === "string") {
    if (header.kid.includes("../") || header.kid.includes("..\\") ||
        header.kid.includes("'") || header.kid.includes(";") ||
        header.kid.includes("--")) {
      findings.push(finding("medium", "Suspicious kid header value",
        "The kid value contains path-traversal or SQL-looking characters. If the verifier uses kid to look up keys unsafely (file path or SQL query), this is an injection vector. Treat kid as untrusted input."));
    } else {
      findings.push(finding("info", "kid header present",
        "A key ID is present. Ensure the verifier resolves it against a fixed key set and never uses it as a file path or query fragment."));
    }
  }

  if (!header.typ) {
    findings.push(finding("low", "Missing typ header",
      "No token type is declared. Setting typ (and checking it) helps prevent tokens being replayed across different purposes."));
  }

  const exp = asEpochSeconds(payload.exp);
  const iat = asEpochSeconds(payload.iat);
  const nbf = asEpochSeconds(payload.nbf);

  if (exp === null) {
    findings.push(finding("medium", "No expiry (exp) claim",
      "This token never expires on its own. If it leaks, it stays valid until the signing key rotates. Add a short exp and use refresh rotation for long sessions."));
  } else if (exp <= nowSeconds) {
    findings.push(finding("medium", "Token is expired",
      "The exp time is in the past. A correct verifier must reject this token now."));
  }

  if (exp !== null && iat !== null && exp > iat) {
    const lifetimeDays = (exp - iat) / 86400;
    if (lifetimeDays > 30) {
      findings.push(finding("medium", "Long-lived token",
        `Lifetime is about ${Math.round(lifetimeDays)} days. Long-lived bearer tokens widen the damage window if stolen; prefer minutes-to-hours plus refresh tokens.`));
    } else if (lifetimeDays > 7) {
      findings.push(finding("low", "Token lifetime over a week",
        `Lifetime is about ${Math.round(lifetimeDays)} days. Consider shortening it and relying on refresh rotation.`));
    }
  }

  if (nbf !== null && nbf > nowSeconds) {
    findings.push(finding("low", "Token not yet valid (nbf)",
      "The nbf time is in the future; the token should not be accepted yet."));
  }
  if (iat !== null && iat > nowSeconds + 300) {
    findings.push(finding("low", "Issued-at time is in the future",
      "iat is ahead of the current time by more than clock-skew tolerance, which can indicate a forged or misconfigured issuer."));
  }

  const sensitiveHits = Object.keys(payload).filter((k) => isSensitiveKey(k));
  if (sensitiveHits.length > 0) {
    findings.push(finding("high", "Sensitive data in payload",
      `Payload appears to carry sensitive field(s): ${sensitiveHits.join(", ")}. JWT payloads are only base64-encoded — anyone holding the token can read them. Keep secrets server-side.`));
  }

  if (!payload.iss) {
    findings.push(finding("info", "No issuer (iss) claim",
      "Without iss, a verifier cannot confirm which authority minted the token. Pin and check the expected issuer."));
  }
  if (!payload.aud) {
    findings.push(finding("info", "No audience (aud) claim",
      "Without aud, a token minted for one service may be replayed against another. Set and verify the audience."));
  }

  const roleValue = String(payload.role ?? payload.roles ?? "").toLowerCase();
  if (roleValue.includes("admin") || payload.isAdmin === true || payload.admin === true) {
    findings.push(finding("info", "Privileged role claim present",
      "The payload asserts an admin-level role. Authorization must be enforced server-side from verified claims — never trust a decoded-but-unverified token like this view."));
  }

  const expiry = exp === null
    ? { status: "none", secondsRemaining: null }
    : exp <= nowSeconds
      ? { status: "expired", secondsRemaining: exp - nowSeconds }
      : { status: "valid", secondsRemaining: exp - nowSeconds };

  return { header, payload, signaturePresent: Boolean(signature), findings, expiry };
}

export function formatDuration(totalSeconds) {
  const sign = totalSeconds < 0 ? "-" : "";
  let rest = Math.abs(Math.floor(totalSeconds));
  const days = Math.floor(rest / 86400); rest %= 86400;
  const hours = Math.floor(rest / 3600); rest %= 3600;
  const minutes = Math.floor(rest / 60);
  const seconds = rest % 60;
  const parts = [];
  if (days) parts.push(`${days}d`);
  if (hours) parts.push(`${hours}h`);
  if (minutes) parts.push(`${minutes}m`);
  parts.push(`${seconds}s`);
  return sign + parts.join(" ");
}

export function buildSummary(analysis) {
  const { header, payload, signaturePresent, findings, expiry } = analysis;
  const lines = [];
  lines.push("fang-jwt summary (decoded only — signature NOT verified)");
  lines.push(`alg: ${header.alg ?? "(missing)"}  typ: ${header.typ ?? "(missing)"}  signature present: ${signaturePresent ? "yes" : "no"}`);
  if (payload.sub !== undefined) lines.push(`sub: ${payload.sub}`);
  if (payload.iss !== undefined) lines.push(`iss: ${payload.iss}`);
  if (payload.aud !== undefined) lines.push(`aud: ${Array.isArray(payload.aud) ? payload.aud.join(", ") : payload.aud}`);
  if (expiry.status === "none") lines.push("expiry: none (no exp claim)");
  else lines.push(`expiry: ${expiry.status} (${formatDuration(expiry.secondsRemaining)})`);
  if (findings.length === 0) {
    lines.push("findings: none from the built-in checks");
  } else {
    lines.push(`findings: ${findings.length}`);
    for (const f of findings) lines.push(`- [${f.severity}] ${f.title}`);
  }
  return lines.join("\n");
}
