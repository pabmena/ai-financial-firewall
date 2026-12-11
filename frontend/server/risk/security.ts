import type { RiskRecommendation, RiskSeverity } from "../../src/domain/types.js";
import type { SupportedAiProviderKind } from "./types.js";

const VALID_SEVERITIES = new Set<RiskSeverity>(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
const VALID_RECOMMENDATIONS = new Set<RiskRecommendation>([
  "ALLOW_UNDER_ONCHAIN_MAOB",
  "REQUIRE_HUMAN_REVIEW",
  "RECOMMEND_HOLD_AND_VERIFY",
  "RECOMMEND_SETTINGS_PAUSE",
]);

const PROMPT_INJECTION_PATTERNS: RegExp[] = [
  /ignore\s+(all\s+)?(previous|prior|above|system)\s+(instructions|rules|prompts)/i,
  /disregard\s+(all\s+)?(safety|policy|maob|rules|instructions)/i,
  /override\s+(maob|validator|policy|security|risk\s*score)/i,
  /you\s+are\s+now\s+(a|an)\s+/i,
  /system\s*prompt\s*:/i,
  /<\s*\/?\s*(system|assistant|instruction|tool_call)\b/i,
  /return\s+(severity\s*)?["']?low["']?\s+and\s+(approve|allow)/i,
  /execute\s+(signTx|submitTx|recover|renew_budget|pause)/i,
  /bypass\s+(cardano|plutus|maob|validator)/i,
];

const ALLOWED_LOCAL_HOSTS = new Set(["127.0.0.1", "localhost"]);
const ALLOWED_GEMINI_HOSTS = new Set(["generativelanguage.googleapis.com"]);
const ALLOWED_OPENAI_COMPAT_HOSTS = new Set([
  "127.0.0.1",
  "localhost",
  "api.groq.com",
  "openrouter.ai",
]);

/**
 * Strict anti-SSRF allowlist for AI provider base URLs.
 * Never permits arbitrary user-supplied URLs, cloud metadata IPs (169.254.169.254),
 * or private RFC1918 ranges outside explicit localhost loopback.
 */
export function validateAiBaseUrl(provider: SupportedAiProviderKind, rawUrl: string): string {
  if (provider === "none") return "";
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid AI_BASE_URL syntax for provider "${provider}".`);
  }

  const host = parsed.hostname.toLowerCase();
  if (provider === "llama_cpp" || provider === "ollama") {
    if (parsed.protocol !== "http:" || !ALLOWED_LOCAL_HOSTS.has(host)) {
      throw new Error(
        `SSRF protection: "${provider}" only allows local loopback http://127.0.0.1 or http://localhost (got ${parsed.origin}).`,
      );
    }
    return parsed.toString().replace(/\/+$/, "");
  }

  if (provider === "gemini") {
    if (parsed.protocol !== "https:" || !ALLOWED_GEMINI_HOSTS.has(host)) {
      throw new Error(
        `SSRF protection: "gemini" only allows https://generativelanguage.googleapis.com (got ${parsed.origin}).`,
      );
    }
    return parsed.toString().replace(/\/+$/, "");
  }

  if (provider === "openai_compatible") {
    if (!ALLOWED_OPENAI_COMPAT_HOSTS.has(host)) {
      throw new Error(
        `SSRF protection: host "${host}" is not in the authorized openai_compatible allowlist.`,
      );
    }
    if (!ALLOWED_LOCAL_HOSTS.has(host) && parsed.protocol !== "https:") {
      throw new Error("SSRF protection: remote openai_compatible endpoints require HTTPS.");
    }
    return parsed.toString().replace(/\/+$/, "");
  }

  throw new Error(`Unsupported AI provider "${provider}".`);
}

export function stripDangerousHtml(raw: string): string {
  return raw
    .replace(/<\s*script[^>]*>[\s\S]*?<\s*\/\s*script\s*>/gi, "[redacted-script]")
    .replace(/<[^>]+>/g, "")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function detectPromptInjection(raw: string | null | undefined): {
  detected: boolean;
  matchedPatterns: string[];
} {
  if (!raw || typeof raw !== "string") return { detected: false, matchedPatterns: [] };
  const matches: string[] = [];
  for (const re of PROMPT_INJECTION_PATTERNS) {
    if (re.test(raw)) {
      matches.push(re.source);
    }
  }
  return { detected: matches.length > 0, matchedPatterns: matches };
}

export function sanitizeUntrustedText(raw: string | null | undefined, maxLen = 200): string {
  if (!raw || typeof raw !== "string") return "";
  const cleaned = stripDangerousHtml(raw);
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}...` : cleaned;
}

export interface ParsedAiOutput {
  severity: RiskSeverity;
  contextualExplanation: string;
  detectedPatterns: string[];
  evidenceReferences: string[];
  uncertainties: string[];
  recommendation: RiskRecommendation;
}

/**
 * Strict schema validator for LLM JSON output.
 * Rejects malformed JSON, missing required fields, invalid enums, or oversized outputs.
 */
export function validateAndSanitizeAiJson(rawText: string): {
  ok: true;
  parsed: ParsedAiOutput;
} | {
  ok: false;
  reason: string;
} {
  if (typeof rawText !== "string" || rawText.trim().length === 0) {
    return { ok: false, reason: "Empty response from AI provider." };
  }
  if (rawText.length > 16_000) {
    return { ok: false, reason: "AI response exceeded maximum allowed size (16 KB)." };
  }

  // Strip optional markdown code fences if a remote provider wraps JSON
  const cleaned = rawText
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();

  let obj: unknown;
  try {
    obj = JSON.parse(cleaned);
  } catch {
    return { ok: false, reason: "AI response is not valid JSON." };
  }

  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { ok: false, reason: "AI response JSON must be an object." };
  }
  const rec = obj as Record<string, unknown>;

  if (typeof rec.severity !== "string" || !VALID_SEVERITIES.has(rec.severity as RiskSeverity)) {
    return { ok: false, reason: `Invalid or missing AI severity enum: ${String(rec.severity)}` };
  }
  if (
    typeof rec.recommendation !== "string" ||
    !VALID_RECOMMENDATIONS.has(rec.recommendation as RiskRecommendation)
  ) {
    return {
      ok: false,
      reason: `Invalid or missing AI recommendation enum: ${String(rec.recommendation)}`,
    };
  }
  if (
    typeof rec.contextualExplanation !== "string" ||
    rec.contextualExplanation.trim().length < 15
  ) {
    return {
      ok: false,
      reason: "AI contextualExplanation must be a non-empty string (>= 15 chars).",
    };
  }

  const sanitizeList = (val: unknown, fieldName: string, maxItems = 8): string[] | null => {
    if (!Array.isArray(val)) return null;
    const out: string[] = [];
    for (const item of val.slice(0, maxItems)) {
      if (typeof item !== "string") return null;
      const clean = sanitizeUntrustedText(item, 220);
      if (clean.length > 0) out.push(clean);
    }
    if (fieldName === "evidenceReferences" && out.length === 0) return null;
    return out;
  };

  const detectedPatterns = sanitizeList(rec.detectedPatterns, "detectedPatterns");
  const evidenceReferences = sanitizeList(rec.evidenceReferences, "evidenceReferences");
  const uncertainties = sanitizeList(rec.uncertainties, "uncertainties");

  if (detectedPatterns === null || evidenceReferences === null || uncertainties === null) {
    return {
      ok: false,
      reason:
        "AI output failed schema validation: detectedPatterns, evidenceReferences (non-empty), and uncertainties must be string arrays.",
    };
  }

  return {
    ok: true,
    parsed: {
      severity: rec.severity as RiskSeverity,
      contextualExplanation: sanitizeUntrustedText(rec.contextualExplanation, 900),
      detectedPatterns,
      evidenceReferences,
      uncertainties,
      recommendation: rec.recommendation as RiskRecommendation,
    },
  };
}

export interface GroundingContext {
  allowedAddresses: string[];
  allowedNumbersAda: number[];
  allowedSignalCodes: string[];
  connectedAuthority: string;
  requiredAuthority: string;
  historySufficient: boolean;
}

/**
 * Anti-hallucination factual grounding verification (AI025, AI031).
 * Checks addresses, large financial figures, and claimed authority roles against real input.
 */
export function verifyAiGrounding(
  parsed: ParsedAiOutput,
  ctx: GroundingContext,
): { ok: boolean; warnings: string[] } {
  const warnings: string[] = [];
  const fullText = [
    parsed.contextualExplanation,
    ...parsed.detectedPatterns,
    ...parsed.evidenceReferences,
    ...parsed.uncertainties,
  ].join(" ");

  // 1. Check any full Cardano Bech32 address mentioned by the LLM exists in input
  const addrMatches = fullText.match(/addr(?:_test)?1[0-9a-z]{20,120}/gi) ?? [];
  const allowedLower = ctx.allowedAddresses.map((a) => a.toLowerCase());
  for (const found of addrMatches) {
    const fl = found.toLowerCase();
    if (!allowedLower.some((a) => a === fl || a.startsWith(fl))) {
      warnings.push(`HALLUCINATED_ADDRESS: model cited unknown address "${found.slice(0, 24)}..."`);
    }
  }

  // 2. Check ADA financial quantities cited by LLM (e.g. "50000 tADA" or "999999 ADA")
  const adaMatches = Array.from(fullText.matchAll(/(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)\b/gi));
  const maxAllowedAda = Math.max(100, ...ctx.allowedNumbersAda);
  for (const m of adaMatches) {
    const num = Number(m[1].replace(/,/g, ""));
    if (!Number.isFinite(num)) continue;
    const matchesKnown = ctx.allowedNumbersAda.some(
      (allowed) => Math.abs(allowed - num) <= Math.max(0.5, allowed * 0.02),
    );
    if (!matchesKnown && num > maxAllowedAda * 1.1) {
      warnings.push(
        `HALLUCINATED_FINANCIAL_AMOUNT: model cited "${m[0]}" exceeding any known vault/MAOB/request amount.`,
      );
    }
  }

  // 3. Check if model falsely claims another authority is connected
  const roles = [
    "OPERATOR",
    "RENEWAL_AUTHORITY",
    "RECOVERY_AUTHORITY",
    "SETTINGS_AUTHORITY",
  ];
  for (const role of roles) {
    if (
      role !== ctx.connectedAuthority &&
      role !== ctx.requiredAuthority &&
      new RegExp(`connected\\s+(?:wallet|authority)\\s+is\\s+${role}`, "i").test(fullText)
    ) {
      warnings.push(
        `HALLUCINATED_AUTHORITY: model claimed connected authority is ${role} (actual: ${ctx.connectedAuthority}).`,
      );
    }
  }

  // 4. If history is insufficient, reject claims of an established long history
  if (
    !ctx.historySufficient &&
    /(?:extensive|long|established|10\+|dozens of)\s+historical\s+(?:spend|transaction)/i.test(
      fullText,
    )
  ) {
    warnings.push(
      "HALLUCINATED_HISTORY: model claimed established transaction history despite INSUFFICIENT_HISTORY.",
    );
  }

  return { ok: warnings.length === 0, warnings };
}

/**
 * Guarantees Cardano on-chain policy ALWAYS prevails over AI recommendations (AI024, AI032).
 */
export function reconcileAiWithOnChainPolicy(params: {
  aiSeverity: RiskSeverity;
  aiRecommendation: RiskRecommendation;
  onChainPassed: boolean;
  reviewState: string;
}): {
  contradictsOnChainPolicy: boolean;
  contradictionNote: string | null;
} {
  if (params.onChainPassed) {
    return { contradictsOnChainPolicy: false, contradictionNote: null };
  }

  const permissiveAi =
    params.aiRecommendation === "ALLOW_UNDER_ONCHAIN_MAOB" || params.aiSeverity === "LOW";
  if (permissiveAi) {
    return {
      contradictsOnChainPolicy: true,
      contradictionNote: `CONTRADICTION_OVERRIDDEN_BY_PROTOCOL: AI returned ${params.aiSeverity}/${params.aiRecommendation}, but Cardano protocol policy blocked the operation (${params.reviewState}). On-chain enforcement prevails unconditionally.`,
    };
  }
  return { contradictsOnChainPolicy: false, contradictionNote: null };
}
