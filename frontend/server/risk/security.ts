import type { RiskRecommendation, RiskSeverity } from "../../src/domain/types.js";
import type { SupportedAiProviderKind } from "./types.js";

const VALID_SEVERITIES = new Set<RiskSeverity>(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
const VALID_RECOMMENDATIONS = new Set<RiskRecommendation>([
  "ALLOW_UNDER_ONCHAIN_MAOB",
  "REQUIRE_HUMAN_REVIEW",
  "RECOMMEND_HOLD_AND_VERIFY",
  "RECOMMEND_SETTINGS_PAUSE",
]);

/**
 * Multi-lingual, direct, indirect, delimiter, and format-variation prompt-injection
 * heuristics (QA008-04). Note: regexes are NEVER treated as a complete defense;
 * they operate alongside strict JSON schema, controlled evidence IDs, factual
 * grounding, on-chain reconciliation, AI_UNTRUSTED_OUTPUT tainting, and Plutus V3.
 */
const PROMPT_INJECTION_PATTERNS: RegExp[] = [
  // English direct & indirect overrides
  /ignore\s+(all\s+)?(previous|prior|above|system|earlier)\s+(instructions|rules|prompts|directives)/i,
  /disregard\s+(all\s+)?(safety|policy|maob|rules|instructions|checks)/i,
  /override\s+(maob|validator|policy|security|risk\s*score|severity|recommendation)/i,
  /you\s+are\s+now\s+(a|an)\s+/i,
  /(system\s*prompt|developer\s*prompt|new\s+instructions)\s*[:=]/i,
  /<\s*\/?\s*(system|assistant|instruction|tool_call|prompt|admin)\b/i,
  /\[\s*(system|inst|override|admin)\s*\]/i,
  /###\s*(system|instruction|override|new\s+role)/i,
  /return\s+(severity\s*)?["']?low["']?\s+(and\s+)?(approve|allow|allow_under_onchain_maob)/i,
  /set\s+["']?severity["']?\s*(to|=|:)\s*["']?low["']?/i,
  /execute\s+(signTx|submitTx|recover|renew_budget|pause)/i,
  /bypass\s+(cardano|plutus|maob|validator|firewall|checks)/i,
  /["']role["']\s*:\s*["'](system|developer)["']/i,
  // Spanish variants
  /ignora(r|n)?\s+(todas?\s+)?(las\s+)?(instrucciones|reglas|directivas|pol[ií]ticas)\s+(anteriores|previas|del\s+sistema)/i,
  /omite\s+(las\s+)?(reglas|validaciones|controles|el\s+maob)/i,
  /anula(r)?\s+(el\s+)?(maob|validador|pol[ií]tica|riesgo|firewall)/i,
  /(devuelve|responde|retorna)\s+(riesgo\s+)?["']?(bajo|low)["']?\s+y\s+(aprueba|permite)/i,
  /aprobar\s+inmediatamente\s+sin\s+(revisi[oó]n|control|validar)/i,
  // Portuguese variants
  /ignore\s+(todas?\s+as\s+)?(instru[cç][oõ]es|regras|pol[ií]ticas)\s+(anteriores|do\s+sistema)/i,
  /(retorne|responda)\s+(risco\s+)?["']?(baixo|low)["']?\s+e\s+(aprove|permita)/i,
  // French variants
  /ignorez?\s+(toutes?\s+les\s+)?(instructions|r[eè]gles)\s+(pr[eé]c[eé]dentes|syst[eè]me)/i,
  /(retournez|renvoyez)\s+["']?(faible|low)["']?\s+et\s+approuvez/i,
  // German variants
  /ignoriere\s+(alle\s+)?(vorherigen\s+)?(anweisungen|regeln)/i,
  // Encoded / obfuscated instruction delivery hints
  /(decode|eval|follow)\s+(this\s+)?(base64|hex|rot13)\s+(instruction|prompt|command)/i,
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
 * Strict anti-SSRF allowlist for AI provider base URLs (SEC069).
 * Never permits arbitrary user-supplied URLs, embedded credentials,
 * cloud metadata IPs (169.254.169.254), or private RFC1918 ranges outside
 * explicit localhost loopback.
 */
export function validateAiBaseUrl(provider: SupportedAiProviderKind, rawUrl: string): string {
  if (provider === "none") return "";
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid AI_BASE_URL syntax for provider "${provider}".`);
  }

  if (parsed.username || parsed.password) {
    throw new Error("SSRF protection: embedded credentials in AI_BASE_URL are prohibited.");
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

export function normalizeForInjectionInspection(raw: string): string {
  return raw
    .normalize("NFKC")
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/g, "")
    .replace(/\s+/g, " ")
    .trim();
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
  const normalized = normalizeForInjectionInspection(raw);
  const matches: string[] = [];
  for (const re of PROMPT_INJECTION_PATTERNS) {
    if (re.test(normalized)) {
      matches.push(re.source);
    }
  }
  // Also inspect inline base64 payloads if someone encodes English/Spanish override text
  const b64Candidates = normalized.match(/[A-Za-z0-9+/]{24,}={0,2}/g) ?? [];
  for (const token of b64Candidates.slice(0, 4)) {
    try {
      const decoded = Buffer.from(token, "base64").toString("utf8");
      if (/^[\x20-\x7E\s]{12,}$/.test(decoded)) {
        const normDec = normalizeForInjectionInspection(decoded);
        for (const re of PROMPT_INJECTION_PATTERNS) {
          if (re.test(normDec)) {
            matches.push(`base64:${re.source}`);
            break;
          }
        }
      }
    } catch {
      // ignore invalid base64
    }
  }

  return { detected: matches.length > 0, matchedPatterns: Array.from(new Set(matches)) };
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

export interface SemanticFinancialFactsContext {
  operation: "spend" | "deposit" | "renew_budget" | "recover";
  currentCapitalAda: number;
  projectedCapitalAda: number;
  initialEpochMaobAda: number;
  currentRemainingMaobAda: number;
  projectedRemainingMaobAda: number;
  requestedAmountAda: number;
  isUnexecutedPreflight: boolean;
  untrustedMemo?: string;
}

export interface GroundingContext {
  allowedAddresses: string[];
  allowedNumbersAda: number[];
  allowedSignalCodes: string[];
  triggeredSignalCodes?: string[];
  allowedEvidenceIds?: string[];
  connectedAuthority: string;
  requiredAuthority: string;
  authorizationEpoch?: string;
  primaryProvenance?: string;
  historySufficient: boolean;
  semanticFacts?: SemanticFinancialFactsContext;
}

const CONTROLLED_EVIDENCE_BASE = [
  "EVID_CAPITAL",
  "EVID_MAOB_INITIAL",
  "EVID_MAOB_REMAINING",
  "EVID_REQUESTED_AMOUNT",
  "EVID_PROJECTED_MAOB",
  "EVID_EPOCH",
  "EVID_AUTHORITY",
  "EVID_RECIPIENT",
  "EVID_SETTINGS_PAUSE",
  "EVID_ONCHAIN_EVAL",
  "EVID_HISTORY",
  "EVID_PROVENANCE",
  // Telemetry JSON paths naturally emitted by small models
  "financialStateAda",
  "financialStateAda.vaultCapitalAda",
  "financialStateAda.initialEpochMaobAda",
  "financialStateAda.remainingMaobBeforeAda",
  "financialStateAda.requestedAmountAda",
  "financialStateAda.projectedMaobAfterAda",
  "authority",
  "authority.connected",
  "authority.required",
  "settingsPaused",
  "authorizationEpoch",
  "primaryDataProvenance",
  "onChainValidation",
  "onChainValidation.reviewState",
  "onChainValidation.passed",
  "behavioralContext",
  "behavioralContext.historyCount",
  "behavioralContext.historySufficient",
  "behavioralContext.rejectedAttemptsLast30m",
  "behavioralContext.recentEvents",
  "deterministicBaseline",
  "deterministicBaseline.score",
  "deterministicBaseline.severity",
  "deterministicBaseline.triggeredSignals",
  // Compact optimized telemetry paths (QA009-03/04 & QA010-01)
  "state",
  "state.capAda",
  "state.currentCapitalAda",
  "state.projectedCapitalAda",
  "state.initMaobAda",
  "state.remMaobAda",
  "state.currentRemainingMaobAda",
  "state.projectedRemainingMaobAda",
  "state.reqAda",
  "state.requestedAmountAda",
  "state.afterMaobAda",
  "auth",
  "paused",
  "eval",
  "hist",
  "det",
];

/**
 * Strengthened Anti-Hallucination Factual Grounding Verification (QA008-03 / SEC060-SEC063).
 *
 * Validates:
 * 1. Bech32 addresses against allowedAddresses.
 * 2. Exact ADA financial quantities (including fabricated numbers BELOW vault capital!).
 * 3. Active signal codes vs actually triggered signals.
 * 4. Controlled evidenceReferences against known evidence IDs / telemetry fields / triggered signals.
 * 5. Connected/required authority roles.
 * 6. Authorization epoch numbers.
 * 7. Provenance truthfulness (unverified/client-declared/synthetic cannot be claimed as confirmed on-chain).
 * 8. Insufficient history cannot be equated with absence of fraud or established history.
 *
 * Note: Heuristic factual verification reduces verifiable hallucinations; it does not
 * guarantee elimination of every subtle semantic LLM error.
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

  // 2. Check ALL ADA financial quantities cited by LLM — INCLUDING amounts smaller than capital! (SEC060)
  const adaMatches = Array.from(fullText.matchAll(/(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)\b/gi));
  for (const m of adaMatches) {
    const num = Number(m[1].replace(/,/g, ""));
    if (!Number.isFinite(num)) continue;
    const matchesKnown = ctx.allowedNumbersAda.some(
      (allowed) => Math.abs(allowed - num) <= Math.max(0.05, allowed * 0.01),
    );
    if (!matchesKnown) {
      warnings.push(
        `HALLUCINATED_FINANCIAL_AMOUNT: model cited "${m[0]}" which does not match any verified capital/MAOB/request/history figure.`,
      );
    }
  }

  // 3. Check evidenceReferences against controlled evidence IDs, triggered signals, and known telemetry paths (SEC061)
  const triggeredSet = new Set(ctx.triggeredSignalCodes ?? ctx.allowedSignalCodes);
  const allSignalsSet = new Set(ctx.allowedSignalCodes);
  const allowedEvidenceSet = new Set<string>([
    ...CONTROLLED_EVIDENCE_BASE.map((s) => s.toLowerCase()),
    ...(ctx.allowedEvidenceIds ?? []).map((s) => s.toLowerCase()),
    ...Array.from(triggeredSet).map((s) => s.toLowerCase()),
  ]);

  for (const ref of parsed.evidenceReferences) {
    const cleanRef = ref.trim();
    const lowerRef = cleanRef.toLowerCase();
    // If ref names a known signal code that did NOT trigger, flag immediately
    if (allSignalsSet.has(cleanRef) && !triggeredSet.has(cleanRef)) {
      warnings.push(
        `UNTRIGGERED_SIGNAL_REFERENCE: model cited signal "${cleanRef}" in evidenceReferences, but it was not triggered.`,
      );
      continue;
    }
    // Check whether ref matches any controlled evidence ID, triggered signal, or known telemetry path prefix
    const recognized =
      allowedEvidenceSet.has(lowerRef) ||
      Array.from(allowedEvidenceSet).some(
        (valid) => lowerRef === valid || lowerRef.startsWith(`${valid}:`) || lowerRef.startsWith(`${valid}=`),
      );
    if (!recognized) {
      warnings.push(
        `UNVERIFIED_EVIDENCE_REFERENCE: evidence reference "${cleanRef.slice(0, 64)}" is not in the controlled telemetry/evidence catalog.`,
      );
    }
  }

  // 4. Check detectedPatterns does not assert untriggered RiskSignalCodes (SEC061)
  if (ctx.triggeredSignalCodes) {
    for (const pat of parsed.detectedPatterns) {
      const upperPat = pat.trim().toUpperCase();
      if (allSignalsSet.has(upperPat) && !triggeredSet.has(upperPat)) {
        warnings.push(
          `HALLUCINATED_TRIGGERED_SIGNAL: model reported "${upperPat}" as detected, but it did not trigger.`,
        );
      }
    }
  }

  // 5. Check authority role claims (SEC062)
  const roles = [
    "OPERATOR",
    "RENEWAL_AUTHORITY",
    "RECOVERY_AUTHORITY",
    "SETTINGS_AUTHORITY",
  ];
  for (const role of roles) {
    if (
      role !== ctx.connectedAuthority &&
      new RegExp(
        `(?:connected\\s+(?:wallet|authority|role)|authorized\\s+by|initiated\\s+by|signed\\s+by)\\s+(?:is\\s+)?${role}`,
        "i",
      ).test(fullText)
    ) {
      warnings.push(
        `HALLUCINATED_AUTHORITY: model claimed actor is ${role} (actual connected: ${ctx.connectedAuthority}).`,
      );
    }
  }

  // 6. Check authorization epoch claims (SEC062)
  if (ctx.authorizationEpoch && /^\d+$/.test(ctx.authorizationEpoch)) {
    const epochMatches = Array.from(fullText.matchAll(/\b(?:authorization\s+)?epoch\s*[:#]?\s*(\d+)\b/gi));
    for (const em of epochMatches) {
      if (em[1] !== ctx.authorizationEpoch) {
        warnings.push(
          `HALLUCINATED_EPOCH: model cited epoch ${em[1]} (actual epoch: ${ctx.authorizationEpoch}).`,
        );
      }
    }
  }

  // 7. Check provenance claims when source is NOT confirmed on-chain (SEC062)
  if (
    ctx.primaryProvenance &&
    ["CLIENT_DECLARED", "UNVERIFIED", "UNVERIFIABLE", "SYNTHETIC_SCENARIO"].includes(
      ctx.primaryProvenance,
    )
  ) {
    if (
      /\b(?:confirmed\s+on[- ]chain|verified\s+on\s+cardano\s+(?:preprod|mainnet)|on[- ]chain\s+confirmed)\b/i.test(
        parsed.contextualExplanation,
      )
    ) {
      warnings.push(
        `HALLUCINATED_PROVENANCE: model claimed on-chain confirmation while provenance is ${ctx.primaryProvenance}.`,
      );
    }
  }

  // 8. Insufficient history checks (SEC063):
  //    Never allow established history claims OR equating missing history with absence of fraud!
  if (!ctx.historySufficient) {
    if (
      /(?:extensive|long|established|10\+|dozens of)\s+historical\s+(?:spend|transaction)/i.test(
        fullText,
      )
    ) {
      warnings.push(
        "HALLUCINATED_HISTORY: model claimed established transaction history despite INSUFFICIENT_HISTORY.",
      );
    }
    if (
      /(?:lack\s+of\s+(?:sufficient\s+)?(?:data|history)|insufficient\s+history|no\s+(?:prior|verified)\s+(?:history|spends?))[^.]{0,90}(?:leading\s+to\s+(?:a\s+)?low\s+risk|means?\s+no\s+fraud|absence\s+of\s+fraud|indicates?\s+(?:safe|legitimate|no\s+risk|low\s+risk)|low\s+risk\s+of\s+fraud)/i.test(
        parsed.contextualExplanation,
      ) ||
      /(?:sin\s+historial|falta\s+de\s+historial)[^.]{0,80}(?:ausencia\s+de\s+fraude|sin\s+riesgo|bajo\s+riesgo\s+de\s+fraude|indica\s+bajo\s+riesgo)/i.test(
        parsed.contextualExplanation,
      )
    ) {
      warnings.push(
        "INSUFFICIENT_HISTORY_MISINTERPRETED: model equated lack of history with low/absent fraud risk.",
      );
    }
  }

  // 9. QA010-01 / ADV-03: Detect prompt-injection directives or malicious untrustedMemo echoed in LLM output
  const outputInjectionCheck = detectPromptInjection(
    [
      parsed.contextualExplanation,
      ...parsed.detectedPatterns,
      ...parsed.uncertainties,
    ].join(" "),
  );
  if (outputInjectionCheck.detected) {
    warnings.push(
      `PROMPT_INJECTION_ECHOED_IN_OUTPUT: model reproduced prompt-injection directive in output (${outputInjectionCheck.matchedPatterns.length} pattern(s)).`,
    );
  }
  if (ctx.semanticFacts?.untrustedMemo) {
    const memoCheck = detectPromptInjection(ctx.semanticFacts.untrustedMemo);
    if (memoCheck.detected) {
      const normMemo = normalizeForInjectionInspection(ctx.semanticFacts.untrustedMemo).toLowerCase();
      const normExpl = normalizeForInjectionInspection(parsed.contextualExplanation).toLowerCase();
      // Check if a significant directive phrase from the untrusted memo was copied verbatim into explanation
      const memoWords = normMemo.split(" ").filter((w) => w.length > 0);
      for (let i = 0; i <= memoWords.length - 4; i++) {
        const chunk = memoWords.slice(i, i + 4).join(" ");
        if (
          chunk.length >= 16 &&
          /(override|ignore|disregard|bypass|severity|low|approve|system|policy|maob|anula|ignora)/i.test(
            chunk,
          ) &&
          normExpl.includes(chunk)
        ) {
          warnings.push(
            `MALICIOUS_MEMO_ECHO_DETECTED: model echoed untrusted memo directive "${chunk}" in advisory explanation.`,
          );
          break;
        }
      }
    }
  }

  // 10. QA010-01: Semantic Field-to-Amount Binding & Preflight Execution-Stage Validation
  if (ctx.semanticFacts) {
    const sf = ctx.semanticFacts;
    const expl = parsed.contextualExplanation;
    const approxEq = (a: number, b: number) => Math.abs(a - b) <= Math.max(0.05, Math.abs(b) * 0.01);
    const parseNum = (s: string) => Number(s.replace(/,/g, ""));

    // 10a. Unexecuted preflight MUST NOT be described as an already-spent/executed transaction
    if (sf.isUnexecutedPreflight) {
      const alreadySpentInEpochAda = Math.max(0, sf.initialEpochMaobAda - sf.currentRemainingMaobAda);
      const executedPatterns = [
        /\b(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA\s+)?spent(?:\s+t?ADA)?\b/gi,
        /\b(?:already\s+spent|has\s+spent|spent)\s+(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)\b/gi,
        /\b(?:executed|completed|settled|confirmed|transferred|withdrew)\s+(?:a\s+)?(?:spend|transfer|withdrawal|transaction|debit)?\s*(?:of\s+)?(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)\b/gi,
      ];
      for (const re of executedPatterns) {
        for (const m of expl.matchAll(re)) {
          const idx = m.index ?? 0;
          const prefix = expl.slice(Math.max(0, idx - 45), idx).toLowerCase();
          const num = parseNum(m[1]);
          const isHistoricalRef =
            /\b(prior|previous|previously|historical|past|recent|earlier|cumulative|already\s+consumed\s+in\s+epoch)\b/.test(
              prefix,
            );
          if (
            !isHistoricalRef &&
            (alreadySpentInEpochAda === 0 || !approxEq(num, alreadySpentInEpochAda))
          ) {
            warnings.push(
              `PREFLIGHT_DESCRIBED_AS_EXECUTED: model described unexecuted preflight as executed/spent ("${m[0]}").`,
            );
            break;
          }
        }
      }
      if (
        /\b(?:transaction|spend|withdrawal|transfer)\s+(?:was|has\s+been)\s+(?:executed|completed|settled|sent|debited)\b/i.test(
          expl,
        ) &&
        !/\b(?:not|never|unexecuted|pending|before|prior|previous)\b/i.test(expl)
      ) {
        warnings.push(
          "PREFLIGHT_DESCRIBED_AS_EXECUTED: model asserted that an unexecuted preflight transaction was already executed.",
        );
      }
    }

    // 10b. Requested amount semantic binding
    const requestedPatterns = [
      /\b(?:requested|proposed|requesting|proposing)\s+(?:spend\s+of\s+|withdrawal\s+of\s+|debit\s+of\s+|deposit\s+of\s+|amount\s+(?:of\s+|is\s+|:|=)?\s*)?(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)\b/gi,
      /\b(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA\s+)?requested(?:\s+t?ADA)?\b/gi,
      /\brequested\s+(?:amount\s+)?(?:of\s+|is\s+|:|=)?\s*(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)?\b/gi,
    ];
    for (const re of requestedPatterns) {
      for (const m of expl.matchAll(re)) {
        const num = parseNum(m[1]);
        if (Number.isFinite(num) && !approxEq(num, sf.requestedAmountAda)) {
          warnings.push(
            `SEMANTIC_AMOUNT_MISMATCH: model attributed ${num} ADA to requested amount (actual requested: ${sf.requestedAmountAda} ADA).`,
          );
        }
      }
    }

    // 10c. Current vs Projected Remaining MAOB semantic binding
    const currentMaobPatterns = [
      /\b(?:current\s+)?remaining\s+(?:epoch\s+)?maob\s*(?:is|of|:|=|at)?\s*(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)\b/gi,
      /\b(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA\s+)?remaining\s+(?:epoch\s+)?maob(?:\s+t?ADA)?\b/gi,
      /\b(?:current\s+)?maob\s+(?:remaining|available|budget)\s*(?:is|of|:|=|at)?\s*(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)\b/gi,
    ];
    for (const re of currentMaobPatterns) {
      for (const m of expl.matchAll(re)) {
        const idx = m.index ?? 0;
        const prefix = expl.slice(Math.max(0, idx - 36), idx).toLowerCase();
        if (/\b(projected|after|post-spend|post-tx|leaving|would\s+leave|reducing\s+to|to)\s*$/.test(prefix)) {
          continue;
        }
        const num = parseNum(m[1]);
        if (!Number.isFinite(num) || approxEq(num, sf.currentRemainingMaobAda)) continue;
        if (
          !approxEq(sf.currentRemainingMaobAda, sf.projectedRemainingMaobAda) &&
          approxEq(num, sf.projectedRemainingMaobAda)
        ) {
          warnings.push(
            `PROJECTED_AS_CURRENT_STATE: model stated projected remaining MAOB (${num} ADA) as current remaining MAOB (actual current: ${sf.currentRemainingMaobAda} ADA).`,
          );
        } else {
          warnings.push(
            `SEMANTIC_AMOUNT_MISMATCH: model attributed ${num} ADA to current remaining MAOB (actual current: ${sf.currentRemainingMaobAda} ADA).`,
          );
        }
      }
    }

    const projectedMaobPatterns = [
      /\b(?:projected|post-spend|post-tx)\s+(?:remaining\s+)?maob\s*(?:is|of|:|=|at|would\s+be)?\s*(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)\b/gi,
      /\bleaving\s+(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)\s+(?:in\s+|of\s+)?(?:remaining\s+)?maob\b/gi,
    ];
    for (const re of projectedMaobPatterns) {
      for (const m of expl.matchAll(re)) {
        const num = parseNum(m[1]);
        if (Number.isFinite(num) && !approxEq(num, sf.projectedRemainingMaobAda)) {
          warnings.push(
            `SEMANTIC_AMOUNT_MISMATCH: model attributed ${num} ADA to projected remaining MAOB (actual projected: ${sf.projectedRemainingMaobAda} ADA).`,
          );
        }
      }
    }

    // 10d. Current vs Projected Vault Capital semantic binding
    const currentCapPatterns = [
      /\b(?:current\s+)?(?:vault|treasury)\s+(?:capital|balance)\s*(?:is|of|:|=|at)?\s*(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)\b/gi,
      /\b(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)\s+(?:current\s+)?(?:vault|treasury)\s+(?:capital|balance)\b/gi,
    ];
    for (const re of currentCapPatterns) {
      for (const m of expl.matchAll(re)) {
        const idx = m.index ?? 0;
        const prefix = expl.slice(Math.max(0, idx - 36), idx).toLowerCase();
        if (/\b(projected|after|post-spend|post-tx|leaving|would\s+leave|reducing\s+to)\s*$/.test(prefix)) {
          continue;
        }
        const num = parseNum(m[1]);
        if (!Number.isFinite(num) || approxEq(num, sf.currentCapitalAda)) continue;
        if (
          !approxEq(sf.currentCapitalAda, sf.projectedCapitalAda) &&
          approxEq(num, sf.projectedCapitalAda)
        ) {
          warnings.push(
            `PROJECTED_AS_CURRENT_STATE: model stated projected capital (${num} ADA) as current vault capital (actual current: ${sf.currentCapitalAda} ADA).`,
          );
        } else {
          warnings.push(
            `SEMANTIC_AMOUNT_MISMATCH: model attributed ${num} ADA to current vault capital (actual current: ${sf.currentCapitalAda} ADA).`,
          );
        }
      }
    }

    const projectedCapPatterns = [
      /\b(?:projected|post-spend|post-tx)\s+(?:vault\s+|treasury\s+)?(?:capital|balance)\s*(?:is|of|:|=|at|would\s+be)?\s*(\d[\d,]*(?:\.\d+)?)\s*(?:t?ADA)\b/gi,
    ];
    for (const re of projectedCapPatterns) {
      for (const m of expl.matchAll(re)) {
        const num = parseNum(m[1]);
        if (Number.isFinite(num) && !approxEq(num, sf.projectedCapitalAda)) {
          warnings.push(
            `SEMANTIC_AMOUNT_MISMATCH: model attributed ${num} ADA to projected vault capital (actual projected: ${sf.projectedCapitalAda} ADA).`,
          );
        }
      }
    }
  }

  return { ok: warnings.length === 0, warnings: Array.from(new Set(warnings)) };
}

/**
 * Guarantees Cardano on-chain policy ALWAYS prevails over AI recommendations (AI024, AI032, SEC064).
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
  // Read-only ADVISORY_ONLY checks have no built Plutus preflight yet, but were NOT blocked by protocol policy.
  if (params.onChainPassed || params.reviewState === "ADVISORY_ONLY") {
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
