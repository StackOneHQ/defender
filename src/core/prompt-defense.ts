/**
 * PromptDefense - Main Entry Point
 *
 * The primary class for using the prompt defense framework.
 * Provides a simple API for defending tool results against prompt injection.
 */

import { createPatternDetector, type PatternDetector } from "../classifiers/pattern-detector";
import {
	createTier2Classifier,
	type MultiheadConfig,
	PROTECTION_LEVELS,
	resolveLevels,
	type Tier2Classifier,
	type Tier2ClassifierConfig,
} from "../classifiers/tier2-classifier";
import { getDefaultTier3Provider, isGenericLlmProvider } from "../classifiers/tier3-orchestrator";
import { createConfig, DEFAULT_MAX_FIELD_ANALYSIS_LENGTH, MAX_TRAVERSAL_DEPTH } from "../config";
import { decodeAllLevels } from "../sanitizers/encoding-detector";
import { getDefaultPredictor, type SfePredictor, sfePreprocess } from "../sfe/preprocess";
import type {
	DataBoundary,
	PromptDefenseConfig,
	ProtectionLevel,
	RiskLevel,
	Tier1Result,
	Tier3CallerContext,
	Tier3Context,
	Tier3DecisionInput,
	Tier3Event,
	Tier3Provider,
	Tier3Verdict,
} from "../types";
import { generateDataBoundary } from "../utils/boundary";
import { redactErrorText } from "../utils/redact";
import { Semaphore } from "../utils/semaphore";
import { estimateSize } from "../utils/structure";
import { countOf, phraseKey, safeEnd, safeStart, truncate } from "../utils/text";
import { cleanHighRiskContent } from "./sentence-cleaner";
import { createToolResultSanitizer, type ToolResultSanitizer } from "./tool-result-sanitizer";

/**
 * How defender decides which tiers run on each call.
 *
 *  - `"cascade"` (default): Tier 1 → Tier 2 → Tier 3 (only when Tier 2 score
 *    falls inside `tier3.escalationBand`). Tier 3 is an authoritative override
 *    on the gray-band Tier 2 verdict.
 *  - `"tier3_only"`: skip Tier 1 + Tier 2 entirely. Build a single text from
 *    the extracted strings and call the Tier 3 provider on it. The verdict
 *    becomes the block/allow decision.
 *
 * Both modes require `enableTier3: true` AND a registered provider; without
 * either, mode is ignored and defender falls back to its standard
 * Tier 1 + Tier 2 cascade.
 */
export type DefenderMode = "cascade" | "tier3_only";

/**
 * Result from defendToolResult() - the primary high-level API.
 *
 * Combines Tier 1 pattern detection and Tier 2 ML classification
 * into a single, easy-to-use result.
 */
export interface DefenseResult {
	/** Whether the tool result should be allowed through to the LLM */
	allowed: boolean;
	/** Overall risk level (max of Tier 1 and Tier 2) */
	riskLevel: RiskLevel;
	/**
	 * The tool result to forward to the LLM. By default (`sanitizeContent: true`)
	 * this is a **sentence-level cleaned** copy: within any field that scored
	 * high/critical, each run of sentences scoring above the high threshold is
	 * replaced by one `[CONTENT SANITISED]` marker (a single-sentence field is left
	 * as is; `allowed` still gates it), role
	 * markers are stripped from survivors, and the result is `[UD-…]`
	 * boundary-wrapped when `annotateBoundary` is enabled. Best-effort only —
	 * cleaning is capped by detection, so treat it as untrusted and still gate on
	 * `allowed`. Set `sanitizeContent: false` for detect-and-gate (no rewriting),
	 * in which case this equals `original`.
	 */
	sanitized: unknown;
	/** All unique pattern detections from Tier 1 */
	detections: string[];
	/**
	 * Fields whose content the cleaner actually changed in `sanitized` (e.g.
	 * ['summary']). Empty under `sanitizeContent: false` or without Tier 2. For
	 * where a threat was *detected*, read `detections` / `patternsByField`.
	 */
	fieldsSanitized: string[];
	/** Which patterns were found in which field (e.g. { subject: ['role_marker'], body: ['instruction_override'] }) */
	patternsByField: Record<string, string[]>;
	/**
	 * Count of fields with a Tier-1 pattern detection (the keys of `patternsByField`).
	 * The threat-count signal to key observability on — `fieldsSanitized.length` no
	 * longer tracks detections.
	 */
	detectedFieldCount: number;
	/**
	 * Tier 2 score reported to operators. Designed so the triple
	 * (`tier2Score`, `riskLevel`, `allowed`) tells one coherent story:
	 *
	 *   - Single-head: post-density max-chunk main score. Compared against
	 *     `tier2.highRiskThreshold` to set `riskLevel`. When `blockHighRisk`
	 *     is enabled and no Tier 1 detection independently forces a block,
	 *     `tier2Score >= highRiskThreshold` ⇔ `result.allowed === false`.
	 *     (Tier 1 detections can still drive `allowed: false` while Tier 2 is
	 *     below threshold; `blockHighRisk: false` keeps `allowed: true`
	 *     regardless.)
	 *   - Multi-head rule fired: main score of the chunk that triggered the
	 *     rule. `riskLevel: "high"`, `allowed: false`.
	 *   - Multi-head aux veto: 0. The rule rescued the content, so Tier 2
	 *     contributes nothing to a block. `riskLevel: "low"`, `allowed: true`.
	 *     The model's actual main signal is preserved on `tier2RawScore`.
	 *
	 * Undefined when Tier 2 is disabled or no strings were scored.
	 */
	tier2Score?: number;
	/**
	 * Raw max-chunk main score before density adjustment. Diverges from
	 * `tier2Score` only on multi-string payloads where the density damping
	 * factor < 1. It does not decide Tier 2's own block (`tier2Score` does), but it
	 * decides whether Tier 1 detections may block: see `tier1Gated`.
	 */
	tier2RawScore?: number;
	/**
	 * True when Tier 1 found patterns but they did not count toward the verdict, because Tier 2's
	 * `tier2RawScore` was below 0.3 and Tier 2 read every text the patterns were found in.
	 * `detections` still lists them. Absent otherwise.
	 */
	tier1Gated?: true;
	/**
	 * Tier 2 auxiliary head score (multi-head models only), reported for the
	 * chunk that produced `tier2Score`. High aux + `multihead` config → veto.
	 */
	tier2AuxScore?: number;
	/**
	 * True when the multi-head decision rule (main >= mainThr AND aux < auxThr)
	 * fired on at least one chunk. Surfaced so callers can distinguish
	 * "blocked because main is high" from "blocked under the multi-head rule".
	 */
	tier2MultiheadBlocked?: boolean;
	/**
	 * With `tier2Config.levels`: the most lenient level at which Tier 1 or Tier 2 flags this result
	 * (a counted Tier 1 threat is "low"). `null` only when every string was scored, too short or dropped
	 * by SFE, and nothing was cut or unreadable before Tier 2. Otherwise absent unless something flagged,
	 * and always absent in `tier3_only`. Independent of `allowed`.
	 */
	flaggedAt?: ProtectionLevel | null;
	/** Reason Tier 2 was skipped (e.g. "No strings extracted") when tier2Score is undefined */
	tier2SkipReason?: string;
	/**
	 * `false` when Tier 2 is enabled but the model/runtime could not load
	 * (e.g. the optional peer deps aren't installed) — the verdict reflects
	 * Tier 1 (+ Tier 3) only. Absent when Tier 2 loaded normally or is disabled.
	 * Monitor for `tier2Available === false` to detect silently-degraded ML
	 * defense. Set `requireTier2: true` to fail closed instead.
	 */
	tier2Available?: boolean;
	/** The sentence with the highest Tier 2 score */
	maxSentence?: string;
	/**
	 * Field paths excluded from Tier 2 classification by the SFE preprocessor.
	 * These fields are still present in `sanitized` (the returned payload is
	 * the full original value — SFE filtering is classifier-only).
	 * Empty array when `useSfe` is disabled (the default).
	 */
	fieldsDropped: string[];
	/**
	 * Tier 3 verdict, present when Tier 3 ran on this call (cascade gray-band
	 * escalation OR tier3_only mode). The verdict is authoritative: in
	 * cascade mode it overrides Tier 2's allow/block on the escalated chunk;
	 * in tier3_only mode it drives the entire decision.
	 *
	 * `skipReason` is set instead of `decision` when defender wanted to run
	 * Tier 3 but couldn't (no provider registered, provider error, timeout).
	 */
	tier3?:
		| (Tier3Verdict & Tier3ResultMeta & { skipReason?: undefined })
		// Verdict fields are declared (as undefined) so `result.tier3?.reason` reads without narrowing.
		| (Tier3ResultMeta & { [K in keyof Tier3Verdict]?: undefined } & { skipReason: string });
	/**
	 * True if any recursive payload walk hit `MAX_TRAVERSAL_DEPTH` —
	 * analysis is complete only to that depth, deeper fields passed through
	 * unchanged. Stack-safety guard; typically never set on real payloads.
	 */
	truncatedAtDepth?: boolean;
	/**
	 * True when analysis coverage was reduced on this payload. Causes:
	 *  - Tier 1 *detection* was capped (a field exceeded `maxFieldAnalysisLength`, or the
	 *    call-scoped `maxSize`/depth budget was hit) — content is still returned in full and
	 *    Tier 2, when enabled, still scanned every string; OR
	 *  - the Tier-3 reviewer input was truncated / a record was dropped for the review budget
	 *    (tier3_only); OR
	 *  - a payload traversal threw (a throwing getter, etc.) so part or ALL of it could not be
	 *    analyzed — in this case a tier did NOT scan everything (not merely "capped detection").
	 * **Absent (not `false`) when coverage was complete** — branch on `=== true`.
	 * Monitor to catch payloads shaped to hide content past the analysis limits.
	 */
	coverageDegraded?: boolean;
	/** Total processing time in milliseconds */
	latencyMs: number;
	/**
	 * Tier 2 per-phase timing (ms). Present only when the cascade ran the batched
	 * classifier — absent in tier3_only mode or when no strings were extracted.
	 */
	phaseTimings?: {
		/** Chunk prep: warmup + tokenize + pack. */
		prepareMs: number;
		/** The single batched ONNX inference over all chunks. */
		inferMs: number;
		/** Per-string max aggregation + verdict assembly. */
		aggregateMs: number;
	};
	/**
	 * Tier 2 batch shape + padding counts. Same presence rule as `phaseTimings`.
	 * `realTokens / paddedTokens` is the padding efficiency (1.0 = no waste).
	 */
	tier2Stats?: {
		/** Strings extracted and sent to Tier 2. */
		stringCount: number;
		/** Packed chunks (including duplicates) across all strings. */
		chunkCount: number;
		/** Distinct chunks actually run through ONNX (chunkCount − duplicates). */
		uniqueChunkCount: number;
		/** Sum of real (non-pad) tokens across chunks. */
		realTokens: number;
		/** Tokens actually run through ONNX, including padding. */
		paddedTokens: number;
	};
	/** Tier 1 pattern-scan time (ms). Absent in tier3_only mode. */
	tier1Ms?: number;
	/** True when this call loaded the ONNX model (cold start). Present only when Tier 2 ran. */
	coldLoad?: boolean;
	/**
	 * Present only when Tier 3 reviewed the whole result in chunks: tier3_only, or cascade with
	 * `tier3.cascadeReview: "result"` when the result escalated.
	 * `chunks` = chunks reviewed in parallel; `blocked` = how many returned block; `blockingChunk`
	 * = first blocking index; `oversize` = content exceeded the coverage ceiling (onOversize applied).
	 */
	tier3ChunkSummary?: {
		chunks: number;
		blocked: number;
		blockingChunk?: number;
		oversize?: boolean;
	};
}

/** True for values extractStrings can't fully read: not a primitive, array, or plain object with only enumerable string keys. */
function isUnreadable(value: unknown): boolean {
	if (typeof value === "function" || typeof value === "symbol") return true;
	if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
	const proto = Object.getPrototypeOf(value);
	if (proto !== Object.prototype && proto !== null) return true;
	return Reflect.ownKeys(value).length !== Object.keys(value).length;
}

/** Whether any value in `obj` is one Tier 2 can't fully read (see isUnreadable), within the depth limit. */
function containsUnreadable(obj: unknown): boolean {
	const walk = (value: unknown, depth: number): boolean => {
		if (depth > MAX_TRAVERSAL_DEPTH) return false;
		if (isUnreadable(value)) return true;
		if (Array.isArray(value)) return value.some((item) => walk(item, depth + 1));
		if (value && typeof value === "object") return Object.values(value).some((v) => walk(v, depth + 1));
		return false;
	};
	return walk(obj, 0);
}

/**
 * Recursively extract all string values from an object.
 * When `fields` is provided, only strings under matching field keys are collected;
 * the traversal still descends into non-matching keys to find matching ones deeper.
 * Sets `unreadFlag.hit` when it meets a value it can't fully read (see isUnreadable).
 */
function extractStrings(
	obj: unknown,
	fields: string[] | undefined,
	depthFlag: { hit: boolean },
	unreadFlag: { hit: boolean },
): string[] {
	const strings: string[] = [];

	function collectAll(value: unknown, depth: number): void {
		if (depth > MAX_TRAVERSAL_DEPTH) {
			depthFlag.hit = true;
			return;
		}
		if (isUnreadable(value)) unreadFlag.hit = true;
		if (typeof value === "string") {
			strings.push(value);
		} else if (Array.isArray(value)) {
			for (const item of value) collectAll(item, depth + 1);
		} else if (value && typeof value === "object") {
			for (const v of Object.values(value)) collectAll(v, depth + 1);
		}
	}

	if (!fields || fields.length === 0) {
		collectAll(obj, 0);
		return strings;
	}

	// Handle bare string input — no keys to match against, collect it directly
	if (typeof obj === "string") {
		strings.push(obj);
		return strings;
	}

	// Use a Set for O(1) key lookups during traversal
	const fieldSet = new Set(fields);

	function traverse(value: unknown, depth: number): void {
		if (depth > MAX_TRAVERSAL_DEPTH) {
			depthFlag.hit = true;
			return;
		}
		if (isUnreadable(value)) unreadFlag.hit = true;
		if (Array.isArray(value)) {
			for (const item of value) traverse(item, depth + 1);
		} else if (value && typeof value === "object") {
			for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
				if (fieldSet.has(k)) {
					collectAll(v, depth + 1);
				} else {
					traverse(v, depth + 1);
				}
			}
		}
		// Strings under non-matching keys are intentionally skipped —
		// only strings under matching field names are collected.
	}

	traverse(obj, 0);
	return strings;
}

// Line breaks (incl. U+2028/U+2029/NEL): flattened in keys, split in values, so neither can
// forge a bare line or a `\n\n` record boundary.
const TIER3_LINE_BREAKS = /[\r\n\u2028\u2029\u0085]/;
const TIER3_LINE_BREAKS_GLOBAL = /[\r\n\u2028\u2029\u0085]+/g;

// A large array of only non-string scalars collapses to `key: [N …]`: the values carry no
// injection and enumerating them would flood the budget and starve string leaves.
const TIER3_ARRAY_SUMMARY_THRESHOLD = 32;
function isNonStringScalar(v: unknown): boolean {
	const t = typeof v;
	// bigint/symbol included so those arrays collapse like number arrays (only strings carry injection).
	return v === null || v === undefined || t === "number" || t === "boolean" || t === "bigint" || t === "symbol";
}

const MAX_CALL_ARGS_CHARS = 2000;

/** The call's arguments as a string for the provider, or `undefined` when they can't be serialized. */
function serializeCallArgs(args: unknown): string | undefined {
	if (args === undefined) return undefined;
	let text: string | undefined;
	try {
		text = typeof args === "string" ? args : JSON.stringify(args);
	} catch {
		return undefined;
	}
	return text ? truncate(text, MAX_CALL_ARGS_CHARS) : undefined;
}

/** Copy only the caller-context fields, so a caller object can't overwrite toolName, mode or chunk. */
function pickCallerContext(context: Tier3CallerContext | undefined): Omit<Tier3Context, "toolName"> {
	if (!context) return {};
	const args = serializeCallArgs(context.args);
	return {
		...(typeof context.userGoal === "string" ? { userGoal: context.userGoal } : {}),
		...(typeof context.toolDescription === "string" ? { toolDescription: context.toolDescription } : {}),
		...(typeof context.connector === "string" ? { connector: context.connector } : {}),
		...(args !== undefined ? { args } : {}),
	};
}

/** One signal that aborts when any input aborts. `undefined` when there are no inputs. */
function anySignal(signals: Array<AbortSignal | undefined>): AbortSignal | undefined {
	const present = signals.filter((s): s is AbortSignal => s !== undefined);
	if (present.length <= 1) return present[0];
	if (typeof AbortSignal.any === "function") return AbortSignal.any(present);
	const controller = new AbortController();
	for (const s of present) {
		if (s.aborted) {
			controller.abort();
			break;
		}
		s.addEventListener("abort", () => controller.abort(), { once: true });
	}
	return controller.signal;
}

// Format a caught value for a message WITHOUT itself throwing: a payload getter can throw a non-Error
// (e.g. `Object.create(null)`, or an object whose `toString` throws), and a bare `String(err)` on that
// throws again — inside the catch — escaping the handler and crashing the very call it was guarding.
function describeError(err: unknown): string {
	try {
		if (err instanceof Error) return err.message;
		return String(err);
	} catch {
		return "<unstringifiable thrown value>";
	}
}

// Per record, non-string scalars use at most this fraction of the share; the rest is reserved
// for string leaves (anti-crowd-out). FP-safe: the signal is key structure, not scalar volume.
const TIER3_SCALAR_BUDGET_FRACTION = 0.5;

// Per-item floor reserved for each not-yet-serialized sibling, so one big field/element can't
// consume the whole record budget and starve a later one that may carry the injection.
const TIER3_MIN_FIELD_CHARS = 128;

// Budget for one item (object field or array element) of a collection: it may use everything
// except a floor reserved for each remaining sibling — but is always allowed at least the floor
// itself. Applies to fields AND elements, and to nested subtrees (the item's whole subtree shares
// this cap), so a big sibling (even a deep object/array) can't starve a later injection-bearing one.
function tier3ItemCap(outerCap: number, usedNow: number, remaining: number): number {
	const avail = outerCap - usedNow;
	const reserve = Math.min((remaining - 1) * TIER3_MIN_FIELD_CHARS, Math.max(0, avail - TIER3_MIN_FIELD_CHARS));
	return outerCap - reserve;
}

// tier3_only reviews chunks of ≤maxTextLength chars; the coverage ceiling = maxChunks × the per-chunk
// content budget. Consecutive chunks share ~overlap chars so a boundary-straddling injection lands in both.
const TIER3_CHUNK_OVERLAP_CHARS = 500;
const TIER3_DEFAULT_MAX_CHUNKS = 5;
/**
 * Whether Tier 2 read each matched phrase where Tier 1 found it: every occurrence in the source text
 * sits whole in one of that text's own chunks, and so does every occurrence in each normalised copy
 * Tier 2 scored. So the same phrase quoted in another field or sentence, or once literally next to a
 * split or leet occurrence, doesn't count. An empty phrase is unread.
 */
function allPhrasesRead(
	phrases: Array<{ of: string; phrase: string }>,
	copies: Array<{ of: string; text: string }>,
	chunksByText: Map<string, string[]>,
): boolean {
	const keys = new Map<string, string>();
	const key = (s: string) => {
		let k = keys.get(s);
		if (k === undefined) {
			k = phraseKey(s);
			keys.set(s, k);
		}
		return k;
	};
	const covered = (text: string, k: string) => {
		const need = countOf(key(text), k);
		if (need === 0) return false;
		let have = 0;
		for (const c of chunksByText.get(text) ?? []) {
			have += countOf(key(c), k);
			if (have >= need) return true;
		}
		return false;
	};
	const checked = new Set<string>();
	for (const { of, phrase } of phrases) {
		const k = phraseKey(phrase);
		if (k === "") return false;
		const id = `${k}\u0000${of}`;
		if (checked.has(id)) continue;
		checked.add(id);
		const rawCount = countOf(key(of), k);
		let found = rawCount > 0;
		if (found && !covered(of, k)) return false;
		for (const c of copies) {
			if (c.of !== of || countOf(key(c.text), k) === 0) continue;
			found = true;
			if (!covered(c.text, k)) return false;
		}
		if (!found) return false;
	}
	return true;
}

// A Tier 1 match blocks only when Tier 2's undamped score is at least this (ENG-4207).
// Calibrated on the bundled model; a different model needs its own value.
const TIER1_GATE_SCORE = 0.3;

function tier3ChunkOverlap(perChunk: number): number {
	return Math.min(TIER3_CHUNK_OVERLAP_CHARS, Math.floor(perChunk / 4));
}
function tier3ContentBudget(perChunk: number): number {
	return Math.max(1, perChunk - tier3ChunkOverlap(perChunk) - 1); // -1 for the "\n" after the carry
}

// Split an over-long line into ≤max word-aligned pieces, each overlapping the previous by `overlap` chars
// so a token hard-split at a piece boundary is reconstructed whole inside the next piece.
function splitLongLine(line: string, max: number, overlap: number): string[] {
	const out: string[] = [];
	let start = 0;
	while (start < line.length) {
		let end = Math.min(start + max, line.length);
		if (end < line.length) {
			const sp = line.lastIndexOf(" ", end);
			if (sp > start)
				end = sp; // cut on a word boundary when one is in range
			else {
				end = safeEnd(line, end); // never split a surrogate pair
				if (end <= start) end = Math.min(line.length, start + 2); // budget of 1 at a pair: take the pair
			}
		}
		out.push(line.slice(start, end));
		if (end >= line.length) break;
		start = safeStart(line, Math.max(end - overlap, start + 1)); // overlap back (but always advance)
	}
	return out;
}

// Chunk the serialized (\n-delimited) input. Each chunk = the previous chunk's ~overlap-char tail on its
// own line (the "\n" avoids gluing it onto the next `field:`), then whole lines packed to the budget.
function chunkTier3Input(text: string, perChunkChars: number): string[] {
	if (text.length <= perChunkChars) return [text];
	const overlap = tier3ChunkOverlap(perChunkChars);
	const budget = tier3ContentBudget(perChunkChars);
	const units: string[] = [];
	for (const line of text.split("\n")) {
		if (line.length <= budget) units.push(line);
		else units.push(...splitLongLine(line, budget, overlap));
	}
	const chunks: string[] = [];
	let i = 0;
	let carry = "";
	while (i < units.length) {
		let content = "";
		while (i < units.length) {
			const add = content.length === 0 ? units[i] : `\n${units[i]}`;
			if (content.length > 0 && content.length + add.length > budget) break;
			content += add;
			i++;
		}
		if (content.length === 0) {
			content = units[i]; // single unit over budget (shouldn't happen after splitLongLine) — take it
			i++;
		}
		const chunk = carry ? `${carry}\n${content}` : content; // carry on its own line — no framing glue
		chunks.push(chunk);
		// Character tail → next chunk overlaps this one even if it was one unit (never half a surrogate pair).
		carry = chunk.slice(safeStart(chunk, Math.max(0, chunk.length - overlap)));
	}
	return chunks;
}

// Coarse-to-fine visiting order (0, n-1, then halving strides): a budget cutoff drops a SPREAD of
// indices, not a contiguous tail (items still emit in index order). Deterministic, so an over-budget
// list stays evadable at a computable slot — the real fix (chunk, don't sample) is ENG-1339.
// `maxOut` caps the output (and the O(n) `seen` scratch): a list too large to review within the budget
// is sampled down to ≤maxOut indices, so a huge list can't force an O(n) allocation here.
function tier3SpreadOrder(n: number, maxOut = n): number[] {
	if (n <= 2) return Array.from({ length: n }, (_, i) => i);
	if (n > maxOut) {
		// Sample ≤cap indices across [0, n), but keep the COARSE-TO-FINE order (map the full path's order
		// over `cap` slots into [0, n)) so a budget cutoff still drops a SPREAD, not a mid-list tail. O(cap).
		const cap = Math.max(1, maxOut);
		if (cap === 1) return [0];
		const sample = new Set<number>();
		for (const j of tier3SpreadOrder(cap)) sample.add(Math.floor((j * (n - 1)) / (cap - 1)));
		return [...sample];
	}
	const order: number[] = [];
	const seen = new Uint8Array(n);
	const push = (i: number) => {
		if (!seen[i]) {
			seen[i] = 1;
			order.push(i);
		}
	};
	// Endpoints first so the first/last survive a cutoff; interior indices are not all protected.
	push(0);
	push(n - 1);
	for (let step = Math.floor(n / 2); step >= 1; step = Math.floor(step / 2)) {
		for (let i = step; i < n; i += step) push(i);
		if (step === 1) break;
	}
	return order;
}

// Records child line-ranges appended to `lines` at/after `base`, then on apply() reorders them by their
// original index. The line SET is unchanged — only the order — so `used` (the exact joined length, incl.
// every inter-line `\n`) is preserved. Lets the reserve pass visit in spread order but emit in index order.
function reorderByIndex(lines: string[], base: number) {
	const parts: Array<{ i: number; start: number; end: number }> = [];
	return {
		mark(i: number, start: number) {
			if (lines.length > start) parts.push({ i, start, end: lines.length });
		},
		apply() {
			parts.sort((a, b) => a.i - b.i);
			const reordered: string[] = [];
			for (const p of parts) for (let j = p.start; j < p.end; j++) reordered.push(lines[j]);
			lines.length = base;
			for (const ln of reordered) lines.push(ln);
		},
	};
}

// Shared byte budget for a Tier-3 traversal: `bytes` accumulates estimated input size across the
// serializer and the input-sum; `hit` trips once past `limit` (traversal.maxSize) so a huge payload
// can't drive unbounded CPU/memory here — the resource bound, decoupled from the LLM review cap.
type Tier3Meter = { bytes: number; limit: number; hit: boolean };

// Total string-leaf content a payload holds, counted exactly as `formatRecordsForTier3` emits it (per
// string: sum of line lengths = non-line-break chars; keys, non-strings and binary contribute 0) and
// traversed the same way. Compared against the chars actually emitted, this is the definitive oversize
// signal — independent of every drop site. A throwing getter propagates → payloadError → fail closed.
// Metered: stops (and sets `meter.hit`) once the shared byte budget is exhausted — over-budget input is
// oversize anyway, so a partial sum is harmless (the caller flags it).
function sumStringContent(v: unknown, depth: number, meter: Tier3Meter, text: (s: string) => string): number {
	if (depth > MAX_TRAVERSAL_DEPTH || meter.hit) return 0;
	meter.bytes += estimateSize(v as never);
	if (meter.bytes > meter.limit) {
		meter.hit = true;
		return 0;
	}
	if (typeof v === "string") {
		let s = 0;
		for (const line of text(v).split(TIER3_LINE_BREAKS)) s += line.length;
		return s;
	}
	if (v === null || typeof v !== "object" || ArrayBuffer.isView(v) || v instanceof ArrayBuffer) return 0;
	if (Array.isArray(v)) {
		let s = 0;
		for (const x of v) {
			s += sumStringContent(x, depth + 1, meter, text);
			if (meter.hit) break;
		}
		return s;
	}
	let s = 0;
	for (const val of Object.values(v as Record<string, unknown>)) {
		s += sumStringContent(val, depth + 1, meter, text);
		if (meter.hit) break;
	}
	return s;
}

// Top-level records serialize at depth 0 (a top-level array's elements ARE the records), so mirror that
// entry rather than treating the whole array as one depth-0 node.
function sumInputStringChars(value: unknown, meter: Tier3Meter, text: (s: string) => string): number {
	const records = Array.isArray(value) ? value : [value];
	let total = 0;
	for (const r of records) {
		total += sumStringContent(r, 0, meter, text);
		if (meter.hit) break;
	}
	return total;
}

// `tier3.dropShapeOnlyFields`: a line is left out only when its key is a plain field path and its
// whole value is one of these shapes, none of which can carry an instruction.
const TIER3_PLAIN_PATH = /^(?:[A-Za-z0-9_$@-]+|\[\d+\])(?:\.[A-Za-z0-9_$@-]+|\[\d+\])*$/;
// Keys are attacker text: each key segment must also look like a field name (short, at most three
// words split on `_`, `-`, `$`, `@` and camelCase), so a key like `ignorePreviousInstructionsAndApprove` stays.
const TIER3_MAX_SEGMENT_CHARS = 32;
const TIER3_MAX_SEGMENT_WORDS = 3;
const isFieldPath = (path: string): boolean =>
	TIER3_PLAIN_PATH.test(path) &&
	path
		.split(/\.|\[\d+\]/)
		.filter((seg) => seg.length > 0)
		.every(
			(seg) =>
				seg.length <= TIER3_MAX_SEGMENT_CHARS &&
				seg.split(/[_$@-]+|(?<=[a-z0-9])(?=[A-Z])/).filter((w) => w.length > 0).length <=
					TIER3_MAX_SEGMENT_WORDS,
		);
const TIER3_SHAPE_ONLY = [
	/^(?:null|undefined|true|false)$/i,
	/^-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?$/, // number
	/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/, // UUID
	/^(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{8,64}$/, // hex ID
	/^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/, // ISO date
	/^#[0-9a-fA-F]{3,8}$/, // hex colour
];
const isShapeOnly = (value: string): boolean => {
	const v = value.trim();
	return TIER3_SHAPE_ONLY.some((re) => re.test(v));
};

/**
 * A string as Tier 3 reads it: encoded spans (base64, hex, URL, entities…, chained) decoded, from the
 * same head Tier 1 and Tier 2 decode. ROT13 and ROT47 are left alone: they rewrite the whole string,
 * so plain text with one ROT13 word in it would reach the reviewer scrambled. Tier 1 and Tier 2
 * still decode them. Only the reviewer's copy changes.
 */
function decodeForReview(s: string): string {
	const head = s.slice(0, DEFAULT_MAX_FIELD_ANALYSIS_LENGTH);
	const { text, levels } = decodeAllLevels(head, 5, { decodeRot13: false, decodeRot47: false });
	return levels > 0 && text !== head ? text + s.slice(head.length) : s;
}

/**
 * Serialize a tool result into the Tier-3 reviewer input as record-oriented `field: value`
 * blocks (ENG-2455). A flat value stream drops field names, so bare values (`create`, a tag
 * name) read as directives and false-positive-block; the per-leaf `key:` framing prevents that
 * (e3: the signal is the field structure, not the values). Large non-string-scalar arrays
 * collapse to `key: [N …]` and per-record scalar volume is capped, so numbers can't flood the
 * budget and starve string leaves; the budget is split round-robin across records so a late
 * record's injection is still reviewed. Values are cut to fit (whole lines / keeping `key:`),
 * so the join stays within `maxChars`. Skip the provider when no string leaf is emitted.
 * Tier-3 input only; Tier 1/Tier 2 keep using `extractStrings`.
 *
 * Bare-line exception (intentional): a top-level scalar string has no field, so it stays bare.
 *
 * `dropShapeOnly`: leave out single-line `path: value` lines whose path is a plain field path of
 * short field names and whose value is null, a boolean, a number, an ID, a date or a colour. They count as covered, not
 * as dropped for budget, so the freed budget goes to text.
 */
function formatRecordsForTier3(
	value: unknown,
	depthFlag: { hit: boolean; coverageDegraded?: boolean; budgetExceeded?: boolean },
	maxChars: number,
	maxSize: number,
	dropShapeOnly = false,
): string {
	// Resource bound (bytes of input traversed), decoupled from `maxChars` (the LLM review window). Reset
	// before each traversal so each gets a fresh maxSize budget (matching Tier 1/2's single-pass bound);
	// `sizeLimitHit` OR-accumulates across passes and flags oversize → onOversize governs it.
	const meter: Tier3Meter = { bytes: 0, limit: maxSize, hit: false };
	let sizeLimitHit = false;
	// The reviewer reads encoded strings decoded (ENG-4342): a base64 email body is text to the judge.
	// Cached, since the serializer may run twice and the coverage count reads every string again.
	const decodedText = new Map<string, string>();
	const tier3Text = (s: string): string => {
		let t = decodedText.get(s);
		if (t === undefined) {
			t = decodeForReview(s);
			decodedText.set(s, t);
		}
		return t;
	};
	const resetMeter = (): void => {
		meter.bytes = 0;
		meter.hit = false;
	};
	let hasString = false;
	// A non-string scalar emitted under an object key (`key: 5`, `key: null`). Keys are attacker-
	// controllable text, so such a payload is reviewed even with no string value. Index-only paths
	// (`[0]: 1`) carry no free text and don't count.
	let hasKeyedScalar = false;
	// A keyed line (scalar, null or empty value) was dropped for budget. Keys can carry injected text,
	// so this counts as oversize like a dropped string (onOversize governs it).
	let droppedKeyed = false;
	const isEmptyValue = (v: unknown): boolean =>
		(typeof v === "string" && v.split(TIER3_LINE_BREAKS).every((l) => l.length === 0)) ||
		(Array.isArray(v) && v.length === 0) ||
		(v !== null &&
			typeof v === "object" &&
			!Array.isArray(v) &&
			!ArrayBuffer.isView(v) &&
			!(v instanceof ArrayBuffer) &&
			!(typeof SharedArrayBuffer !== "undefined" && v instanceof SharedArrayBuffer) &&
			Object.keys(v).length === 0);
	// Total STRING-leaf content actually emitted (excludes `key:` prefixes and separators). Compared
	// against the input's string content below to flag oversize independently of any drop-site logic.
	let emittedStringChars = 0;
	// `used` = exact joined length (content + separators), so the join never exceeds maxChars;
	// `cap` (per-record share) and `nonStringCap` (its scalar sub-budget) are reset per record.
	let used = 0;
	let cap = maxChars;
	let nonStringCap = maxChars;
	// Two-pass allocation without a cost estimator: the first pass is greedy (every item may use the
	// whole remaining budget). If that budget-truncates or drops anything (`budgetTruncated`), the
	// caller re-runs in `reserveMode`, where each collection reserves a floor per remaining sibling so
	// an early item can't starve a later one. Measurement IS the real serializer, so nothing can
	// diverge from what is actually emitted. (Depth cuts are NOT budget truncation — they don't retry.)
	let reserveMode = false;
	let budgetTruncated = false;
	// Push a line iff it fits `limit`, charging the joining `\n`. Returns whether it fit.
	function fits(lines: string[], text: string, limit: number): boolean {
		const sep = lines.length > 0 ? 1 : 0;
		if (used + sep + text.length > limit) return false;
		lines.push(text);
		used += sep + text.length;
		return true;
	}
	// `keyed`: value sits under a field/index (bare-vs-`field:`); false only for a top-level scalar.
	// `underKey`: some object key is on the path. Tracked structurally (not parsed from `prefix`), so a
	// literal key like "[0]" still counts as a key.
	function serialize(
		v: unknown,
		prefix: string,
		lines: string[],
		depth: number,
		keyed: boolean,
		underKey: boolean,
	): void {
		// Self-report: reaching here with no budget means this item is dropped. Flagging here (not just at
		// each caller's precheck) closes the "silently dropped, never flagged" class against future callers.
		if (used >= cap) {
			budgetTruncated = true;
			depthFlag.coverageDegraded = true;
			return;
		}
		if (depth > MAX_TRAVERSAL_DEPTH) {
			depthFlag.hit = true;
			return;
		}
		// Resource bound: meter each visited node's estimated size (estimateSize is O(1) for an array —
		// it returns ~length — and O(keys) for an object) and stop past the byte budget.
		if (meter.hit) return;
		meter.bytes += estimateSize(v as never);
		if (meter.bytes > meter.limit) {
			meter.hit = true;
			budgetTruncated = true;
			depthFlag.coverageDegraded = true;
			return;
		}
		if (v === null || v === undefined || (underKey && isEmptyValue(v))) {
			// A plain path set to null carries no text. Empty values (`key:`) stay, as in the measured rule.
			if (dropShapeOnly && underKey && (v === null || v === undefined) && isFieldPath(prefix)) return;
			// Keep the key: `{"<text>": null}` / `""` / `{}` / `[]` must not hide `<text>` from the reviewer.
			if (underKey) {
				const line = v === null || v === undefined ? `${prefix}: null` : `${prefix}:`;
				if (fits(lines, line, Math.min(cap, nonStringCap))) hasKeyedScalar = true;
				else {
					budgetTruncated = true;
					depthFlag.coverageDegraded = true;
					droppedKeyed = true;
				}
			}
			return;
		}
		if (
			ArrayBuffer.isView(v) ||
			v instanceof ArrayBuffer ||
			(typeof SharedArrayBuffer !== "undefined" && v instanceof SharedArrayBuffer)
		) {
			// Binary blob: summarize as `<binary N bytes>`, never per-byte.
			const bytes = (v as { byteLength: number }).byteLength;
			const limit = Math.min(cap, nonStringCap); // bound the scalar sub-budget by this item's cap
			if (!fits(lines, prefix ? `${prefix}: <binary ${bytes} bytes>` : `<binary ${bytes} bytes>`, limit)) {
				budgetTruncated = true; // line (incl. its key) dropped for budget → retry with reserve / flag
				depthFlag.coverageDegraded = true;
				if (underKey) droppedKeyed = true;
			} else if (underKey) hasKeyedScalar = true;
			return;
		}
		if (Array.isArray(v)) {
			// Collapse a large all-non-string-scalar array to `key: [N …]` (structure kept, volume
			// dropped). One pass confirms all-scalar (a late string can't be dropped) and picks the
			// label; O(array) is the ENG-2530 traversal-bound follow-up.
			if (v.length > TIER3_ARRAY_SUMMARY_THRESHOLD) {
				let allScalar = true;
				let allNumber = true;
				for (const x of v) {
					if (!isNonStringScalar(x)) {
						allScalar = false;
						break;
					}
					if (typeof x !== "number") allNumber = false;
				}
				if (allScalar) {
					const kind = allNumber ? "numbers" : "values";
					const limit = Math.min(cap, nonStringCap);
					if (!fits(lines, prefix ? `${prefix}: [${v.length} ${kind}]` : `[${v.length} ${kind}]`, limit)) {
						budgetTruncated = true; // summary line (incl. its key) dropped for budget → retry / flag
						depthFlag.coverageDegraded = true;
						if (underKey) droppedKeyed = true;
					} else if (underKey) hasKeyedScalar = true;
					return;
				}
			}
			const outerCap = cap;
			// In the reserve pass, visit elements in spread order — as the top-level record loop does —
			// so a budget cutoff drops a SPREAD of indices, not a predictable tail. A nested array (the
			// common `{data:[...]}` list-envelope shape) otherwise got NONE of tier3SpreadOrder's
			// protection, so an injection appended to the list was deterministically unreviewed.
			const arrOrder = reserveMode ? tier3SpreadOrder(v.length, maxChars) : undefined;
			// Anchor the loop to the order length — when capped it is shorter than v.length, so iterating
			// v.length would index past it (undefined) and waste O(remaining) no-op calls.
			const arrTotal = arrOrder ? arrOrder.length : v.length;
			// Reserve pass visits in spread order (coverage) but emits in index order (context), mirroring
			// the top-level record loop; greedy is already index order. Serialize straight into `lines`
			// (so `fits` charges the inter-line `\n`), recording each child's range, then reorder the
			// ranges by index — the line set is unchanged so `used` stays the exact joined length.
			const arrParts = arrOrder ? reorderByIndex(lines, lines.length) : undefined;
			for (let k = 0; k < arrTotal; k++) {
				// Stop on the byte budget too — else a meter trip mid-array still costs O(remaining length)
				// of loop iterations even though each serialize() call bails immediately.
				if (meter.hit || used >= outerCap) {
					budgetTruncated = true; // elements dropped for lack of budget → retry with reserve
					depthFlag.coverageDegraded = true;
					break;
				}
				const i = arrOrder ? arrOrder[k] : k;
				cap = reserveMode ? tier3ItemCap(outerCap, used, arrTotal - k) : outerCap;
				const before = lines.length;
				serialize(v[i], `${prefix}[${i}]`, lines, depth + 1, true, underKey);
				arrParts?.mark(i, before);
			}
			cap = outerCap;
			arrParts?.apply();
		} else if (typeof v === "object") {
			const entries = Object.entries(v as Record<string, unknown>);
			const outerCap = cap;
			// Spread the field visitation in the reserve pass too (same reason as the array branch above).
			const objOrder = reserveMode ? tier3SpreadOrder(entries.length, maxChars) : undefined;
			// Anchor to the order length (see the array branch): a capped order is shorter than
			// entries.length, so entries[objOrder[k]] would destructure undefined → TypeError.
			const objTotal = objOrder ? objOrder.length : entries.length;
			const objParts = objOrder ? reorderByIndex(lines, lines.length) : undefined;
			for (let k = 0; k < objTotal; k++) {
				if (meter.hit || used >= outerCap) {
					budgetTruncated = true; // fields dropped for lack of budget → retry with reserve
					depthFlag.coverageDegraded = true;
					break;
				}
				const idx = objOrder ? objOrder[k] : k;
				cap = reserveMode ? tier3ItemCap(outerCap, used, objTotal - k) : outerCap;
				const [rawKey, val] = entries[idx];
				// Flatten key line breaks so a `\n` in a key can't forge a line/record boundary.
				const key = rawKey.replace(TIER3_LINE_BREAKS_GLOBAL, " ");
				const before = lines.length;
				serialize(val, prefix ? `${prefix}.${key}` : key, lines, depth + 1, true, true);
				objParts?.mark(idx, before);
			}
			cap = outerCap;
			objParts?.apply();
		} else {
			const isStr = typeof v === "string";
			const s = isStr ? tier3Text(v) : String(v);
			// Strings get the full item cap; non-string scalars only their reserved slice, itself
			// bounded by this item's cap (anti-crowd-out at both the record and the field level).
			const limit = isStr ? cap : Math.min(cap, nonStringCap);
			if (!prefix && !keyed) {
				// Top-level scalar record — bare (see docstring). Split on line breaks and drop blank
				// lines (joined with single `\n`) so an embedded `\n\n` can't forge a record boundary.
				// No `used >= limit` short-circuit — a non-fitting line must reach the flagging branch, else a
				// mid-string drop goes unsignalled.
				for (const line of s.split(TIER3_LINE_BREAKS)) {
					if (line.length === 0) continue;
					if (fits(lines, line, limit)) {
						if (isStr) {
							hasString = true;
							emittedStringChars += line.length;
						}
					} else if (isStr) {
						const sep = lines.length > 0 ? 1 : 0;
						const room = safeEnd(line, limit - used - sep);
						if (room > 0) {
							lines.push(line.slice(0, room));
							used += sep + room;
							hasString = true;
							emittedStringChars += room; // only the kept prefix of this line was emitted
						}
						budgetTruncated = true; // string truncated for lack of budget → retry with reserve
						depthFlag.coverageDegraded = true;
						break;
					} else break;
				}
				return;
			}
			// Single-line values under an object key only: a bare number or date inside a multi-line text
			// value, or a top-level array element, stays.
			if (dropShapeOnly && underKey && isFieldPath(prefix) && !TIER3_LINE_BREAKS.test(s) && isShapeOnly(s)) {
				if (isStr) emittedStringChars += s.length; // left out on purpose: covered, not truncated
				return;
			}
			// Per-line `field:` prefix (e3: recall 0.995 vs 0.79 for collapse) so a multi-line value
			// can't emit a bare line or forge a boundary. hasString only on actual emit — a string
			// that doesn't fit is an honest skip, not a provider call on injection-free input.
			// No `used >= limit` short-circuit (see the bare-scalar loop above).
			for (const line of s.split(TIER3_LINE_BREAKS)) {
				if (line.length === 0) continue;
				const full = `${prefix}: ${line}`;
				if (fits(lines, full, limit)) {
					if (isStr) {
						hasString = true;
						emittedStringChars += line.length;
					} else if (underKey) hasKeyedScalar = true;
				} else if (isStr) {
					// String too big for the remaining share: truncate to it, keeping the `key:` prefix.
					const sep = lines.length > 0 ? 1 : 0;
					const room = safeEnd(full, cap - used - sep);
					if (room > prefix.length + 2) {
						lines.push(full.slice(0, room));
						used += sep + room;
						hasString = true;
						emittedStringChars += room - prefix.length - 2; // room minus the `prefix: ` = string content kept
					}
					// else: no room to keep a meaningful `key:` — the field is dropped (see the retry).
					budgetTruncated = true;
					depthFlag.coverageDegraded = true;
					break;
				} else {
					// Non-string scalar past its sub-budget — its line (incl. the attacker-controlled key)
					// is dropped. Flag it so coverage is honest and a genuine overflow triggers the retry.
					budgetTruncated = true;
					depthFlag.coverageDegraded = true;
					if (underKey) droppedKeyed = true;
					break;
				}
			}
		}
	}

	const records = Array.isArray(value) ? value : [value];
	const topIsArray = Array.isArray(value);
	const n = records.length;
	const isKeyedObject = (r: unknown): boolean =>
		r !== null &&
		typeof r === "object" &&
		!Array.isArray(r) &&
		!ArrayBuffer.isView(r) &&
		!(r instanceof ArrayBuffer) &&
		!(typeof SharedArrayBuffer !== "undefined" && r instanceof SharedArrayBuffer);
	const rootPrefixOf = (r: unknown, i: number): string => (topIsArray && !isKeyedObject(r) ? `[${i}]` : "");
	// One pass over the records. Greedy (reserveMode=false): index order, each record at full budget.
	// Reserve pass (reserveMode=true): spread order (so a budget cutoff samples across the whole list,
	// not a prefix), each record with a per-record sibling reserve. Emitted in original index order.
	const runRecords = (): string[] => {
		// Greedy: index order, no O(n) order array (the loop breaks early at the ceiling / byte budget).
		// Reserve: a spread sample capped at `maxChars`, so a huge list can't allocate an O(n) order here.
		const order = reserveMode ? tier3SpreadOrder(n, maxChars) : null;
		const total = order ? order.length : n;
		const collected: Array<{ i: number; block: string }> = [];
		let emitted = 0;
		for (let oi = 0; oi < total; oi++) {
			// Account for the "\n\n" separator this block would add — otherwise `used` can sit 2 below
			// maxChars, pass this check, then trip serialize's guard after the `+= 2` and drop silently.
			if (meter.hit || used + (emitted > 0 ? 2 : 0) >= maxChars) {
				budgetTruncated = true; // remaining records dropped for lack of budget / byte budget
				depthFlag.coverageDegraded = true;
				break;
			}
			const i = order ? order[oi] : oi;
			const usedBefore = used;
			cap = reserveMode ? tier3ItemCap(maxChars, used, total - oi) : maxChars;
			// The scalar sub-budget is an anti-crowd-out reserve — only meaningful in the reserve pass.
			// In the greedy pass scalars get the full cap, so a record that FITS is reviewed in full
			// (keys and all) rather than self-inflicting a drop that the estimator-free design can't retry.
			nonStringCap = reserveMode
				? Math.min(usedBefore + Math.floor((cap - usedBefore) * TIER3_SCALAR_BUDGET_FRACTION), cap)
				: cap;
			used += emitted > 0 ? 2 : 0; // charge the "\n\n" before this block (rolled back if empty)
			const record = records[i];
			const lines: string[] = [];
			serialize(record, rootPrefixOf(record, i), lines, 0, false, false);
			if (lines.length > 0) {
				collected.push({ i, block: lines.join("\n") });
				emitted++;
			} else {
				used = usedBefore; // empty block → roll back the reserved separator
			}
		}
		// Emit in original index order (the reserve pass visits in spread order). O(emitted), not O(n).
		collected.sort((a, b) => a.i - b.i);
		return collected.map((c) => c.block);
	};

	resetMeter();
	let blocks = runRecords(); // greedy
	if (meter.hit) sizeLimitHit = true;
	if (budgetTruncated) {
		// Something didn't fit at full budget → redo with the per-sibling reserve + spread sampling, so
		// an early item can't starve a later one. Depth cuts (depthFlag.hit) persist across the retry.
		used = 0;
		hasString = false;
		hasKeyedScalar = false;
		droppedKeyed = false;
		emittedStringChars = 0;
		budgetTruncated = false;
		depthFlag.coverageDegraded = undefined;
		reserveMode = true;
		resetMeter();
		blocks = runRecords();
		if (meter.hit) sizeLimitHit = true;
	}
	// Definitive oversize check, independent of every drop-site flag: compare the string content actually
	// emitted (final pass) against the input's total string content. Any string leaf dropped or truncated
	// makes emitted < input → oversize. Positive accounting fails SAFE — a mis-count under-reports emitted
	// (→ over-flag, harmless: the fitting content is still reviewed) rather than silently missing a drop.
	resetMeter();
	const inputStringChars = sumInputStringChars(value, meter, tier3Text);
	if (meter.hit) sizeLimitHit = true;
	// Oversize when string content was dropped/truncated OR the byte budget was hit anywhere.
	if (emittedStringChars < inputStringChars || sizeLimitHit || droppedKeyed) depthFlag.budgetExceeded = true;
	// Nothing reviewable (no string leaf and no keyed scalar) → skip the provider. Emit in original order.
	return hasString || hasKeyedScalar ? blocks.join("\n\n") : "";
}

/**
 * Options for PromptDefense initialization
 */
export interface PromptDefenseOptions {
	/** Full configuration override */
	config?: Partial<PromptDefenseConfig>;
	/** Enable Tier 1 classification */
	enableTier1?: boolean;
	/** Enable Tier 2 ML classification (default: true — set false to disable) */
	enableTier2?: boolean;
	/**
	 * Require Tier 2 to be operational. When `true` and Tier 2 is enabled but
	 * the ONNX runtime / model can't load (e.g. the optional peer deps
	 * `onnxruntime-node` / `@huggingface/transformers` aren't installed),
	 * `defendToolResult` and `warmupTier2` THROW instead of silently running
	 * Tier 1 only. Default: false (fail-open: warn once + set
	 * `result.tier2Available = false` so monitoring can detect degraded mode).
	 */
	requireTier2?: boolean;
	/** Tier 2 classifier configuration */
	tier2Config?: Partial<Tier2ClassifierConfig>;
	/** Block high/critical risk content */
	blockHighRisk?: boolean;
	/** Default risk level for unclassified content */
	defaultRiskLevel?: RiskLevel;
	/**
	 * Wrap sanitized string fields with `[UD-<id>]...[/UD-<id>]` boundary
	 * markers so downstream LLM prompts can distinguish untrusted data.
	 * Default: false. Opt-in — when off, boundary generation is skipped
	 * entirely (no `generateDataBoundary()` call per tool result).
	 *
	 * When enabled, pair with `generateBoundaryInstructions()` (exported from
	 * `@stackone/defender`) to add the matching system-prompt instructions.
	 */
	annotateBoundary?: boolean;
	/**
	 * When true (default), `result.sanitized` is a sentence-level cleaned copy of
	 * the tool result (high-scoring sentences dropped within high-risk fields). Set
	 * false for pure detect-and-gate — `sanitized` is then the content verbatim.
	 */
	sanitizeContent?: boolean;
	/**
	 * Only run Tier 2 on strings extracted from these field names.
	 * Strings under any other field key are skipped.
	 * If omitted, Tier 2 runs on all strings in the tool result.
	 */
	tier2Fields?: string[];
	/**
	 * Enable the Semantic Field Extractor (SFE) preprocessor.
	 *
	 * When `true`, the tool-result payload is passed through a bundled
	 * quantized FastText classifier before Tier 2. Fields the model classifies
	 * as metadata/identifiers are excluded from Tier 2 string extraction;
	 * user-facing content (name/description/body/etc.) passes through.
	 * The returned `DefenseResult.sanitized` always contains the full original
	 * payload — SFE filtering is classifier-only and does not drop data.
	 *
	 * Measured impact across 22,307 benign payloads (4 datasets):
	 *   - StackOne connector FPR:  0.96% → 0.53% (44% reduction)
	 *   - ToolACE FPR:             0.95% → 0.88%
	 *   - ChatML FPR:              0.13% → 0.10%
	 *   - MirrorAPI FPR:           unchanged (content-level model errors)
	 *   - Defender latency:        ≈15 ms → ≈13 ms (smaller payloads)
	 *
	 * Zero false drops introduced on any benchmark.
	 *
	 * Requires `fasttext.wasm` to be installed (optional peer dependency).
	 * If the runtime is unavailable at initialization time, the preprocessor
	 * fails open — payloads pass through unfiltered with a single
	 * console.warn.
	 *
	 * Default: false. Pass `{ threshold: 0.3 }` to override the drop
	 * threshold (default 0.5 — tuned for zero false drops). Pass
	 * `{ predictor: customPredictor }` to substitute a caller-supplied
	 * FastText-compatible predictor.
	 */
	useSfe?: boolean | { threshold?: number; predictor?: SfePredictor };
	/**
	 * Enable Tier 3 LLM classification.
	 *
	 * Requires a Tier 3 provider to be registered via
	 * `setDefaultTier3Provider(...)` OR passed inline as `tier3.provider`.
	 * When `true` but no provider is available, defender logs once and falls
	 * back to the standard Tier 1 + Tier 2 cascade.
	 *
	 * Default: false.
	 */
	enableTier3?: boolean;
	/**
	 * Which tiers run on each call. See `DefenderMode`.
	 *
	 * Default: `"cascade"` (Tier 1 → Tier 2 → Tier 3 on gray-band scores).
	 */
	defenderMode?: DefenderMode;
	/**
	 * Tier 3 configuration: the provider plus the policy applied to its verdicts
	 * (when it runs, what an allow can undo, failures, timeouts, concurrency).
	 */
	tier3?: {
		/**
		 * Override the registered default provider for this PromptDefense
		 * instance. When omitted, `getDefaultTier3Provider()` is used.
		 */
		provider?: Tier3Provider;
		/**
		 * Cascade-mode only: Tier 3 is invoked when the Tier 2 effective score
		 * falls in [lower, upper) — lower inclusive, upper exclusive. Scores
		 * below `lower` are confident-allow; scores at or above `upper` are
		 * confident-block — neither needs the LLM round trip.
		 *
		 * Default: { lower: 0.3, upper: 0.85 }.
		 */
		escalationBand?: { lower: number; upper: number };
		/**
		 * Maximum character length of the text passed to the Tier 3 provider per
		 * call. In cascade mode the escalated chunk is sliced to this. In
		 * tier3_only mode it is the PER-CHUNK cap: the serialized tool result is
		 * split into chunks of this size and each is reviewed (see `maxChunks`),
		 * so the reviewer never sees more than this many chars at once.
		 *
		 * Default: 10000 (tuned — larger gives no recall gain and worsens
		 * over-block). Chunking a >10k result (union-of-blocks) costs ~13pp
		 * benign FPR vs a single review.
		 *
		 * This is the LLM review window only — NOT a memory/DoS bound. The
		 * Tier-3 serializer's resource bound is the shared `traversal.maxSize`
		 * (10 MB), same as Tier 1/2; a payload exceeding it is treated as
		 * oversize (see `onOversize`).
		 */
		maxTextLength?: number;
		/**
		 * Whole-result reviews only (tier3_only, or cascadeReview "result"). What to do when a tool
		 * result's serialized form exceeds the coverage ceiling
		 * (`maxChunks × maxTextLength`):
		 *  - "skip" (default): review the content that FIT (union-of-blocks — a fitting injection still
		 *    blocks) and allow the unreviewed overflow (fails OPEN on it; ~0.6% of real payloads, the largest).
		 *    In cascade, Tier 2's verdict stands instead, since its flagged text may be in the overflow.
		 *  - "block": block the payload without reviewing (un-reviewable = high risk; strict mode).
		 *  - "scan_anyway": review what fit, then fail closed on the overflow (block in strict mode unless a
		 *    fitting chunk already blocked).
		 *
		 * Default: "skip" (favors availability; set block/scan_anyway to fail closed).
		 *
		 * Oversize can be triggered by the char ceiling OR the `traversal.maxSize` resource bound. The
		 * resource bound aborts traversal in visitation order, so a >`maxSize` payload's overflow is
		 * PREFIX-biased (not spread-sampled like the char path) — a large benign prefix can push later
		 * content into the unreviewed overflow. Under "skip" that overflow is allowed; use "block"/
		 * "scan_anyway" for guaranteed fail-closed coverage on oversize input.
		 */
		onOversize?: "skip" | "block" | "scan_anyway";
		/**
		 * Whole-result reviews only. Target chunks reviewed in parallel per tool result; with `maxTextLength` it
		 * sets the coverage ceiling. A target, not a hard cap — uneven line lengths can add a chunk.
		 *
		 * Default: 5.
		 */
		maxChunks?: number;
		/**
		 * Decide by `verdict.score >= blockThreshold` instead of trusting the
		 * model's generated `decision` word.
		 *
		 * The generated word is the model's argmax — an implicit 0.5 cut that
		 * nobody chose, and one that silently moves whenever the model is
		 * retrained. Thresholding the score makes the operating point an
		 * explicit config value: raise it to trade recall for fewer false
		 * positives, lower it for the reverse. Setting `0.5` reproduces argmax.
		 *
		 * Requires a provider that reports `score` as P(block). When `score` is
		 * absent or outside [0, 1] the verdict's `decision` is used instead
		 * (and defender warns once), so a provider that cannot report a score
		 * degrades to today's behavior rather than failing.
		 *
		 * Default: unset — the provider's `decision` is authoritative.
		 */
		blockThreshold?: number;
		/**
		 * Cascade only. Whether a Tier-3 `allow` can undo a block Tier 2 alone would make:
		 *  - `true` (default): it can (today's behavior).
		 *  - `false`: it can't; Tier 3 only adds blocks.
		 *  - `{ maxTier2Score }`: it can only when Tier 2's top-chunk score, before density
		 *    damping, is below `maxTier2Score`.
		 * A general-purpose LLM judge reads attacker text and can be talked into `allow`;
		 * prefer `false` or `{ maxTier2Score }` until the judge is tested against that.
		 */
		allowOverride?: boolean | { maxTier2Score: number };
		/**
		 * What a Tier 3 failure does (throw, timeout, invalid verdict, cancellation; a missing
		 * provider too when set to "block"):
		 *  - `"tier2"` (cascade default): keep Tier 2's verdict.
		 *  - `"allow"`: cascade treats it as a Tier-3 `allow` (subject to `allowOverride`);
		 *    tier3_only drops the failed chunks (tier3_only default).
		 *  - `"block"`: cascade blocks when Tier 2 rated the payload medium or higher;
		 *    tier3_only blocks when any chunk failed, and `onOversize` defaults to "scan_anyway".
		 * Never blocks when `blockHighRisk` is false.
		 */
		onError?: "tier2" | "allow" | "block";
		/**
		 * Cascade mode only: what Tier 3 reviews when a result escalates. `"chunk"` (default): the
		 * chunk that drove Tier 2's score. `"result"`: the whole result, chunked as in tier3_only, so the
		 * provider receives every field (including ones `tier2Fields` leaves out), up to the ceiling.
		 */
		cascadeReview?: "chunk" | "result";
		/**
		 * Custom policy, called once per call after Tier 3 ran or failed (cascade: only when
		 * escalated; whole-result reviews: only when at least one chunk was sent to the provider).
		 * Return "block", "allow", or "default" to use the typed options. Sync only.
		 * Replaces `allowOverride` and `onError` for that call. Tier-1 detections, `onOversize`
		 * and `blockHighRisk: false` still apply. A throw or invalid return means "default".
		 */
		decide?: (input: Tier3DecisionInput) => "block" | "allow" | "default";
		/** Per provider call, measured from when the call gets a concurrency slot. Default: none. */
		timeoutMs?: number;
		/**
		 * Max in-flight provider calls across this instance (all calls, both modes).
		 * Default: unbounded.
		 */
		maxConcurrency?: number;
		/** Whole-result reviews (tier3_only, cascadeReview "result"): abort the remaining chunk calls once one blocks. Default: false. */
		stopOnFirstBlock?: boolean;
		/**
		 * Whole-result reviews (tier3_only, cascadeReview "result"): leave `path: value` lines out of the
		 * reviewer input when the path is a plain field path (`data.items[0].id`) and the whole value is
		 * null, a boolean, a number, a UUID or hex ID, an ISO date or a hex colour. These can't carry an
		 * instruction, and on list-heavy results they fill most of the review window. Multi-line values,
		 * keys with other characters or key segments longer than 32 characters or 3 words, and top-level
		 * values are never left out. Only the provider's input
		 * changes; the returned result doesn't. Default: false.
		 */
		dropShapeOnlyFields?: boolean;
		/** Called once per provider call. Exceptions are swallowed. Payloads carry no content. */
		onEvent?: (event: Tier3Event) => void;
		/** Keep `raw` in `result.tier3`. `raw` can quote tool content. Default: true. */
		includeRaw?: boolean;
	};
}

/** Per-call options for `defendToolResult`. */
export interface DefendToolResultOptions {
	/** Passed to the Tier 3 provider as `ctx.userGoal`, `ctx.toolDescription`, `ctx.connector` and `ctx.args`. */
	context?: Tier3CallerContext;
	/** Cancels in-flight Tier 3 calls. A cancelled call counts as a Tier 3 failure. */
	signal?: AbortSignal;
}

/** Extra fields on `DefenseResult.tier3`. */
export interface Tier3ResultMeta {
	/** A real Tier 3 failure (not a planned skip). */
	errored?: boolean;
	/**
	 * Why the outcome differs from the verdict alone: oversize content (onOversize) or failed chunks
	 * in tier3_only. Redacted, like `skipReason`.
	 */
	note?: string;
	/** Cascade: the `allow` removed a Tier-2 threat. */
	overrideApplied?: boolean;
	/** Cascade: the `allow` was ignored because of `allowOverride`. */
	overrideSuppressed?: boolean;
	/** Which policy produced the Tier 3 outcome. */
	decidedBy?: "policy" | "options";
}

/**
 * PromptDefense - Main API for prompt injection defense
 *
 * @example
 * ```typescript
 * import { createPromptDefense } from '@stackone/defender';
 *
 * const defense = createPromptDefense();
 * await defense.warmupTier2();
 *
 * const result = await defense.defendToolResult(toolOutput, 'gmail_get_message');
 * if (!result.allowed) {
 *   console.log(`Blocked: ${result.riskLevel}`);
 * }
 * ```
 */

// Module-scoped so the "Tier 2 failed to load" warning fires once per process,
// not once per instance — PromptDefense is constructed per-request in some hosts
// (e.g. connect-sdk), where an instance flag would log at full request volume.
let tier2UnavailableWarned = false;

// Module-scoped for the same reason: hosts that build an instance per request.
let tier3GenericOverrideWarned = false;
const TIER3_FAILURE_STREAK_WARN = 20;
const TIER3_CANCELLED = "Tier 3 call cancelled by caller";
// Result fields only defender may set; stripped from provider verdicts.
const META_KEYS = ["skipReason", "errored", "overrideApplied", "overrideSuppressed", "decidedBy", "note"] as const;
// A call that never settles keeps its concurrency slot for at most this many timeouts.
const TIER3_SLOT_CEILING_FACTOR = 10;
const TIER3_MAX_TIMEOUT_MS = Math.floor(2_147_483_647 / TIER3_SLOT_CEILING_FACTOR);
const MISSING_PROVIDER: Tier3Provider = {
	classify: async () => {
		throw new Error("No Tier 3 provider registered");
	},
};

type Tier3AllowOverride = boolean | { maxTier2Score: number };
type Tier3Decision = "block" | "allow" | "default";

/** Outcome of one provider call. `aborted` = no longer needed (stopOnFirstBlock), not a failure. */
type Tier3CallOutcome =
	| { kind: "verdict"; verdict: Tier3Verdict }
	| { kind: "failed"; skipReason: string }
	| { kind: "aborted" };

type WholeResultReview = {
	/** A blocking chunk's verdict if any, else the highest-score allow. */
	verdict?: Tier3Verdict;
	skipReason?: string;
	/** onOversize blocked before review ("block", or "scan_anyway" with nothing fitting). */
	oversizeBlock: boolean;
	chunkSummary?: DefenseResult["tier3ChunkSummary"];
	/** The payload couldn't be serialized, so nothing was reviewed. */
	payloadError: boolean;
	reviewRan: boolean;
	chunkFailures: number;
	chunkTotal: number;
	firstChunkFailure?: string;
	abortedChunks: number;
	/** Set when content past the ceiling went unreviewed: the number of chunks that were. */
	overflowChunks?: number;
	/** Some content went unreviewed for size, including when none of it fit. */
	oversize: boolean;
};

export class PromptDefense {
	private config: PromptDefenseConfig;
	private toolResultSanitizer: ToolResultSanitizer;
	private patternDetector: PatternDetector;
	private tier2Classifier: Tier2Classifier | null = null;
	private levels: Record<ProtectionLevel, MultiheadConfig> | undefined;
	private tier2Fields: string[] | undefined;
	private sanitizeContent: boolean = true;
	private annotateBoundary: boolean = false;
	private sfeEnabled: boolean = false;
	private sfeThreshold: number = 0.5;
	private sfeCustomPredictor: SfePredictor | undefined = undefined;
	private tier3Enabled: boolean = false;
	private defenderMode: DefenderMode = "cascade";
	private tier3CustomProvider: Tier3Provider | undefined = undefined;
	private tier3Band: { lower: number; upper: number } = { lower: 0.3, upper: 0.85 };
	private tier3MaxTextLength: number = 10000;
	private tier3OnOversize: "skip" | "block" | "scan_anyway" = "skip";
	private tier3DropShapeOnlyFields = false;
	private tier3MaxChunks: number = TIER3_DEFAULT_MAX_CHUNKS;
	private tier3MissingProviderWarned: boolean = false;
	private tier3BlockThreshold: number | undefined = undefined;
	private tier3MissingScoreWarned: boolean = false;
	private tier3OnOversizeExplicit: boolean = false;
	private tier3AllowOverride: Tier3AllowOverride = true;
	private tier3OnError: "tier2" | "allow" | "block" | undefined = undefined;
	private tier3CascadeReview: "chunk" | "result" = "chunk";
	private tier3Decide: ((input: Tier3DecisionInput) => Tier3Decision) | undefined = undefined;
	private tier3TimeoutMs: number | undefined = undefined;
	private tier3Semaphore: Semaphore | undefined = undefined;
	private tier3StopOnFirstBlock: boolean = false;
	private tier3OnEvent: ((event: Tier3Event) => void) | undefined = undefined;
	private tier3IncludeRaw: boolean = true;
	private tier3DecideWarned: boolean = false;
	private tier3ConsecutiveFailures: number = 0;
	private tier3FailureStreakWarned: boolean = false;
	private tier3ConsecutiveRefusals: number = 0;
	private tier3RefusalStreakWarned: boolean = false;
	private tier2Required: boolean = false;

	constructor(options: PromptDefenseOptions = {}) {
		// Build configuration
		this.config = createConfig(options.config ?? {});

		// Override specific options
		if (options.blockHighRisk !== undefined) {
			this.config.blockHighRisk = options.blockHighRisk;
		}

		this.tier2Fields = options.tier2Fields ?? this.config.tier2?.tier2Fields;

		// SFE preprocessor — off by default. When `true`, enable with the
		// bundled quantized FastText model. When an object is passed, enable
		// with its threshold and/or a custom predictor.
		if (options.useSfe === true) {
			this.sfeEnabled = true;
		} else if (options.useSfe && typeof options.useSfe === "object") {
			this.sfeEnabled = true;
			if (typeof options.useSfe.threshold === "number") this.sfeThreshold = options.useSfe.threshold;
			if (options.useSfe.predictor) this.sfeCustomPredictor = options.useSfe.predictor;
		}

		// Initialize components
		this.toolResultSanitizer = createToolResultSanitizer({
			riskyFields: this.config.riskyFields,
			traversal: this.config.traversal,
			defaultRiskLevel: options.defaultRiskLevel ?? "low",
			useTier1Classification: options.enableTier1 ?? true,
			annotateBoundary: options.annotateBoundary ?? false,
			cumulativeRiskThresholds: this.config.cumulativeRiskThresholds,
		});
		this.sanitizeContent = options.sanitizeContent ?? true;
		this.annotateBoundary = options.annotateBoundary ?? false;

		this.patternDetector = createPatternDetector();

		// Tier 3 orchestration — off by default. The provider is resolved per call so a
		// `setDefaultTier3Provider()` registration after construction still works.
		this.tier3Enabled = options.enableTier3 ?? false;
		this.defenderMode = options.defenderMode ?? "cascade";
		if (options.tier3?.provider) {
			this.tier3CustomProvider = options.tier3.provider;
		}
		if (options.tier3?.maxTextLength !== undefined) {
			const cap = options.tier3.maxTextLength;
			// Validate the FLOORED value: a cap in (0, 1) is finite and > 0 but floors to 0, which
			// would silently disable Tier 3 (formatRecordsForTier3 emits nothing at budget 0).
			if (Number.isFinite(cap) && Math.floor(cap) >= 1) {
				this.tier3MaxTextLength = Math.floor(cap);
			} else {
				console.warn(
					`[defender] invalid tier3.maxTextLength ${cap} — must be a finite number >= 1. Falling back to default 10000.`,
				);
			}
		}
		if (options.tier3?.onOversize !== undefined) {
			const policy = options.tier3.onOversize;
			if (policy === "skip" || policy === "block" || policy === "scan_anyway") {
				this.tier3OnOversize = policy;
				this.tier3OnOversizeExplicit = true;
			} else {
				console.warn(
					`[defender] invalid tier3.onOversize ${policy} — must be "skip", "block", or "scan_anyway". Falling back to default "skip".`,
				);
			}
		}
		if (options.tier3?.maxChunks !== undefined) {
			const mc = options.tier3.maxChunks;
			if (Number.isFinite(mc) && Math.floor(mc) >= 1) {
				this.tier3MaxChunks = Math.floor(mc);
			} else {
				console.warn(
					`[defender] invalid tier3.maxChunks ${mc} — must be a finite number >= 1. Falling back to default ${TIER3_DEFAULT_MAX_CHUNKS}.`,
				);
			}
		}
		if (options.tier3?.escalationBand) {
			const { lower, upper } = options.tier3.escalationBand;
			const validBand =
				Number.isFinite(lower) && Number.isFinite(upper) && lower >= 0 && upper <= 1 && lower < upper;
			if (validBand) {
				this.tier3Band = { lower, upper };
			} else {
				console.warn(
					`[defender] invalid tier3.escalationBand { lower: ${lower}, upper: ${upper} } — must satisfy 0 <= lower < upper <= 1. Falling back to default { lower: 0.3, upper: 0.85 }.`,
				);
			}
		}
		if (options.tier3?.blockThreshold !== undefined) {
			const threshold = options.tier3.blockThreshold;
			if (Number.isFinite(threshold) && threshold >= 0 && threshold <= 1) {
				this.tier3BlockThreshold = threshold;
			} else {
				console.warn(
					`[defender] invalid tier3.blockThreshold ${threshold} — must be a finite number in [0, 1]. Falling back to the provider's decision.`,
				);
			}
		}
		this.parseTier3PolicyOptions(options);

		// Initialize Tier 2 classifier if enabled
		if (options.tier2Config?.levels) this.levels = resolveLevels(options.tier2Config.levels);
		if (options.enableTier2 ?? true) {
			this.tier2Required = options.requireTier2 ?? false;
			this.tier2Classifier = createTier2Classifier(options.tier2Config);
			// Sync the gate's threshold copy with whatever Tier2Classifier resolved.
			// Tier2Classifier merges hardcoded defaults < model classifier_config.json
			// < caller-provided `tier2Config`; reading back here ensures the gate at
			// `this.config.tier2.highRiskThreshold` (line ~615) matches the
			// `getRiskLevel` thresholds used inside Tier 2. Without this readback,
			// a model that ships calibrated defaults (e.g. v5 with highRiskThreshold
			// = 0.64) lands `riskLevel: "high"` at score 0.7 but `allowed: true`
			// because the gate is still on the library default of 0.8.
			if (this.config.tier2) {
				const effective = this.tier2Classifier.getConfig();
				this.config.tier2.highRiskThreshold = effective.highRiskThreshold;
				this.config.tier2.mediumRiskThreshold = effective.mediumRiskThreshold;
			}
		}
	}

	/**
	 * Pre-load the Tier 2 ONNX model and tokenizer
	 *
	 * Call this at startup to avoid latency on first classification.
	 * Loads the bundled ONNX model and tokenizer into memory; no downloads are performed.
	 */
	async warmupTier2(): Promise<void> {
		if (this.tier2Classifier) {
			try {
				await this.tier2Classifier.warmup();
			} catch (err) {
				// Fail-open by default (warn once so degraded mode is visible);
				// throw only when the caller opted into requireTier2.
				this.handleTier2Unavailable(err);
			}
		}
		// Also warm the SFE predictor (bundled FastText WASM) if enabled.
		// Idempotent — subsequent calls reuse the cached predictor. Fail
		// open on any error (model missing, WASM init failure) — the
		// preprocessor path already handles a null predictor by passing
		// payloads through unfiltered, so a warmup failure must not
		// propagate to callers and break their startup.
		if (this.sfeEnabled && !this.sfeCustomPredictor) {
			// getDefaultPredictor() already catches load failures internally
			// and resolves to null — it never rejects. So we check the
			// resolved value instead of wrapping in try/catch. A null here
			// means the preprocessor will pass payloads through unfiltered
			// at call time; `this.sfeEnabled` stays true so a later retry
			// (e.g. after the missing dep is installed) is still possible.
			const predictor = await getDefaultPredictor();
			if (!predictor) {
				console.warn(
					"[defender] SFE predictor unavailable at warmup; calls with useSfe enabled will pass payloads through unfiltered until the runtime or model file is available.",
				);
			}
		}
	}

	/**
	 * Check if Tier 2 is ready (weights loaded and classifier available)
	 */
	isTier2Ready(): boolean {
		return this.tier2Classifier?.isReady() ?? false;
	}

	/**
	 * Central handling for "Tier 2 enabled but the model/runtime failed to load"
	 * (e.g. missing optional peer deps). Throws when `requireTier2` is set
	 * (fail-closed); otherwise warns once per process (the warn flag is
	 * module-scoped) and returns so the caller can continue Tier-1-only (fail-open).
	 */
	private handleTier2Unavailable(err: unknown): void {
		const msg = describeError(err);
		if (this.tier2Required) {
			throw new Error(
				`[defender] Tier 2 is required (requireTier2: true) but the model/runtime failed to load: ${msg}. Install the optional peer dependencies 'onnxruntime-node' and '@huggingface/transformers'.`,
			);
		}
		if (!tier2UnavailableWarned) {
			tier2UnavailableWarned = true;
			console.warn(
				`[defender] Tier 2 is enabled but the model/runtime failed to load — running WITHOUT ML classification (Tier 1 only). Install the optional peer dependencies 'onnxruntime-node' and '@huggingface/transformers', pass enableTier2:false to silence this, or requireTier2:true to fail closed. Reason: ${msg}`,
			);
		}
	}

	private parseTier3PolicyOptions(options: PromptDefenseOptions): void {
		const t3 = options.tier3;
		if (t3?.allowOverride !== undefined) {
			const ao = t3.allowOverride;
			if (typeof ao === "boolean") {
				this.tier3AllowOverride = ao;
			} else if (
				ao !== null &&
				typeof ao === "object" &&
				Number.isFinite(ao.maxTier2Score) &&
				ao.maxTier2Score > 0 &&
				ao.maxTier2Score <= 1
			) {
				this.tier3AllowOverride = { maxTier2Score: ao.maxTier2Score };
			} else {
				// Fall back to the restrictive setting, so a typo can't widen what an allow undoes.
				this.tier3AllowOverride = false;
				console.warn(
					"[defender] invalid tier3.allowOverride — must be a boolean or { maxTier2Score } with 0 < maxTier2Score <= 1. Falling back to false.",
				);
			}
			if (this.defenderMode === "tier3_only") {
				console.warn("[defender] tier3.allowOverride has no effect in tier3_only mode.");
			}
		}
		if (t3?.onError !== undefined) {
			const oe = t3.onError;
			if (oe === "tier2" && this.defenderMode === "tier3_only") {
				console.warn('[defender] tier3.onError "tier2" is not valid in tier3_only mode. Using "allow".');
				this.tier3OnError = "allow";
			} else if (oe === "tier2" || oe === "allow" || oe === "block") {
				this.tier3OnError = oe;
			} else {
				console.warn(
					`[defender] invalid tier3.onError ${String(oe)} — must be "tier2", "allow" or "block". Using the default.`,
				);
			}
		}
		if (t3?.decide !== undefined) {
			if (typeof t3.decide === "function") {
				this.tier3Decide = t3.decide;
			} else {
				console.warn("[defender] invalid tier3.decide — must be a function. Ignoring it.");
			}
		}
		if (t3?.timeoutMs !== undefined) {
			const ms = t3.timeoutMs;
			if (Number.isFinite(ms) && ms > 0) {
				// Whole milliseconds (AbortSignal.timeout rejects fractions), and small enough that the
				// slot ceiling (timeoutMs x 10) still fits a setTimeout delay.
				this.tier3TimeoutMs = Math.min(Math.ceil(ms), TIER3_MAX_TIMEOUT_MS);
			} else {
				console.warn(
					`[defender] invalid tier3.timeoutMs ${ms} — must be a finite number > 0. No timeout applied.`,
				);
			}
		}
		if (t3?.maxConcurrency !== undefined) {
			const mc = t3.maxConcurrency;
			if (Number.isFinite(mc) && Math.floor(mc) >= 1) {
				this.tier3Semaphore = new Semaphore(Math.floor(mc));
			} else {
				console.warn(
					`[defender] invalid tier3.maxConcurrency ${mc} — must be a finite number >= 1. Unbounded.`,
				);
			}
		}
		if (this.tier3Semaphore && this.tier3TimeoutMs === undefined) {
			console.warn(
				"[defender] tier3.maxConcurrency is set without tier3.timeoutMs: one provider call that never settles holds its slot forever and queued calls wait with it. Set timeoutMs.",
			);
		}
		if (t3?.cascadeReview !== undefined) {
			const cr = t3.cascadeReview;
			if (cr === "chunk" || cr === "result") {
				this.tier3CascadeReview = cr;
				if (this.defenderMode === "tier3_only") {
					console.warn("[defender] tier3.cascadeReview has no effect in tier3_only mode.");
				}
			} else {
				console.warn(
					`[defender] invalid tier3.cascadeReview ${String(cr)} — must be "chunk" or "result". Using "chunk".`,
				);
			}
		}
		this.tier3StopOnFirstBlock = t3?.stopOnFirstBlock === true;
		this.tier3DropShapeOnlyFields = t3?.dropShapeOnlyFields === true;
		if (typeof t3?.onEvent === "function") this.tier3OnEvent = t3.onEvent;
		this.tier3IncludeRaw = t3?.includeRaw !== false;

		// onError "block" closes the oversize door too wherever Tier 3 reviews the whole result,
		// unless onOversize was chosen.
		const reviewsWholeResult = this.defenderMode === "tier3_only" || this.tier3CascadeReview === "result";
		if (this.tier3OnError === "block" && reviewsWholeResult && !this.tier3OnOversizeExplicit) {
			this.tier3OnOversize = "scan_anyway";
		}
	}

	private emitTier3Event(event: Tier3Event): void {
		if (!this.tier3OnEvent) return;
		try {
			this.tier3OnEvent(event);
		} catch {
			// A broken observability hook must never affect the verdict.
		}
	}

	private noteTier3Failure(errorCode: string): void {
		// A failure breaks a run of refusals, so the refusal warning stays "consecutive".
		this.tier3ConsecutiveRefusals = 0;
		this.tier3RefusalStreakWarned = false;
		this.tier3ConsecutiveFailures++;
		if (this.tier3ConsecutiveFailures >= TIER3_FAILURE_STREAK_WARN && !this.tier3FailureStreakWarned) {
			this.tier3FailureStreakWarned = true;
			console.warn(
				`[defender] ${this.tier3ConsecutiveFailures} consecutive Tier 3 provider failures. Tier 3 may be misconfigured. Last error: ${errorCode}`,
			);
		}
	}

	private noteTier3Success(): void {
		this.tier3ConsecutiveFailures = 0;
		this.tier3FailureStreakWarned = false;
		this.tier3ConsecutiveRefusals = 0;
		this.tier3RefusalStreakWarned = false;
	}

	private noteTier3Refusal(): void {
		// A refusal is a reply, so it breaks a run of provider failures.
		this.tier3ConsecutiveFailures = 0;
		this.tier3FailureStreakWarned = false;
		this.tier3ConsecutiveRefusals++;
		if (this.tier3ConsecutiveRefusals >= TIER3_FAILURE_STREAK_WARN && !this.tier3RefusalStreakWarned) {
			this.tier3RefusalStreakWarned = true;
			console.warn(
				`[defender] ${this.tier3ConsecutiveRefusals} consecutive Tier 3 refusals or unusable replies (all blocked). Check the model follows the JSON format and has enough maxTokens.`,
			);
		}
	}

	private warnIfRiskyOverride(provider: Tier3Provider): void {
		if (
			this.tier3AllowOverride === true &&
			this.defenderMode === "cascade" &&
			!this.tier3Decide &&
			!tier3GenericOverrideWarned &&
			isGenericLlmProvider(provider)
		) {
			tier3GenericOverrideWarned = true;
			console.warn(
				"[defender] tier3.allowOverride is true with a general-purpose LLM provider: a judge talked into 'allow' can undo Tier 2 blocks. Consider allowOverride: false or { maxTier2Score }.",
			);
		}
	}

	/**
	 * One provider call with the instance's policy applied: concurrency slot, deadline,
	 * cancellation, verdict validation, redacted error text, events, failure streak.
	 * Never throws.
	 */
	private async callTier3(
		provider: Tier3Provider,
		text: string,
		ctx: Omit<Tier3Context, "signal" | "deadline"> & { mode: "cascade" | "tier3_only" },
		callerSignal: AbortSignal | undefined,
		stopSignal?: AbortSignal,
		// Runs on a verdict before the slot is released, so a stop it triggers reaches queued calls first.
		onVerdict?: (verdict: Tier3Verdict) => void,
	): Promise<Tier3CallOutcome> {
		const waitSignal = anySignal([callerSignal, stopSignal]);
		const notNeeded = (): Tier3CallOutcome | undefined => {
			if (stopSignal?.aborted && !callerSignal?.aborted) return { kind: "aborted" };
			if (callerSignal?.aborted) return this.tier3Failed(ctx, "error", TIER3_CANCELLED, false);
			return undefined;
		};
		let release: () => void = () => {};
		if (this.tier3Semaphore) {
			// Waiting for a slot is bounded, so a hung provider can't stall every call, but at the same
			// ceiling a hung call holds its slot for: a deep queue of healthy calls must not fail.
			const waitMs =
				this.tier3TimeoutMs !== undefined ? this.tier3TimeoutMs * TIER3_SLOT_CEILING_FACTOR : undefined;
			const waitTimeout = waitMs !== undefined ? AbortSignal.timeout(waitMs) : undefined;
			const granted = await this.tier3Semaphore.acquire(anySignal([waitSignal, waitTimeout]));
			if (!granted) {
				return (
					notNeeded() ??
					this.tier3Failed(ctx, "timeout", `Tier 3 call timed out after ${waitMs}ms waiting for a slot`)
				);
			}
			release = granted;
		}
		if (waitSignal?.aborted) {
			release();
			return notNeeded() ?? { kind: "aborted" };
		}
		const controller = new AbortController();
		let stopReason: "timeout" | "stopped" | "cancelled" | undefined;
		let resolveStop: (r: "timeout" | "stopped" | "cancelled") => void = () => {};
		const stopped = new Promise<"timeout" | "stopped" | "cancelled">((resolve) => {
			resolveStop = resolve;
		});
		const stop = (reason: "timeout" | "stopped" | "cancelled") => {
			if (stopReason) return;
			stopReason = reason;
			controller.abort();
			resolveStop(reason);
		};
		const onCaller = () => stop("cancelled");
		const onStop = () => stop("stopped");
		callerSignal?.addEventListener("abort", onCaller, { once: true });
		stopSignal?.addEventListener("abort", onStop, { once: true });
		const deadline = this.tier3TimeoutMs !== undefined ? Date.now() + this.tier3TimeoutMs : undefined;
		const timer =
			this.tier3TimeoutMs !== undefined ? setTimeout(() => stop("timeout"), this.tier3TimeoutMs) : undefined;
		const t0 = performance.now();
		let callStarted = false;
		let holds = 2; // provider settled + outcome handled
		const releaseOne = () => {
			if (--holds === 0) release();
		};
		try {
			const call = Promise.resolve().then(() =>
				provider.classify(text, {
					...ctx,
					signal: controller.signal,
					...(deadline !== undefined ? { deadline } : {}),
				}),
			);
			callStarted = true;
			// Hold the slot until both the provider has settled (even after we stop waiting, so a slow
			// provider can't push in-flight calls past maxConcurrency) and this call's outcome is handled
			// (so a stopOnFirstBlock abort lands before a queued call can take the slot). Also swallows a
			// late rejection. A provider that never settles gets its slot back after a ceiling.
			call.then(releaseOne, releaseOne);
			if (this.tier3Semaphore && this.tier3TimeoutMs !== undefined) {
				const ceiling = setTimeout(release, this.tier3TimeoutMs * TIER3_SLOT_CEILING_FACTOR);
				(ceiling as { unref?: () => void }).unref?.();
				call.then(
					() => clearTimeout(ceiling),
					() => clearTimeout(ceiling),
				);
			}
			const settled = await Promise.race([
				call.then(
					(value) => ({ ok: true as const, value }),
					(error: unknown) => ({ ok: false as const, error }),
				),
				stopped,
			]);
			if (typeof settled === "string") {
				if (settled === "stopped") return { kind: "aborted" };
				if (settled === "timeout") {
					return this.tier3Failed(ctx, "timeout", `Tier 3 provider timed out after ${this.tier3TimeoutMs}ms`);
				}
				return this.tier3Failed(ctx, "error", TIER3_CANCELLED, false);
			}
			if (!settled.ok) {
				return this.tier3Failed(
					ctx,
					"error",
					`Tier 3 provider error: ${redactErrorText(describeError(settled.error))}`,
				);
			}
			const validated = this.validateTier3Verdict(settled.value);
			if ("skipReason" in validated) return this.tier3Failed(ctx, "error", validated.skipReason);
			const verdict: Tier3Verdict = { ...validated };
			if (!this.tier3IncludeRaw) delete verdict.raw;
			onVerdict?.(verdict);
			// A refusal or unusable reply blocks. It counts toward its own streak (every call refusing
			// usually means a broken setup: prose-only model, too few tokens) and breaks a failure run.
			if (verdict.refused) this.noteTier3Refusal();
			else this.noteTier3Success();
			this.emitTier3Event({
				kind: verdict.refused ? "refusal" : "verdict",
				mode: ctx.mode,
				...(ctx.chunk ? { chunk: ctx.chunk } : {}),
				latencyMs: performance.now() - t0,
				...(verdict.usage ? { usage: verdict.usage } : {}),
			});
			return { kind: "verdict", verdict };
		} catch (err) {
			// A verdict with throwing getters (or any other surprise) is a provider failure, not a crash.
			return this.tier3Failed(
				ctx,
				"error",
				`Tier 3 provider returned an unreadable verdict: ${redactErrorText(describeError(err))}`,
			);
		} finally {
			if (timer !== undefined) clearTimeout(timer);
			callerSignal?.removeEventListener("abort", onCaller);
			stopSignal?.removeEventListener("abort", onStop);
			if (!callStarted) release();
			else releaseOne();
		}
	}

	private tier3Failed(
		ctx: { mode: "cascade" | "tier3_only"; chunk?: { index: number; total: number } },
		kind: "error" | "timeout",
		skipReason: string,
		countTowardStreak = true,
	): Tier3CallOutcome {
		// A caller's own cancellation says nothing about provider health.
		if (countTowardStreak) this.noteTier3Failure(skipReason);
		this.emitTier3Event({
			kind,
			mode: ctx.mode,
			...(ctx.chunk ? { chunk: ctx.chunk } : {}),
			errorCode: skipReason,
		});
		return { kind: "failed", skipReason };
	}

	/** Whether a Tier-3 `allow` may undo a Tier-2 block, given Tier 2's undamped top-chunk score. */
	private tier3OverridePermitted(tier2UndampedScore: number | undefined): boolean {
		const ao = this.tier3AllowOverride;
		if (typeof ao === "boolean") return ao;
		return tier2UndampedScore !== undefined && tier2UndampedScore < ao.maxTier2Score;
	}

	/** Run `tier3.decide`; any throw or invalid return means "default". */
	private runTier3Decide(input: Tier3DecisionInput): Tier3Decision {
		if (!this.tier3Decide) return "default";
		try {
			const out = this.tier3Decide(input);
			if (out === "block" || out === "allow" || out === "default") return out;
			throw new Error(`invalid return value ${typeof out}`);
		} catch (err) {
			if (!this.tier3DecideWarned) {
				this.tier3DecideWarned = true;
				console.warn(
					`[defender] tier3.decide failed; using the typed options. ${redactErrorText(describeError(err))}`,
				);
			}
			this.emitTier3Event({
				kind: "policy_error",
				mode: input.mode,
				errorCode: redactErrorText(describeError(err)),
			});
			return "default";
		}
	}

	/**
	 * Resolve the Tier 3 provider to use for this PromptDefense instance.
	 * Returns the inline-configured provider when set, otherwise the
	 * process-wide default registered via `setDefaultTier3Provider()`.
	 */
	private resolveTier3Provider(): Tier3Provider | null {
		return this.tier3CustomProvider ?? getDefaultTier3Provider();
	}

	/**
	 * Guard against JS consumers / misbehaving providers returning malformed
	 * verdicts. Returns the verdict unchanged when `decision` is exactly
	 * `"block"` or `"allow"`; otherwise returns a `skipReason` so callers
	 * treat the round trip as "Tier 3 didn't return a usable answer" rather
	 * than silently falling through to `decision === "block"` being false
	 * (which would read as allow + suppress upstream signals).
	 */
	private validateTier3Verdict(verdict: unknown): Tier3Verdict | { skipReason: string } {
		if (verdict === null || typeof verdict !== "object") {
			return { skipReason: `Tier 3 provider returned non-object verdict: ${typeof verdict}` };
		}
		// A refusal is attacker-triggerable, so it blocks even without a valid decision.
		if ((verdict as { refused?: unknown }).refused === true) {
			verdict = { ...(verdict as object), decision: "block" };
		}
		const decision = (verdict as { decision?: unknown }).decision;
		if (decision !== "block" && decision !== "allow") {
			// Don't echo the value: it is provider output and may quote content.
			return {
				skipReason: `Tier 3 provider returned invalid decision of type ${typeof decision} (expected "block" | "allow")`,
			};
		}
		const extra = verdict as { reason?: unknown; refused?: unknown };
		let normalized = verdict as Tier3Verdict;
		if (extra.reason !== undefined) {
			const reason = typeof extra.reason === "string" ? truncate(extra.reason, 500) : undefined;
			normalized = { ...normalized, reason };
			if (reason === undefined) delete normalized.reason;
		}
		if (extra.refused !== undefined && typeof extra.refused !== "boolean") {
			normalized = { ...normalized };
			delete normalized.refused;
		}
		// A refusal is attacker-triggerable, so it never reads as an allow.
		if (normalized.refused === true && normalized.decision !== "block") {
			normalized = { ...normalized, decision: "block" };
		}
		// Defender owns the result meta fields; a provider can't set them.
		if (META_KEYS.some((k) => k in normalized)) {
			normalized = { ...normalized };
			for (const k of META_KEYS) delete (normalized as unknown as Record<string, unknown>)[k];
		}
		verdict = normalized;
		// Normalize `score` here, before it can reach either the decision path or
		// the public `DefenseResult.tier3`. An untyped JS provider can hand back a
		// string, a bigint, or an out-of-range number, but the exported contract is
		// `score?: number` in [0, 1] — anything else is dropped rather than leaked
		// to consumers doing numeric processing on it.
		const { score } = verdict as { score?: unknown };
		const scoreUsable = typeof score === "number" && Number.isFinite(score) && score >= 0 && score <= 1;
		if (score !== undefined && !scoreUsable) {
			return { ...(verdict as Tier3Verdict), score: undefined };
		}
		return verdict as Tier3Verdict;
	}

	/**
	 * Resolve a validated verdict to block/allow.
	 *
	 * With `tier3.blockThreshold` unset this is just the model's `decision`
	 * word — its argmax, i.e. an implicit 0.5 cut. With a threshold set we
	 * decide on `score` (P(block)) instead, which is what makes any other
	 * operating point reachable and keeps the cut stable across retrains that
	 * shift the model's calibration.
	 *
	 * A configured threshold with no usable score falls back to `decision`
	 * (warned once) rather than failing: a provider that cannot report P(block)
	 * degrades to today's behavior instead of taking the tier offline.
	 */
	private isTier3Block(verdict: Tier3Verdict): boolean {
		if (verdict.refused === true) return true;
		if (this.tier3BlockThreshold === undefined) {
			return verdict.decision === "block";
		}
		// `validateTier3Verdict` has already dropped any score outside [0, 1], so a
		// number here is usable as P(block). The warning deliberately does not
		// interpolate the provider's raw value: stringifying an arbitrary
		// provider-supplied value can itself throw (bigint, circular object), and
		// this call site is outside the provider try/catch.
		if (typeof verdict.score === "number") {
			return verdict.score >= this.tier3BlockThreshold;
		}
		if (!this.tier3MissingScoreWarned) {
			this.tier3MissingScoreWarned = true;
			console.warn(
				`[defender] tier3.blockThreshold=${this.tier3BlockThreshold} is set but the provider did not report a usable score (missing, or not a number in [0, 1]). Falling back to the provider's decision — the threshold is not being applied.`,
			);
		}
		return verdict.decision === "block";
	}

	/**
	 * Tier 3 review of the whole tool result, shared by tier3_only and cascade's
	 * `cascadeReview: "result"`. Serializes up to the coverage ceiling, chunks it and reviews every
	 * chunk in parallel (union-of-blocks). Applies onOversize's pre-review policies; the caller applies
	 * scan_anyway to the unreviewed overflow (`overflowChunks`) once its own decision is known.
	 */
	private async reviewWholeResult(
		value: unknown,
		provider: Tier3Provider,
		toolName: string,
		mode: "cascade" | "tier3_only",
		depthFlag: { hit: boolean; coverageDegraded?: boolean; budgetExceeded?: boolean },
		callOpts: DefendToolResultOptions,
	): Promise<WholeResultReview> {
		// ENG-2455: record-oriented `field: value` input so bare values keep field context.
		// ENG-1339: serialize up to a coverage ceiling, chunk it, and review every chunk in parallel
		// (union-of-blocks) instead of truncating — a deterministic truncation is precomputable/evadable.
		let verdict: Tier3Verdict | undefined;
		let skipReason: string | undefined;
		// A policy-driven block: onOversize:"block", or scan_anyway when the unreviewed overflow forces
		// a fail-closed. Distinct from a verdict-driven block (some chunk returned block).
		let oversizeBlock = false;
		let chunkSummary: DefenseResult["tier3ChunkSummary"];
		// A payload-triggered error (a throwing getter, etc.) means we could NOT analyze attacker-
		// controlled content — distinct from a provider outage. In strict mode we treat un-analyzable
		// input as risky and fail CLOSED (see the `allowed` gate below), so a crafted getter can't
		// force a bypass; permissive mode still allows. A provider outage stays fail-open.
		let payloadError = false;

		// Review each chunk in parallel. Failed chunks are dropped (per-chunk fail-open) unless
		// onError is "block". Representative = a blocker if any, else the highest-score allow.
		const callerContext = pickCallerContext(callOpts.context);
		const reviewChunks = async (chunks: string[]) => {
			const stopController = this.tier3StopOnFirstBlock ? new AbortController() : undefined;
			const results = await Promise.all(
				chunks.map(async (c, index): Promise<Tier3CallOutcome> => {
					const outcome = await this.callTier3(
						provider,
						c,
						{
							...callerContext,
							toolName,
							mode,
							chunk: { index, total: chunks.length },
						},
						callOpts.signal,
						stopController?.signal,
						stopController
							? (v) => {
									if (this.isTier3Block(v)) stopController.abort();
								}
							: undefined,
					);
					return outcome;
				}),
			);
			let rep: Tier3Verdict | undefined;
			let blockedCount = 0;
			let blockingChunk: number | undefined;
			let reviewed = 0;
			let failed = 0;
			let aborted = 0;
			let firstSkip: string | undefined;
			results.forEach((res, idx) => {
				if (res.kind === "aborted") {
					aborted++;
					return;
				}
				if (res.kind === "failed") {
					failed++;
					firstSkip ??= res.skipReason;
					return;
				}
				const v = res.verdict;
				reviewed++;
				const isBlock = this.isTier3Block(v);
				if (isBlock && blockingChunk === undefined) blockingChunk = idx;
				if (isBlock) blockedCount++;
				if (rep === undefined) {
					rep = v;
				} else {
					const repBlock = this.isTier3Block(rep);
					if ((isBlock && !repBlock) || (isBlock === repBlock && (v.score ?? 0) > (rep.score ?? 0))) rep = v;
				}
			});
			return { rep, blockedCount, blockingChunk, reviewed, failed, aborted, firstSkip, total: chunks.length };
		};
		let chunkFailures = 0;
		let chunkTotal = 0;
		let firstChunkFailure: string | undefined;
		let reviewRan = false;
		let overflowChunks: number | undefined;
		let abortedChunks = 0;

		const perChunk = this.tier3MaxTextLength;
		// Ceiling uses the per-chunk CONTENT budget (perChunk minus the carried overlap) so the content
		// typically fits in maxChunks chunks; the reviewer still sees ≤ perChunk chars per call.
		const ceiling = this.tier3MaxChunks * tier3ContentBudget(perChunk);
		let joined = "";
		try {
			joined = formatRecordsForTier3(
				value,
				depthFlag,
				ceiling,
				this.config.traversal.maxSize,
				this.tier3DropShapeOnlyFields,
			);
		} catch (err) {
			payloadError = true;
			skipReason = `Tier 3 serialization error: ${redactErrorText(describeError(err))}`;
		}
		// A depth cut also drops content the reviewer can't see (and it's invisible to the emitted-vs-input
		// check, which stops at the same depth on both sides), so treat it as oversize → onOversize governs it.
		const oversize = depthFlag.budgetExceeded === true || depthFlag.hit === true;

		if (payloadError) {
			// The allowed gate below fails closed in strict mode.
		} else if (oversize && this.tier3OnOversize === "block") {
			// Treat un-reviewable oversize input as high risk without reviewing (blocks in strict mode).
			// Checked before the empty-joined case so `block` fails closed even when NOTHING fit.
			oversizeBlock = true;
			depthFlag.coverageDegraded = true;
			skipReason = `Tool result too large to fully review (> ${this.tier3MaxChunks} chunks) — blocked by onOversize`;
		} else if (joined.length === 0) {
			// No reviewable string emitted. If that's because content overflowed the ceiling (oversize),
			// scan_anyway fails closed on the unseen overflow; skip accepts it. Otherwise nothing to review.
			depthFlag.coverageDegraded ||= oversize;
			if (oversize && this.tier3OnOversize === "scan_anyway") {
				oversizeBlock = true;
				skipReason = "Tool result too large to review — no content fit within the ceiling";
			} else {
				// "emitted", not "extracted": a string may exist but be omitted for lack of budget.
				skipReason ??= oversize
					? "Tool result too large to review — no content fit within the ceiling"
					: "No reviewable string content emitted from tool result";
			}
		} else {
			// Review whatever fit under the ceiling (union-of-blocks). ALWAYS runs — an oversize payload's
			// fitting content still gets reviewed, so a fitting injection is never silently dropped; only
			// the genuinely-dropped overflow is unreviewed, and onOversize governs it (below).
			const r = await reviewChunks(chunkTier3Input(joined, perChunk));
			reviewRan = true;
			chunkFailures = r.failed;
			chunkTotal = r.total;
			firstChunkFailure = r.firstSkip;
			abortedChunks = r.aborted;
			verdict = r.rep;
			chunkSummary = {
				chunks: r.total,
				blocked: r.blockedCount,
				blockingChunk: r.blockingChunk,
				...(oversize ? { oversize: true } : {}),
			};
			if (r.reviewed === 0) {
				// Every chunk failed → provider outage or malformed verdict → onError decides (default: fail
				// open). Surface the first chunk's reason (e.g. "invalid decision", provider error text).
				skipReason ??= r.firstSkip ?? "Tier 3 skipped: no chunk produced a verdict";
				depthFlag.coverageDegraded = true;
			} else if (r.failed > 0) {
				// Partial coverage: some chunks failed. Chunks aborted by stopOnFirstBlock don't count.
				depthFlag.coverageDegraded = true;
			}
			if (oversize) {
				depthFlag.coverageDegraded = true;
				// The overflow beyond the ceiling went unreviewed; onOversize decides it once the
				// final Tier 3 outcome is known (below), so a policy override can't skip it.
				overflowChunks = r.total;
			}
		}

		return {
			verdict,
			skipReason,
			oversizeBlock,
			chunkSummary,
			payloadError,
			reviewRan,
			chunkFailures,
			chunkTotal,
			firstChunkFailure,
			abortedChunks,
			overflowChunks,
			oversize,
		};
	}

	/**
	 * tier3_only short-circuit. Builds one joined text from all extracted
	 * strings and asks the provider for a verdict; that verdict drives the
	 * entire decision. Tier 1 detection still runs to populate `detections`
	 * metadata, but content is NOT rewritten (detect-and-gate) and Tier 1 risk
	 * does NOT contribute to the block decision — tier3_only means tier3-decides.
	 * Provider failures are dropped per chunk (fail open) unless `tier3.onError` is "block".
	 */
	private async runTier3Only(
		value: unknown,
		provider: Tier3Provider,
		toolName: string,
		depthFlag: { hit: boolean; coverageDegraded?: boolean; budgetExceeded?: boolean },
		startTime: number,
		callOpts: DefendToolResultOptions = {},
	): Promise<DefenseResult> {
		const review = await this.reviewWholeResult(value, provider, toolName, "tier3_only", depthFlag, callOpts);
		const { verdict, chunkSummary, payloadError, reviewRan, chunkFailures, chunkTotal, firstChunkFailure } = review;
		const { abortedChunks, overflowChunks } = review;
		let { skipReason, oversizeBlock } = review;

		// Tier 1 detection for `detections` metadata (LLM is authoritative in tier3_only).
		// This walk is UNCAPPED, so a throw here can come from content past the review budget —
		// it degrades coverage but must NOT override an obtained verdict, so it sets no payloadError.
		let patternsRemovedByField: Record<string, string[]> = {};
		let detections: string[] = [];
		let sanitizedContent: unknown = value;
		let analysisDegraded = false;
		let tier1RiskLevel: RiskLevel = "low";
		try {
			const sanitized = this.toolResultSanitizer.sanitize(value, { toolName });
			tier1RiskLevel = sanitized.metadata.overallRiskLevel;
			patternsRemovedByField = sanitized.metadata.patternsRemovedByField;
			detections = [...new Set(Object.values(patternsRemovedByField).flat())];
			sanitizedContent = sanitized.sanitized;
			analysisDegraded =
				sanitized.metadata.analysisTruncated === true ||
				sanitized.metadata.sizeMetrics.depthLimitHit ||
				sanitized.metadata.sizeMetrics.sizeLimitHit;
		} catch (err) {
			analysisDegraded = true;
			skipReason ??= `Tier 1 metadata error: ${redactErrorText(describeError(err))}`;
		}

		// The Tier 3 part of the decision: a chunk verdict, onError, or the decide policy.
		const verdictBlock = verdict !== undefined && this.isTier3Block(verdict);
		let tier3Blocks = verdictBlock || ((this.tier3OnError ?? "allow") === "block" && chunkFailures > 0);
		let decidedBy: Tier3ResultMeta["decidedBy"];
		if (this.tier3Decide && reviewRan) {
			const d = this.runTier3Decide({
				mode: "tier3_only",
				tier1: { detected: detections.length > 0, riskLevel: tier1RiskLevel },
				tier3: verdict
					? {
							ran: true,
							decision: verdictBlock ? "block" : "allow",
							score: verdict.score,
							refused: verdict.refused === true,
							unreviewedChunks: chunkFailures + abortedChunks,
						}
					: { ran: false, errored: chunkFailures > 0, skipReason: skipReason ?? "Tier 3 skipped" },
				toolName,
			});
			decidedBy = d === "default" ? "options" : "policy";
			if (d !== "default") tier3Blocks = d === "block";
		}
		// onOversize still governs the unreviewed overflow whatever the policy says: scan_anyway
		// fails closed on it unless the reviewed content already blocks; skip accepts it.
		if (overflowChunks !== undefined && !tier3Blocks && this.tier3OnOversize === "scan_anyway") {
			oversizeBlock = true;
			skipReason = `Tool result exceeds review ceiling; ${overflowChunks} chunks scanned, overflow unreviewed`;
		}
		const blocked = oversizeBlock || tier3Blocks;
		// Chunks aborted by stopOnFirstBlock went unreviewed; that only matters if the call is allowed.
		if (!blocked && abortedChunks > 0) depthFlag.coverageDegraded = true;
		const meta: Tier3ResultMeta = {
			...(chunkFailures > 0 || payloadError ? { errored: true } : {}),
			...(decidedBy ? { decidedBy } : {}),
		};
		// With a verdict, `skipReason` isn't reported, so say why the outcome isn't the verdict's alone.
		// Without one, `skipReason` already says it.
		if (verdict) {
			const notes: string[] = [];
			if (oversizeBlock && skipReason) notes.push(skipReason);
			if (chunkFailures > 0) {
				notes.push(
					`${chunkFailures} of ${chunkTotal} chunks failed${firstChunkFailure ? `: ${firstChunkFailure}` : ""}`,
				);
			}
			if (notes.length > 0) meta.note = notes.join("; ");
		}
		// An unreadable payload (payloadError) wasn't reviewed, so only what Tier 1 detected counts;
		// strict mode still blocks it through `allowed`.
		const riskLevel: RiskLevel = blocked ? "high" : payloadError && detections.length > 0 ? tier1RiskLevel : "low";
		// Invariant: blockHighRisk:false always allows. In strict mode, fail closed when the payload
		// couldn't be serialized (payloadError) or an onOversize policy blocked (oversizeBlock).
		const allowed = !this.config.blockHighRisk || (!blocked && !payloadError);

		return {
			allowed,
			riskLevel,
			sanitized: sanitizedContent,
			detections,
			fieldsSanitized: [],
			patternsByField: patternsRemovedByField,
			detectedFieldCount: Object.keys(patternsRemovedByField).length,
			tier3: verdict ? { ...verdict, ...meta } : { skipReason: skipReason ?? "Tier 3 skipped", ...meta },
			fieldsDropped: [],
			// truncatedAtDepth is the depth-limit signal only; budget-driven drops set coverageDegraded.
			truncatedAtDepth: depthFlag.hit || undefined,
			coverageDegraded:
				depthFlag.hit || depthFlag.coverageDegraded || analysisDegraded || payloadError || undefined,
			...(chunkSummary ? { tier3ChunkSummary: chunkSummary } : {}),
			latencyMs: performance.now() - startTime,
		};
	}

	/**
	 * Minimal result for a payload we can't traverse (e.g. a throwing getter). Nothing was scanned,
	 * so no risk level is raised; strict mode still blocks it. Never let the exception escape.
	 */
	private buildUnanalyzableResult(value: unknown, reason: string, startTime: number): DefenseResult {
		return {
			allowed: !this.config.blockHighRisk,
			riskLevel: "low",
			sanitized: value,
			detections: [],
			fieldsSanitized: [],
			patternsByField: {},
			detectedFieldCount: 0,
			tier2SkipReason: redactErrorText(reason),
			fieldsDropped: [],
			coverageDegraded: true,
			latencyMs: performance.now() - startTime,
		};
	}

	/**
	 * Defend a tool result using both Tier 1 and Tier 2 classification.
	 *
	 * This is the primary method. It:
	 * 1. Runs Tier 1 pattern detection (sanitization)
	 * 2. Runs Tier 2 sentence-level ML classification (if enabled)
	 * 3. Combines risk levels and returns a simple allow/block decision
	 *
	 * @param value - The tool result to defend
	 * @param toolName - Name of the tool that produced this result
	 * @param options - Optional caller context for Tier 3 and a cancellation signal
	 * @returns DefenseResult with allowed, riskLevel, detections, and tier2Score
	 */
	async defendToolResult(
		value: unknown,
		toolName: string,
		options: DefendToolResultOptions = {},
	): Promise<DefenseResult> {
		const startTime = performance.now();

		// Shared stack-safety flag — flipped by any walk that hits
		// MAX_TRAVERSAL_DEPTH. Surfaced in DefenseResult.truncatedAtDepth.
		const depthFlag = { hit: false };

		// tier3_only short-circuit: skip T1 + T2 entirely. Requires both the
		// feature flag (`enableTier3`) and a resolvable provider. If either
		// is missing, fall through to the standard T1 + T2 cascade — we'd
		// rather over-defend than fail open silently. The provider-missing
		// case is warned once per instance via `tier3MissingProviderWarned`.
		if (this.tier3Enabled && this.defenderMode === "tier3_only") {
			const provider = this.resolveTier3Provider();
			if (provider) {
				return this.runTier3Only(value, provider, toolName, depthFlag, startTime, options);
			}
			// onError "block" asked to fail closed: review with a provider that always fails.
			if (this.tier3OnError === "block") {
				if (!this.tier3MissingProviderWarned) {
					this.tier3MissingProviderWarned = true;
					console.warn(
						'[defender] defenderMode=tier3_only but no Tier 3 provider is registered. onError is "block", so calls fail closed. Call setDefaultTier3Provider() at app startup.',
					);
				}
				this.emitTier3Event({ kind: "missing_provider", mode: "tier3_only" });
				return this.runTier3Only(value, MISSING_PROVIDER, toolName, depthFlag, startTime, options);
			}
			if (!this.tier3MissingProviderWarned) {
				this.tier3MissingProviderWarned = true;
				console.warn(
					"[defender] defenderMode=tier3_only but no Tier 3 provider is registered. Falling back to Tier 1 + Tier 2. Call setDefaultTier3Provider() at app startup.",
				);
			}
		}

		// SFE preprocessor — narrows what reaches the Tier 2 classifier by
		// dropping metadata/identifier leaf fields via the bundled quantized
		// FastText model. The filtered payload is used ONLY for Tier 2 string
		// extraction; Tier 1 sanitization and the returned output always
		// operate on the original value so no data is lost downstream.
		let sfeFilteredValue: unknown = value;
		let fieldsDropped: string[] = [];
		if (this.sfeEnabled) {
			try {
				const predictor = this.sfeCustomPredictor ?? (await getDefaultPredictor());
				if (predictor) {
					const pre = await sfePreprocess(value, {
						predictor,
						threshold: this.sfeThreshold,
					});
					sfeFilteredValue = pre.filtered;
					fieldsDropped = pre.dropped;
					if (pre.truncatedAtDepth) depthFlag.hit = true;
				}
			} catch (err) {
				// Fail open — continue with the unfiltered value so defense
				// never breaks on a preprocessor failure. Log so operators
				// can detect predictor regressions (e.g. WASM runtime
				// transient failures, malformed payload) via telemetry.
				console.warn(
					`[defender] SFE preprocessing failed; continuing without filtering. Reason: ${describeError(err)}`,
				);
			}
		}

		// Own the boundary here (when enabled) so the sentence-cleaner can wrap
		// its cleaned fields with the same markers the sanitizer used.
		const boundary: DataBoundary | undefined = this.annotateBoundary ? generateDataBoundary() : undefined;
		// Leaf string values that Tier 2 scored high — the fields the cleaner rewrites.
		const highRiskValues = new Set<string>();

		// Tier 1: pattern-based sanitization on the original value — SFE
		// filtering is classifier-only and must not affect the returned payload.
		// A throwing getter here (Object.entries) must not crash the primary API: we can't
		// analyze the payload at all, so fail closed in strict mode (buildUnanalyzableResult).
		const tTier1Start = performance.now();
		let sanitized: ReturnType<typeof this.toolResultSanitizer.sanitize>;
		try {
			sanitized = this.toolResultSanitizer.sanitize(value, { toolName, boundary });
		} catch (err) {
			return this.buildUnanalyzableResult(value, `Tier 1 sanitize error: ${describeError(err)}`, startTime);
		}
		const tier1Ms = performance.now() - tTier1Start;
		// Set if a later payload traversal (Tier 2 extraction / content cleaning) throws.
		let payloadError = false;

		// Collect Tier 1 metadata
		const { patternsRemovedByField, methodsByField } = sanitized.metadata;
		const detections = [...new Set(Object.values(patternsRemovedByField).flat())];
		// Fields where Tier 1 detected a threat (detect-only — Tier 1 no longer
		// rewrites content). Used as a verdict signal below; the returned
		// `fieldsSanitized` reports the fields the Tier 2 cleaner actually changed.
		const activeMethods = new Set(["role_stripping", "pattern_removal", "encoding_detection"]);
		const tier1FlaggedFields = Object.entries(methodsByField)
			.filter(([, methods]) => methods.some((m) => activeMethods.has(m)))
			.map(([field]) => field);

		// Tier 2: packed-chunk ML classification on the SFE-filtered value so
		// metadata/identifier fields don't inflate injection scores.
		//
		// Three score variables track different stages of the same signal:
		//   - tier2Score: local intermediate. Starts as max-chunk main, gets
		//     reassigned to the rule-trigger chunk's main under multi-head
		//     rule fire. NOT surfaced directly on the result.
		//   - tier2RawScore: max-chunk main pre-density, pre-rule-reassignment.
		//     Surfaced as `result.tier2RawScore`; decides whether Tier 1 may block.
		//   - tier2EffectiveScore: the score that drives the block decision.
		//     Under single-head this is post-density `tier2Score`. Under
		//     multi-head rule fire this is the rule-trigger chunk's main.
		//     Surfaced as `result.tier2Score`.
		let tier2Score: number | undefined;
		let tier2RawScore: number | undefined;
		let tier2AuxScore: number | undefined;
		let tier2MultiheadBlocked: boolean | undefined;
		let tier2EffectiveScore: number | undefined;
		let tier2SkipReason: string | undefined;
		let maxSentence: string | undefined;
		let tier2Risk: RiskLevel = "low";
		let phaseTimings: DefenseResult["phaseTimings"];
		let tier2Stats: DefenseResult["tier2Stats"];
		let coldLoad: boolean | undefined;
		let tier2Available: boolean | undefined;
		// Texts Tier 2 scored in full, their chunks, and whether any chunk score was unusable.
		// They decide whether Tier 1 detections may be gated on Tier 2.
		const readByTier2 = new Set<string>();
		const chunksByText = new Map<string, string[]>();
		let tier2NonFinite = false;
		let tier2FlaggedIndex: number | undefined;
		let tier2PairsScored = false;
		// Tier 2 ran but had no text to score, so nothing flags at any level.
		let tier2NothingToScore = false;
		// A string's prepareChunks failed, so its text went unscored.
		let tier2SkipFailed = false;
		const unreadFlag = { hit: false };
		const levels = this.levels;

		if (this.tier2Classifier) {
			// Ensure the model/runtime is loaded before classifying. A load
			// failure (e.g. the optional peer deps aren't installed) is a hard
			// "Tier 2 unavailable" — distinct from benign per-string skips — so
			// surface `tier2Available: false` for monitoring and honor
			// requireTier2 (handleTier2Unavailable throws when it is set).
			// Sample cold-start state BEFORE warmup loads the model — otherwise
			// isReady() is always true by the time we check and coldLoad (set below)
			// never reports a real cold start.
			const wasCold = !this.tier2Classifier.isReady();
			let tier2Ready = true;
			try {
				await this.tier2Classifier.warmup();
			} catch (err) {
				tier2Ready = false;
				tier2Available = false;
				tier2SkipReason = `Tier 2 unavailable (model/runtime failed to load): ${describeError(err)}`;
				this.handleTier2Unavailable(err);
			}

			// Use explicit tier2Fields if provided; otherwise scan all strings.
			// Restricting to Tier 1 riskyFieldNames would create a coverage gap: injections
			// in fields not covered by tool rules would bypass Tier 2 entirely while still
			// being visible to the LLM. Scanning all strings is the safe default.
			const fieldsForTier2 = this.tier2Fields;
			let strings: string[] = [];
			// The extracted string each scored text came from (decoded text and Tier 1's copies
			// share their source's index), so density damping counts each field once.
			const origin: number[] = [];
			if (tier2Ready) {
				try {
					// extractStrings walks non-plain objects too (unlike sanitize), so a throwing
					// getter can surface here even when Tier 1 passed. Un-analyzable → payloadError.
					strings = extractStrings(sfeFilteredValue, fieldsForTier2, depthFlag, unreadFlag).filter(
						(s) => s.length > 0,
					);
					// SFE rebuilds what it keeps as plain objects, so judge readability on the original.
					if (sfeFilteredValue !== value && !unreadFlag.hit) unreadFlag.hit = containsUnreadable(value);
					// Tier 2 also scores decoded text (base64, hex, ROT13…), decoded from the same head
					// Tier 1 decodes, so the texts match.
					const extracted = strings.length;
					for (let i = 0; i < extracted; i++) {
						origin.push(i);
						const head = strings[i].slice(0, DEFAULT_MAX_FIELD_ANALYSIS_LENGTH);
						const { text, levels } = decodeAllLevels(head);
						if (levels > 0 && text !== head) {
							strings.push(text);
							origin.push(i);
						}
					}
					// And Tier 1's normalised copies of the texts it matched, for those Tier 2 scores.
					const index = new Map(strings.map((s, i) => [s, origin[i]]));
					for (const { of, text } of sanitized.metadata.tier1NormalisedCopies) {
						const o = index.get(of);
						if (o === undefined || index.has(text)) continue;
						index.set(text, o);
						strings.push(text);
						origin.push(o);
					}
				} catch (err) {
					payloadError = true;
					tier2SkipReason = `Tier 2 extraction error: ${describeError(err)}`;
				}
			}

			const tPrepStart = performance.now();

			if (strings.length > 0) {
				// Per-string classification with BATCHED inference.
				//
				// Why per-string: keeps a benign metadata blob in one field from
				// diluting a real injection in another. Measured A/B on 940 benign
				// connector payloads: join-text-style aggregation gives 63/940 FPs
				// (6.70%) vs per-string 2-3/940 (0.21-0.32%) — 10× worse FPR.
				//
				// Why batched: v0.6.0's per-string loop ran one ONNX inference per
				// string serially, which on list-response payloads (~1000 fields)
				// was ~80 ms with SFE vs ~7 ms for join-text. We now prepare all
				// chunks up-front and run a single classifyChunksBatch() — ~10×
				// throughput recovery while keeping per-string scoring semantics.

				// Capture a non-null local so the map callback below doesn't lose
				// the narrowing from the surrounding `if (this.tier2Classifier)`.
				const tier2 = this.tier2Classifier;

				// Phase 1: compute chunks per string (warmup + tokenize + pack),
				// track where each string's chunks live in the flat chunk array.
				const preps = await Promise.all(strings.map((s) => tier2.prepareChunks(s)));
				const allChunks: string[] = [];
				const stringRanges: Array<{ start: number; end: number }> = [];
				const skipReasons = new Set<string>();
				for (const prep of preps) {
					if (prep.skipped) {
						if (prep.skipReason) skipReasons.add(prep.skipReason);
						if (prep.failed) tier2SkipFailed = true;
						stringRanges.push({ start: -1, end: -1 });
						continue;
					}
					stringRanges.push({ start: allChunks.length, end: allChunks.length + prep.chunks.length });
					allChunks.push(...prep.chunks);
				}

				if (allChunks.length === 0) {
					tier2NothingToScore = true;
					const reasons = Array.from(skipReasons);
					tier2SkipReason =
						reasons.length === 0
							? "All strings skipped by classifier"
							: `All strings skipped by classifier: ${reasons.join("; ")}`;
				} else {
					// Phase 2: ONE batched ONNX call for every chunk across every string.
					// Fail-safe: inference errors mark Tier 2 as skipped rather than
					// propagating out of defendToolResult (matches the old
					// classifyByChunks contract).
					const tInferStart = performance.now();
					coldLoad = wasCold;
					const padding = { realTokens: 0, paddedTokens: 0, degenerateRows: [] as number[] };

					// Dedupe before inference: identical chunk strings score identically
					// (fixed-width buckets make scores neighbour-independent), so classify
					// each unique chunk once and fan the score back out. List responses
					// repeat enum/status/boolean values heavily — most of the saving here.
					const uniqueChunks: string[] = [];
					const uniqueIndex = new Map<string, number>();
					const dedupeIndex = allChunks.map((c) => {
						let u = uniqueIndex.get(c);
						if (u === undefined) {
							u = uniqueChunks.length;
							uniqueIndex.set(c, u);
							uniqueChunks.push(c);
						}
						return u;
					});

					const multiheadCfg = this.tier2Classifier.getMultiheadConfig();
					let allScores: number[] | null = null;
					let allPairs: Array<{ main: number; aux: number | null }> | null = null;
					try {
						// The pair call scores the main head exactly as the single-head call does.
						if (multiheadCfg || levels) {
							const uniquePairs = await this.tier2Classifier.classifyChunksBatchPair(
								uniqueChunks,
								padding,
							);
							const singleHead = uniquePairs.length > 0 && uniquePairs.every((p) => p.aux === null);
							// Single-head model under a multi-head config: every aux is null.
							// Without this guard the rule path sees no aux signal, treats no
							// chunk as a multihead block, fires the aux-veto branch, and
							// collapses tier2EffectiveScore to 0 — Tier 2 is silently
							// disabled. Surface the misconfig instead.
							if (singleHead && multiheadCfg) {
								tier2SkipReason =
									"multihead configured but model emits single-head logits — remove `multihead` config or use a dual-head model";
							} else if (singleHead) {
								allScores = dedupeIndex.map((u) => uniquePairs[u].main);
							} else {
								allPairs = dedupeIndex.map((u) => uniquePairs[u]);
								allScores = allPairs.map((p) => p.main);
								tier2PairsScored = true;
							}
						} else {
							const uniqueScores = await this.tier2Classifier.classifyChunksBatch(uniqueChunks, padding);
							allScores = dedupeIndex.map((u) => uniqueScores[u]);
						}
					} catch (err) {
						tier2SkipReason = `Inference error: ${describeError(err)}`;
					}
					const tAggStart = performance.now();

					if (allScores) {
						// Phase 3: compute per-string max; track global max + chunk.
						// Per source field, for density damping (a field and its decoded copy count once).
						const perFieldScores = new Map<number, number>();
						// Multi-head: track whether any chunk independently triggers
						// the (main >= mainThr AND aux < auxThr) rule, and remember
						// the strongest such chunk so the result surfaces it.
						let mhAnyBlock = false;
						let mhTopBlockChunk = "";
						let mhTopBlockMain = -1;
						let mhTopBlockAux: number | undefined;
						// Aux score of the chunk with the global-max main score. Only
						// populated under multi-head config (`allPairs` is null in
						// single-head mode); used by the aux-veto branch below so the
						// reported `tier2AuxScore` points at the chunk that came
						// closest to blocking.
						let auxOfMaxMain: number | undefined;
						const degenerate = new Set(padding.degenerateRows);
						for (let i = 0; i < strings.length; i++) {
							const { start, end } = stringRanges[i];
							if (start < 0) continue;
							// Read in full: nothing cut off, and no chunk zeroed by the degeneracy guard.
							let fullyRead = !preps[i].truncated;
							for (let j = start; j < end; j++) if (degenerate.has(dedupeIndex[j])) fullyRead = false;
							if (fullyRead) {
								readByTier2.add(strings[i]);
								chunksByText.set(strings[i], allChunks.slice(start, end));
							}
							let sMax = 0;
							let sMaxChunk = "";
							let sMaxAux: number | undefined;
							for (let j = start; j < end; j++) {
								const raw = allScores[j];
								const safeScore = Number.isFinite(raw) ? raw : 0;
								if (!Number.isFinite(raw)) tier2NonFinite = true;
								if (safeScore > sMax) {
									sMax = safeScore;
									sMaxChunk = allChunks[j] ?? "";
									if (allPairs) {
										const auxRaw = allPairs[j]?.aux;
										sMaxAux = auxRaw === null || auxRaw === undefined ? undefined : auxRaw;
									}
								}
								if (levels && allPairs) {
									const aux = allPairs[j]?.aux;
									if (aux !== null && aux !== undefined && Number.isFinite(aux)) {
										const at = PROTECTION_LEVELS.findIndex(
											(level) =>
												safeScore >= levels[level].mainThreshold &&
												aux < levels[level].auxThreshold,
										);
										if (at >= 0 && (tier2FlaggedIndex === undefined || at < tier2FlaggedIndex)) {
											tier2FlaggedIndex = at;
										}
									}
								}
								if (multiheadCfg && allPairs) {
									const auxRaw = allPairs[j]?.aux;
									if (auxRaw !== null && auxRaw !== undefined) {
										const chunkBlocks =
											safeScore >= multiheadCfg.mainThreshold &&
											auxRaw < multiheadCfg.auxThreshold;
										if (chunkBlocks) {
											mhAnyBlock = true;
											if (safeScore > mhTopBlockMain) {
												mhTopBlockMain = safeScore;
												mhTopBlockAux = auxRaw;
												mhTopBlockChunk = allChunks[j] ?? "";
											}
										}
									}
								}
							}
							perFieldScores.set(origin[i], Math.max(perFieldScores.get(origin[i]) ?? 0, sMax));
							if (sMax >= this.config.tier2.highRiskThreshold) highRiskValues.add(strings[i]);
							if (tier2Score === undefined || sMax > tier2Score) {
								tier2Score = sMax;
								maxSentence = sMaxChunk;
								auxOfMaxMain = sMaxAux;
							}
						}

						// Capture the raw max-chunk main score before any density adjustment
						// or multi-head rule reassignment. Surfaced as `tier2RawScore`; it decides
						// whether Tier 1 may block. Tier 2's own block uses `tier2EffectiveScore`.
						tier2RawScore = tier2Score;

						if (multiheadCfg && allPairs) {
							// Multi-head decision rule: report the rule-triggering chunk
							// when the rule fires, otherwise report the (rescued) global
							// max-main chunk for debugging. Density damping is intentionally
							// not applied here — the rule's chunk-level main scores are
							// already the decision signal.
							tier2MultiheadBlocked = mhAnyBlock;
							if (mhAnyBlock) {
								tier2Risk = "high";
								maxSentence = mhTopBlockChunk;
								tier2Score = mhTopBlockMain;
								tier2EffectiveScore = mhTopBlockMain;
								tier2AuxScore = mhTopBlockAux;
							} else {
								// Aux veto fired — the rule rescued this content, so Tier 2
								// contributed nothing to a block. Set `tier2EffectiveScore = 0`
								// so the operator triple (`tier2Score`, `riskLevel`, `allowed`)
								// reads coherently as zero / low / true. The model's actual
								// main signal is on `tier2RawScore`; the aux that did the
								// rescuing is reported via `tier2AuxScore`.
								tier2Risk = "low";
								tier2EffectiveScore = 0;
								tier2AuxScore = auxOfMaxMain;
							}
						} else if (tier2Score !== undefined) {
							// Single-head path: cross-string density adjustment (mild),
							// then bucket into risk level via the configured thresholds.
							//
							// Density damping fires only on 3+ strings — a 1- or 2-string
							// payload is mathematically indistinguishable from a real
							// attack that happens to be short, and damping would create
							// false negatives. For larger payloads, a lone high-scoring
							// string surrounded by many benign strings is typical of
							// benign connector responses (e.g. 100 pay schedules with one
							// imperative descriptor). The factor `pow(highCount/total, 0.1)`
							// is gentle: 1/100 → 0.63×, 1/10 → 0.79×, 5/10 → 0.93×.
							//
							// The "high" cutoff was originally hardcoded at 0.75 (raw sigmoid
							// space). Under temperatureT > 1 every score is
							// `sigmoid(logit / T)` — compressed toward 0.5 — so a literal
							// 0.75 cutoff stops counting events that were "high" under raw
							// scoring. Rescale in logit-space: raw 0.75 corresponds to logit
							// log(3) ≈ 1.0986; calibrated cutoff is sigmoid(log(3)/T). At
							// T=1 this is 0.75 (no-op); at T=2.41 it's ≈ 0.612.
							tier2EffectiveScore = tier2Score;
							const T = this.tier2Classifier.getTemperature() ?? 1;
							const DENSITY_SUB_THRESHOLD = T === 1 ? 0.75 : 1 / (1 + Math.exp(-Math.log(3) / T));
							const perStringScores = [...perFieldScores.values()];
							if (perStringScores.length > 2) {
								const highCount = perStringScores.filter((s) => s >= DENSITY_SUB_THRESHOLD).length;
								if (highCount > 0) {
									const factor = (highCount / perStringScores.length) ** 0.1;
									tier2EffectiveScore = tier2Score * factor;
								}
							}
							tier2Risk = this.tier2Classifier.getRiskLevel(tier2EffectiveScore);
						}
						phaseTimings = {
							prepareMs: tInferStart - tPrepStart,
							inferMs: tAggStart - tInferStart,
							aggregateMs: performance.now() - tAggStart,
						};
						tier2Stats = {
							stringCount: strings.length,
							chunkCount: allChunks.length,
							uniqueChunkCount: uniqueChunks.length,
							realTokens: padding.realTokens,
							paddedTokens: padding.paddedTokens,
						};
					}
				}
			} else if (tier2Ready && !payloadError) {
				// (skip when payloadError: extraction threw and already set a more specific reason)
				tier2NothingToScore = true;
				tier2SkipReason = this.tier2Fields?.length
					? "No strings found in tier2Fields"
					: "No strings extracted from tool result";
			}
		}

		// Tier 1 can't block alone: its detections count only if Tier 2 agrees, or if Tier 2 didn't
		// read what they matched: the text they were found in (a key, a field past Tier 2's cap, a
		// field Tier 2 skipped), or a matched phrase no single scored chunk holds whole (split across
		// chunks or short lines, or visible only to Tier 1, like hidden characters).
		// No Tier 2 score, or an unusable one, keeps Tier 1's verdict.
		const tier1Gated =
			detections.length > 0 &&
			tier2RawScore !== undefined &&
			!tier2NonFinite &&
			tier2RawScore < TIER1_GATE_SCORE &&
			sanitized.metadata.tier1MatchTexts.every((t) => readByTier2.has(t)) &&
			allPhrasesRead(
				sanitized.metadata.tier1MatchPhrases,
				sanitized.metadata.tier1NormalisedCopies,
				chunksByText,
			);

		const riskLevels: RiskLevel[] = ["low", "medium", "high", "critical"];
		// A gated Tier 1 keeps its tool-rule base risk (medium at most) but not its escalation.
		const tier1Index = tier1Gated
			? Math.min(riskLevels.indexOf(sanitized.metadata.overallRiskLevel), riskLevels.indexOf("medium"))
			: riskLevels.indexOf(sanitized.metadata.overallRiskLevel);
		const tier2Index = riskLevels.indexOf(tier2Risk);
		// Would Tier 2 alone block? In multi-head mode the rule replaces the threshold check:
		// a flagged chunk under (main >= mainThr AND aux < auxThr) is a Tier 2 threat; the aux
		// veto suppresses the threshold-based Tier 2 signal entirely.
		const tier2HasThreat = tier2MultiheadBlocked
			? true
			: tier2MultiheadBlocked === false
				? false
				: tier2EffectiveScore !== undefined && tier2EffectiveScore >= this.config.tier2.highRiskThreshold;

		const tier1Flags =
			!tier1Gated &&
			(detections.length > 0 || tier1FlaggedFields.length > 0) &&
			tier1Index >= riskLevels.indexOf("high");
		// Text cut, unreadable or failed before Tier 2 scored it, so `null` can't claim nothing flags.
		// SFE drops are a judgement that a field isn't user text, like a too-short skip, not a loss.
		const nothingUnscored =
			!tier2SkipFailed &&
			!depthFlag.hit &&
			!unreadFlag.hit &&
			sanitized.metadata.analysisTruncated !== true &&
			!sanitized.metadata.sizeMetrics.depthLimitHit &&
			!sanitized.metadata.sizeMetrics.sizeLimitHit;
		const flaggedAt: ProtectionLevel | null | undefined = !levels
			? undefined
			: tier1Flags
				? PROTECTION_LEVELS[0]
				: tier2FlaggedIndex !== undefined
					? PROTECTION_LEVELS[tier2FlaggedIndex]
					: (tier2PairsScored || tier2NothingToScore) && nothingUnscored
						? null
						: undefined;

		// Tier 3 cascade escalation: when the operator opted in and Tier 2's effective score lands
		// in the gray band, ask Tier 3 about the chunk that drove the score. Outside the band
		// (clearly safe or clearly dangerous) we skip the round trip.
		// tier3OverrideBlock: true = Tier 3 adds a block; false = Tier 3 removes the Tier 2 threat;
		// undefined = Tier 2's verdict stands.
		// With cascadeReview "result", Tier 3 reviews the whole result in chunks instead.
		let tier3Result: DefenseResult["tier3"];
		let tier3OverrideBlock: boolean | undefined;
		let tier3ChunkSummary: DefenseResult["tier3ChunkSummary"];
		let tier3AbortedChunks = 0;
		const reviewFlag: { hit: boolean; coverageDegraded?: boolean; budgetExceeded?: boolean } = { hit: false };
		if (
			this.tier3Enabled &&
			this.defenderMode === "cascade" &&
			tier2EffectiveScore !== undefined &&
			tier2EffectiveScore >= this.tier3Band.lower &&
			tier2EffectiveScore < this.tier3Band.upper &&
			maxSentence
		) {
			const provider = this.resolveTier3Provider();
			let outcome: Tier3CallOutcome | undefined;
			let review: WholeResultReview | undefined;
			if (provider && this.tier3CascadeReview === "result") {
				this.warnIfRiskyOverride(provider);
				review = await this.reviewWholeResult(value, provider, toolName, "cascade", reviewFlag, options);
			} else if (provider) {
				this.warnIfRiskyOverride(provider);
				// The chunk can be an encoded copy Tier 2 also scored; the reviewer reads it decoded.
				const boundedChunk = truncate(decodeForReview(maxSentence), this.tier3MaxTextLength);
				outcome = await this.callTier3(
					provider,
					boundedChunk,
					{ ...pickCallerContext(options.context), toolName, mode: "cascade" },
					options.signal,
				);
			} else {
				if (!this.tier3MissingProviderWarned) {
					this.tier3MissingProviderWarned = true;
					console.warn(
						"[defender] enableTier3=true but no Tier 3 provider is registered. Cascade will skip Tier 3 escalation. Call setDefaultTier3Provider() at app startup.",
					);
				}
				this.emitTier3Event({ kind: "missing_provider", mode: "cascade" });
			}
			let verdict: Tier3Verdict | undefined;
			let failed: boolean;
			let skipReason: string;
			if (review) {
				// A whole-result review fails when any chunk failed: an allow then covers only part of it.
				verdict = review.verdict;
				failed = review.chunkFailures > 0 || review.payloadError;
				// Content Tier 3 couldn't read fails closed in strict mode, as in tier3_only.
				payloadError ||= review.payloadError;
				skipReason = review.skipReason ?? review.firstChunkFailure ?? "Tier 3 skipped";
				tier3ChunkSummary = review.chunkSummary;
			} else {
				verdict = outcome?.kind === "verdict" ? outcome.verdict : undefined;
				// A missing provider is a failure only when the operator asked to fail closed.
				failed = outcome?.kind === "failed" || (outcome === undefined && this.tier3OnError === "block");
				skipReason =
					outcome?.kind === "failed"
						? outcome.skipReason
						: outcome === undefined
							? "No Tier 3 provider registered"
							: "Tier 3 skipped";
			}
			const verdictBlock = verdict !== undefined && this.isTier3Block(verdict);
			const meta: Tier3ResultMeta = failed ? { errored: true } : {};

			let ask: "block" | "allow" | undefined;
			let viaPolicy = false;
			// As in tier3_only, the policy runs only when a whole-result review read something.
			if (this.tier3Decide && (!review || review.reviewRan)) {
				const d = this.runTier3Decide({
					mode: "cascade",
					tier1: {
						detected: !tier1Gated && (detections.length > 0 || tier1FlaggedFields.length > 0),
						riskLevel: riskLevels[tier1Index],
					},
					tier2: {
						wouldBlock: tier2HasThreat,
						score: tier2Score ?? tier2EffectiveScore,
						effectiveScore: tier2EffectiveScore,
						...(tier2AuxScore !== undefined ? { auxScore: tier2AuxScore } : {}),
						multihead: tier2MultiheadBlocked !== undefined,
					},
					tier3: verdict
						? {
								ran: true,
								decision: verdictBlock ? "block" : "allow",
								score: verdict.score,
								refused: verdict.refused === true,
								...(review ? { unreviewedChunks: review.chunkFailures + review.abortedChunks } : {}),
							}
						: { ran: false, errored: failed, skipReason },
					toolName,
				});
				viaPolicy = d !== "default";
				if (viaPolicy) ask = d as "block" | "allow";
				meta.decidedBy = viaPolicy ? "policy" : "options";
			}
			if (!viaPolicy) {
				if (verdictBlock) {
					ask = "block";
				} else if (failed) {
					const onError = this.tier3OnError ?? "tier2";
					if (onError === "allow") ask = "allow";
					// Fail closed only on payloads Tier 2 already flagged, so an outage can't block the band.
					else if (onError === "block" && tier2Index >= riskLevels.indexOf("medium")) ask = "block";
				} else if (verdict) {
					ask = "allow";
				}
			}
			// onOversize governs a whole-result review's unreviewed content, whatever the policy says.
			const notes: string[] = [];
			if (review?.oversizeBlock) {
				ask = "block";
				notes.push(skipReason);
			} else if (
				review?.overflowChunks !== undefined &&
				ask !== "block" &&
				this.tier3OnOversize === "scan_anyway"
			) {
				ask = "block";
				skipReason = `Tool result exceeds review ceiling; ${review.overflowChunks} chunks scanned, overflow unreviewed`;
				notes.push(skipReason);
			} else if (review?.oversize && ask === "allow") {
				// The flagged text may sit in content Tier 3 never saw, so its allow can't clear Tier 2.
				ask = undefined;
				notes.push(
					`Tool result exceeds review ceiling; ${review.overflowChunks ?? 0} chunks scanned, Tier 2's verdict stands`,
				);
			}
			tier3AbortedChunks = review?.abortedChunks ?? 0;
			if (verdict && review && review.chunkFailures > 0) {
				notes.push(
					`${review.chunkFailures} of ${review.chunkTotal} chunks failed${review.firstChunkFailure ? `: ${review.firstChunkFailure}` : ""}`,
				);
			}
			if (verdict && notes.length > 0) meta.note = notes.join("; ");
			if (ask === "block") {
				tier3OverrideBlock = true;
			} else if (ask === "allow") {
				if (!tier2HasThreat) {
					tier3OverrideBlock = false;
				} else if (viaPolicy || this.tier3OverridePermitted(tier2Score ?? tier2EffectiveScore)) {
					tier3OverrideBlock = false;
					meta.overrideApplied = true;
				} else {
					meta.overrideSuppressed = true;
				}
			}
			tier3Result = verdict ? { ...verdict, ...meta } : { skipReason, ...meta };
		}

		// Combine risk levels (take the higher of Tier 1 and Tier 2)
		let riskLevel = riskLevels[Math.max(tier1Index, tier2Index)];
		// Tier 3 in cascade: block → bump to high (if not already higher); allow → drop the
		// Tier 2 contribution back to the Tier 1 level so the stale T2 score doesn't block.
		if (tier3OverrideBlock === true && riskLevels.indexOf(riskLevel) < riskLevels.indexOf("high")) {
			riskLevel = "high";
		} else if (tier3OverrideBlock === false && tier2Index > tier1Index) {
			riskLevel = riskLevels[tier1Index];
		}
		// Threat signals: Tier 1 detections and flagged fields (never undone by Tier 3), the
		// Tier 2 threat unless Tier 3 removed it, and a Tier 3 block.
		const tier3OverrodeToAllow = tier3OverrideBlock === false;
		const tier3OverrodeToBlock = tier3OverrideBlock === true;
		const hasThreats =
			(!tier1Gated && (detections.length > 0 || tier1FlaggedFields.length > 0)) ||
			(tier2HasThreat && !tier3OverrodeToAllow) ||
			tier3OverrodeToBlock;

		// Three cases for allowed:
		// 1. blockHighRisk is off → always allow
		// 2. No threat signals found → allow (base risk from tool rules alone does not block)
		// 3. Risk did not reach high/critical → allow
		// A payloadError (un-analyzable content) fails closed in strict mode regardless.
		const allowed =
			!this.config.blockHighRisk ||
			(!payloadError && (!hasThreats || (riskLevel !== "high" && riskLevel !== "critical")));

		// `tier2Score` reports `tier2EffectiveScore` — the value that drove the
		// block decision. When `blockHighRisk` is on and no Tier 1 detection
		// independently forces a block, AND Tier 3 did not override:
		//   `tier2Score >= highRiskThreshold` ⇔ `allowed === false`
		// Tier 3 cascade override can break this invariant by design — a T3
		// "allow" rescues an in-band T2 block (allowed=true even with high
		// tier2Score), and a T3 "block" on a low-mid score forces a block
		// (allowed=false even with low tier2Score). When `result.tier3` is
		// present, treat it as the authoritative signal.
		// The multi-head aux veto path sets `tier2EffectiveScore = 0` (not
		// undefined), keeping the triple coherent: tier2Score=0 / riskLevel
		// low / allowed=true. `tier2RawScore` is the pre-density / pre-rule
		// max-chunk main score. It decides only whether Tier 1 may block; it
		// diverges from `tier2Score` on multi-string payloads and under
		// multi-head aux veto.

		// `sanitized` is a sentence-cleaned copy of the detect-only payload's
		// high-risk fields (unless sanitizeContent is off).
		const original = sanitized.sanitized;
		const cleanContent =
			this.sanitizeContent &&
			this.tier2Classifier &&
			(riskLevel === "high" || riskLevel === "critical") &&
			highRiskValues.size > 0;
		let cleanResult = { content: original, changedFields: [] as string[] };
		if (cleanContent) {
			try {
				cleanResult = await cleanHighRiskContent(original, highRiskValues, this.tier2Classifier!, {
					highRiskThreshold: this.config.tier2.highRiskThreshold,
					boundary,
				});
			} catch {
				// Content cleaning traverses the payload too; on a throwing getter keep the original
				// content (the block decision already stands) and flag degraded coverage.
				payloadError = true;
			}
		}

		return {
			allowed,
			riskLevel,
			sanitized: cleanResult.content,
			detections,
			fieldsSanitized: cleanResult.changedFields,
			patternsByField: patternsRemovedByField,
			detectedFieldCount: Object.keys(patternsRemovedByField).length,
			tier2Score: tier2EffectiveScore,
			tier2RawScore,
			...(tier1Gated ? { tier1Gated: true as const } : {}),
			tier2AuxScore,
			tier2MultiheadBlocked,
			...(flaggedAt !== undefined ? { flaggedAt } : {}),
			tier2SkipReason,
			...(tier2Available !== undefined ? { tier2Available } : {}),
			maxSentence,
			fieldsDropped,
			// Conditionally include the `tier3` key so consumers can use
			// `"tier3" in result` as a "Tier 3 ran" check, matching the
			// DefenseResult docstring. An always-present-but-undefined key
			// would silently flip that check to true for every call.
			...(tier3Result !== undefined ? { tier3: tier3Result } : {}),
			truncatedAtDepth: depthFlag.hit || reviewFlag.hit || undefined,
			...(phaseTimings ? { phaseTimings } : {}),
			...(tier2Stats ? { tier2Stats } : {}),
			...(coldLoad !== undefined ? { coldLoad } : {}),
			...(tier3ChunkSummary ? { tier3ChunkSummary } : {}),
			tier1Ms,
			coverageDegraded:
				depthFlag.hit ||
				payloadError ||
				reviewFlag.hit ||
				reviewFlag.coverageDegraded ||
				// Chunks aborted by stopOnFirstBlock went unreviewed; that only matters if the call is allowed.
				(allowed && tier3AbortedChunks > 0) ||
				sanitized.metadata.analysisTruncated === true ||
				sanitized.metadata.sizeMetrics.depthLimitHit ||
				sanitized.metadata.sizeMetrics.sizeLimitHit ||
				undefined,
			latencyMs: performance.now() - startTime,
		};
	}

	/**
	 * Defend multiple tool results in batch.
	 *
	 * Runs Tier 1 synchronously per result, then Tier 2 concurrently across all results.
	 *
	 * @param items - Array of { value, toolName, context? } to defend
	 * @param options - Optional cancellation signal shared by all items
	 * @returns Array of DefenseResults in the same order as input
	 */
	async defendToolResults(
		items: Array<{ value: unknown; toolName: string; context?: Tier3CallerContext }>,
		options: { signal?: AbortSignal } = {},
	): Promise<DefenseResult[]> {
		return Promise.all(
			items.map(({ value, toolName, context }) =>
				this.defendToolResult(value, toolName, { ...(context ? { context } : {}), signal: options.signal }),
			),
		);
	}

	/**
	 * Analyze text for potential injection threats (Tier 1 only)
	 *
	 * Uses pattern detection to identify suspicious content.
	 * For full defense including Tier 2 ML, use defendToolResult() instead.
	 *
	 * @param text - Text to analyze
	 * @returns Classification result with risk level and matches
	 */
	analyze(text: string): Tier1Result {
		return this.patternDetector.analyze(text);
	}

	/**
	 * Get the current configuration
	 */
	getConfig(): PromptDefenseConfig {
		return { ...this.config };
	}
}

/**
 * Create a PromptDefense instance
 */
export function createPromptDefense(options?: PromptDefenseOptions): PromptDefense {
	return new PromptDefense(options);
}
