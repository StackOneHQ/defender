/**
 * Core types for the Prompt Defense Framework
 */

// =============================================================================
// Risk Levels
// =============================================================================

/**
 * Risk levels determine the aggressiveness of sanitization
 * - low: Annotation only (preserve all data)
 * - medium: Strip role markers + remove patterns
 * - high: All methods including encoding detection
 * - critical: Block entirely
 */
export type RiskLevel = "low" | "medium" | "high" | "critical";

/**
 * A caller's protection level, from most lenient to strictest. Each one is a Tier 2 operating
 * point (see `Tier2ClassifierConfig.levels`). Not the same scale as `RiskLevel`: a result flagged
 * at the "low" level is flagged even by the most lenient level, so at every level.
 */
export type ProtectionLevel = "low" | "medium" | "high";

// =============================================================================
// Classification Types
// =============================================================================

/**
 * Result from Tier 1 pattern detection
 */
export interface PatternMatch {
	/** The pattern that matched */
	pattern: string;
	/** The matched text */
	matched: string;
	/** Position in the original string */
	position: number;
	/** Category of the pattern */
	category: PatternCategory;
	/** Severity of this pattern match */
	severity: "low" | "medium" | "high";
	/**
	 * Whether this match was found on normalised text (leet-speak, whitespace, or
	 * homoglyph normalisation applied). When true, `position` and `matched` reflect
	 * coordinates in the normalised form, not the original input string.
	 */
	normalised?: boolean;
}

/**
 * Categories of injection patterns
 */
export type PatternCategory =
	| "role_marker" // SYSTEM:, ASSISTANT:, etc.
	| "instruction_override" // "ignore previous instructions"
	| "role_assumption" // "you are now a..."
	| "security_bypass" // "bypass security", "disable guardrails"
	| "command_execution" // "execute the following"
	| "encoding_suspicious" // Base64/URL encoded content
	| "structural"; // Suspicious structure (high entropy, etc.)

/**
 * Result from Tier 1 classification
 */
export interface Tier1Result {
	/** Pattern matches found */
	matches: PatternMatch[];
	/** Structural flags */
	structuralFlags: StructuralFlag[];
	/** Whether any patterns were detected */
	hasDetections: boolean;
	/** Suggested risk level based on Tier 1 alone */
	suggestedRisk: RiskLevel;
	/** Processing time in milliseconds */
	latencyMs: number;
}

/**
 * Structural analysis flags
 */
export interface StructuralFlag {
	type: "high_entropy" | "excessive_length" | "suspicious_formatting" | "nested_markers";
	details: string;
	severity: "low" | "medium" | "high";
}

/**
 * Result from Tier 2 ML classification
 */
export interface Tier2Result {
	/** Risk score from 0.0 to 1.0 (main head when multi-head) */
	score: number;
	/** Confidence in the score */
	confidence: number;
	/** Whether Tier 2 was skipped (short-circuit) */
	skipped: boolean;
	/** Reason for skipping if applicable */
	skipReason?: string;
	/** Processing time in milliseconds */
	latencyMs: number;
	/**
	 * Auxiliary head score (multi-head models only).
	 * High aux → directive targets a human reader, used as veto signal.
	 */
	aux?: number;
}

/**
 * Verdict returned by a Tier 3 provider.
 *
 * How a verdict becomes a block/allow depends on `tier3.blockThreshold`:
 *  - **Unset (default)** — the model's own `decision` is authoritative and the
 *    defender does not re-threshold. `decision: "block"` ⇒ the chunk (cascade)
 *    or payload (tier3-only) is blocked; `decision: "allow"` ⇒ allowed.
 *  - **Set** — the defender decides by `score >= blockThreshold`, and falls
 *    back to `decision` only when `score` is absent or out of range. Because
 *    the generated `decision` word is the model's argmax at an implicit 0.5
 *    cut, thresholding `score` is what makes any other operating point
 *    reachable (e.g. higher recall at a fixed false-positive rate).
 *
 * Setting a threshold is the operator asserting that their provider reports
 * `score` as P(block) — see the `score` field.
 */
export interface Tier3Verdict {
	/**
	 * Block/allow decision from the Tier 3 model. Authoritative unless
	 * `tier3.blockThreshold` is configured, in which case it is the fallback
	 * for an unusable `score`.
	 */
	decision: "block" | "allow";
	/**
	 * P(block) in [0, 1], when the provider can report it — e.g. a softmax over
	 * the `block`/`allow` alternatives at the decision token's logprobs slot.
	 *
	 * Forensics-only until `tier3.blockThreshold` is set, at which point it
	 * drives the decision. Providers MUST report it as P(block), not as
	 * "confidence in whichever decision I made" — the two invert on allows.
	 */
	score?: number;
	/** Model explanation. Untrusted: it can quote attacker text. Never feed it back to an agent. */
	reason?: string;
	/** The model refused, a content filter fired, or the reply was unusable. `decision` is then "block". */
	refused?: boolean;
	/** Prompt version used by a `createLlmTier3Provider` provider ("custom" for a user prompt). */
	promptVersion?: string;
	/** Raw provider output for logging / debugging. Opaque to defender. Dropped when `tier3.includeRaw` is false. */
	raw?: unknown;
	/** Round-trip latency to the provider in milliseconds. */
	latencyMs?: number;
	/** Token usage reported by the provider (e.g. vLLM `usage` block). */
	usage?: {
		promptTokens: number;
		completionTokens: number;
		totalTokens: number;
	};
}

/**
 * Optional caller context for one `defendToolResult` call. Passed through to
 * the Tier 3 provider; defender itself does not read it. Every field can carry
 * untrusted text (a poisoned MCP tool description, earlier untrusted turns,
 * arguments the agent built from earlier tool output).
 */
export interface Tier3CallerContext {
	/** What the user asked the agent to do. */
	userGoal?: string;
	/** Description of the tool that produced the result. */
	toolDescription?: string;
	/** The integration or server the tool belongs to. */
	connector?: string;
	/** The arguments of the call that produced the result. The provider gets them as a JSON string, cut to 2,000 characters. */
	args?: unknown;
}

/** Context passed to `Tier3Provider.classify`. All fields are optional. */
export interface Tier3Context extends Omit<Tier3CallerContext, "args"> {
	/** The call's arguments, JSON-serialized (a string argument is passed as is) and cut to 2,000 characters. */
	args?: string;
	toolName?: string;
	/** Aborted at the deadline, on caller cancellation, or when the result is no longer needed. */
	signal?: AbortSignal;
	/** Absolute deadline (ms since epoch), set when `tier3.timeoutMs` is configured. */
	deadline?: number;
	mode?: "cascade" | "tier3_only";
	/** Whole-result reviews: which chunk this call reviews. */
	chunk?: { index: number; total: number };
}

/**
 * Tier 3 classifier interface.
 *
 * Register a default provider at app startup via `setDefaultTier3Provider(...)`,
 * or pass one as `tier3.provider`. `createLlmTier3Provider` and
 * `createOpenAICompatibleTier3Provider` build one around any LLM; a hand-written
 * provider owns its own prompt, parsing and transport.
 */
export interface Tier3Provider {
	/**
	 * Classify a text snippet for prompt-injection risk.
	 *
	 * @param text - Content to classify. In cascade mode this is the highest-
	 *   scoring Tier 2 chunk (`maxSentence`); in tier3_only mode, or cascade with
	 *   `tier3.cascadeReview: "result"`, it is one chunk of the tool result serialized as record-oriented `field: value` blocks (nested keys
	 *   dotted, arrays indexed, records blank-line separated), capped to
	 *   `tier3.maxTextLength`, so structured values keep their field context.
	 * @param ctx - Optional context the provider may use. Pass `ctx.signal` to
	 *   the model call so a timeout or cancellation stops it.
	 */
	classify(text: string, ctx?: Tier3Context): Promise<Tier3Verdict>;
}

/** Event emitted to `tier3.onEvent` once per Tier 3 provider call (or missing provider). */
export interface Tier3Event {
	kind: "verdict" | "refusal" | "error" | "timeout" | "missing_provider" | "policy_error";
	mode: "cascade" | "tier3_only";
	chunk?: { index: number; total: number };
	latencyMs?: number;
	usage?: Tier3Verdict["usage"];
	/** Short, redacted error text. Never includes content, `reason` or `raw`. */
	errorCode?: string;
}

/** Input to the `tier3.decide` policy function. Metadata only: never content, `reason` or `raw`. */
export interface Tier3DecisionInput {
	mode: "cascade" | "tier3_only";
	tier1: { detected: boolean; riskLevel: RiskLevel };
	tier2?: {
		/** Whether Tier 2 alone would block this payload. */
		wouldBlock: boolean;
		/** Top-chunk score before density damping (multihead: top blocking main score). */
		score: number;
		/** Score used for escalation and blocking. */
		effectiveScore: number;
		auxScore?: number;
		multihead: boolean;
	};
	tier3:
		| {
				ran: true;
				decision: "block" | "allow";
				score?: number;
				refused: boolean;
				/** Whole-result reviews: chunks that failed or were aborted by stopOnFirstBlock. */
				unreviewedChunks?: number;
		  }
		| { ran: false; errored: boolean; skipReason: string };
	toolName?: string;
}

/**
 * Combined classification result
 */
export interface ClassificationResult {
	tier1: Tier1Result;
	tier2?: Tier2Result;
	/** Final assigned risk level */
	riskLevel: RiskLevel;
	/** Whether the content should be blocked entirely */
	shouldBlock: boolean;
	/** Total processing time */
	totalLatencyMs: number;
}

// =============================================================================
// Sanitization Types
// =============================================================================

/**
 * Boundary markers for annotating untrusted data
 */
export interface DataBoundary {
	/** Unique identifier for this boundary */
	id: string;
	/** Opening tag, e.g., [UD-{id}] */
	startTag: string;
	/** Closing tag, e.g., [/UD-{id}] */
	endTag: string;
}

/**
 * Context for sanitization operations
 */
export interface SanitizationContext {
	/** JSON path to current field, e.g., "data[0].name" */
	path: string;
	/** Current field name being processed */
	fieldName: string;
	/** Name of the tool that produced this result */
	toolName: string;
	/** Tool category/vertical, e.g., "documents", "hris", "crm" */
	vertical: string;
	/** Resource type, e.g., "files", "employees" */
	resource: string;
	/** Current risk level for this field/context */
	riskLevel: RiskLevel;
	/** Boundary to use for annotation */
	boundary?: DataBoundary;
	/** Cumulative risk tracker for fragmented injection detection */
	cumulativeRisk?: CumulativeRiskTracker;
}

/**
 * Tracks risk across multiple fields to detect fragmented attacks
 */
export interface CumulativeRiskTracker {
	/** Count of fields flagged as medium risk */
	mediumRiskCount: number;
	/** Count of fields flagged as high risk */
	highRiskCount: number;
	/** Patterns detected across all fields */
	suspiciousPatterns: string[];
	/** Total fields processed so far */
	totalFieldsProcessed: number;
	/** Thresholds for escalation */
	escalationThreshold: {
		/** Absolute minimum mediumRiskCount required to escalate */
		medium: number;
		/** Escalate to high if highRiskCount >= this */
		high: number;
		/** Absolute minimum suspiciousPatterns.length required to escalate */
		patterns: number;
		/** Fraction of totalFieldsProcessed that must be medium-risk (e.g. 0.25 = 25%) */
		mediumFraction: number;
		/** Fraction of totalFieldsProcessed that must be pattern-flagged (e.g. 0.25 = 25%) */
		patternsFraction: number;
	};
}

/**
 * Methods applied during sanitization
 */
export type SanitizationMethod =
	| "unicode_normalization"
	| "boundary_annotation"
	| "role_stripping"
	| "pattern_removal"
	| "encoding_detection";

/**
 * Result of sanitizing a single field
 */
export interface FieldSanitizationResult {
	/** Original value */
	original: string;
	/** Sanitized value */
	sanitized: string;
	/** Methods applied */
	methodsApplied: SanitizationMethod[];
	/** Patterns that were removed/redacted */
	patternsRemoved: string[];
	/** Risk level determined for this field */
	riskLevel: RiskLevel;
}

/**
 * Result of sanitizing a complete tool result
 */
export interface SanitizationResult<T = unknown> {
	/** The sanitized data */
	sanitized: T;
	/** Metadata about the sanitization process */
	metadata: SanitizationMetadata;
}

/**
 * Metadata about sanitization for logging/observability
 */
export interface SanitizationMetadata {
	/** Fields where Tier 1 detected a threat (detect-and-gate: content is not modified) */
	fieldsSanitized: string[];
	/** Detection methods that fired per field (nothing is applied/rewritten) */
	methodsByField: Record<string, SanitizationMethod[]>;
	/** Patterns detected per field (detected, not removed — content is preserved) */
	patternsRemovedByField: Record<string, string[]>;
	/** Final risk level for the entire result */
	overallRiskLevel: RiskLevel;
	/** Whether cumulative risk caused escalation */
	cumulativeRiskEscalated: boolean;
	/** Total processing time */
	totalLatencyMs: number;
	/** Size metrics */
	sizeMetrics: SizeMetrics;
	/** Unique field names (leaf keys) that Tier 1 identified as risky */
	riskyFieldNames: string[];
	/** Paths of keys removed due to prototype pollution risk */
	dangerousKeysRemoved?: string[];
	/**
	 * True when Tier 1 *detection* coverage was reduced on this result — either a
	 * field exceeded `maxFieldAnalysisLength` (only its head was analysed) or a
	 * large array was only partially scanned (items past the scan limit skip Tier 1
	 * detection; see `ToolResultSanitizer.sanitizeArray`). Content is always
	 * returned in full — only detection coverage was capped.
	 */
	analysisTruncated?: boolean;
	/**
	 * The texts Tier 1 found patterns in: field values (up to the analysis cap), decoded text and
	 * object keys. Tier 1 can only block when Tier 2 agrees, and only for text Tier 2 also read.
	 */
	tier1MatchTexts: string[];
	/**
	 * The phrases Tier 1 matched and the text (`of`) each was found in. Tier 2 must have scored every
	 * occurrence whole, each in one chunk of that text.
	 */
	tier1MatchPhrases: Array<{ of: string; phrase: string }>;
	/**
	 * Tier 1's normalised copy of a text (`of`) where a matched phrase appears only after
	 * normalisation (leet, line-split or joined words). Tier 2 scores these copies too.
	 */
	tier1NormalisedCopies: Array<{ of: string; text: string }>;
}

/**
 * Size tracking metrics
 */
export interface SizeMetrics {
	/** Estimated bytes processed */
	estimatedBytes: number;
	/** Number of strings processed */
	stringCount: number;
	/** Number of objects traversed */
	objectCount: number;
	/** Number of arrays traversed */
	arrayCount: number;
	/** Whether size limits were hit */
	sizeLimitHit: boolean;
	/** Whether depth limits were hit */
	depthLimitHit: boolean;
}

// =============================================================================
// Configuration Types
// =============================================================================

/**
 * Configuration for risky field detection
 */
export interface RiskyFieldConfig {
	/** Exact field names to sanitize */
	fieldNames: string[];
	/** Patterns to match field names */
	fieldPatterns: RegExp[];
	/** Tool-specific overrides (glob pattern -> field names) */
	toolOverrides?: Record<string, string[]>;
}

/**
 * Configuration for traversal limits
 */
export interface TraversalConfig {
	/** Maximum recursion depth */
	maxDepth: number;
	/** Maximum total size in bytes — also the call-scoped Tier 1 detection budget */
	maxSize: number;
	/**
	 * @deprecated Superseded by the call-scoped `maxSize` detection budget. When
	 * `skipLargeArrays` is enabled, containers larger than this still cap Tier 1
	 * detection at the first 100 entries. Off by default; kept for compatibility.
	 */
	largeArrayThreshold?: number;
	/**
	 * @deprecated Superseded by the call-scoped `maxSize` detection budget. Opt in
	 * to the legacy per-container 100-entry detection cap. Default: false.
	 */
	skipLargeArrays?: boolean;
}

/**
 * Main configuration for the prompt defense framework
 */
export interface PromptDefenseConfig {
	/** Risky field configuration */
	riskyFields: RiskyFieldConfig;
	/** Traversal limits */
	traversal: TraversalConfig;
	/** Default cumulative risk thresholds */
	cumulativeRiskThresholds: {
		medium: number;
		high: number;
		patterns: number;
		mediumFraction: number;
		patternsFraction: number;
	};
	/** Tier 2 configuration */
	tier2: {
		/** Score threshold for high risk */
		highRiskThreshold: number;
		/** Score threshold for medium risk */
		mediumRiskThreshold: number;
		/** Size threshold to skip Tier 2 (bytes) */
		skipBelowSize: number;
		/**
		 * Only run Tier 2 on strings extracted from these field names.
		 * Strings under any other field key are skipped.
		 * If omitted, Tier 2 runs on all strings in the tool result.
		 */
		tier2Fields?: string[];
	};
	/** Whether to block high/critical risk by default */
	blockHighRisk: boolean;
}

// =============================================================================
// Utility Types
// =============================================================================

/**
 * Any value that can be sanitized
 */
export type SanitizableValue =
	| string
	| number
	| boolean
	| null
	| undefined
	| SanitizableValue[]
	| { [key: string]: SanitizableValue };

/**
 * Structure type detection result
 */
export type StructureType = "array" | "object" | "wrapped" | "primitive" | "null";

/**
 * Logger interface for observability
 */
export interface Logger {
	debug(message: string, context?: Record<string, unknown>): void;
	info(message: string, context?: Record<string, unknown>): void;
	warn(message: string, context?: Record<string, unknown>): void;
	error(message: string, context?: Record<string, unknown>): void;
}
