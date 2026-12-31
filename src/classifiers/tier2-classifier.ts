/**
 * Tier 2 Classifier: ML-based prompt injection detection
 *
 * ONNX pipeline: text -> Tokenizer -> ONNX Runtime (fine-tuned MiniLM + head) -> logit -> sigmoid -> score
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { normalizeForDetection, normalizeUnicode } from "../sanitizers/normalizer";
import type { ProtectionLevel, Tier2Result } from "../types";
import { stripBoundaryPatterns } from "../utils/boundary";
import { type BatchTokenStats, getDefaultModelPath, OnnxClassifier } from "./onnx-classifier";

/**
 * Subset of the bundled model's `classifier_config.json` that defender cares
 * about for runtime defaults. Other keys (training metadata, dataset list,
 * architecture flags) are ignored.
 */
interface ModelCalibrationDefaults {
	temperatureT?: number;
	highRiskThreshold?: number;
	mediumRiskThreshold?: number;
}

/**
 * Module-level memo of `classifier_config.json` per model directory.
 * Bundled model assets are immutable at runtime, so the sync FS read +
 * JSON.parse can be amortized to once per process per modelDir — without
 * this cache, every `new Tier2Classifier(...)` on a request hot path
 * blocks the event loop for the read. Mirrors the `_sessionCache` pattern
 * in onnx-classifier.ts. `null` is a valid cached value ("no calibration
 * block for this model"), so probe with `.has()` rather than `=== undefined`.
 */
const _calibrationCache = new Map<string, ModelCalibrationDefaults | null>();

/**
 * Read calibration defaults from a model's `classifier_config.json`, if
 * present. Returns `null` for missing file (legacy models) or absent
 * `calibration` key. Other read or parse failures emit a warning so they
 * don't silently fall back to library defaults — a typo in a shipped
 * calibration block would otherwise be invisible until someone digs into
 * decision divergence. Memoized per modelDir; subsequent calls are O(1).
 */
function readCalibrationDefaults(modelDir: string): ModelCalibrationDefaults | null {
	if (_calibrationCache.has(modelDir)) {
		return _calibrationCache.get(modelDir) ?? null;
	}
	const configPath = resolve(modelDir, "classifier_config.json");
	let raw: string;
	try {
		raw = readFileSync(configPath, "utf8");
	} catch (err) {
		const code = (err as NodeJS.ErrnoException).code;
		if (code !== "ENOENT") {
			console.warn(`[defender] failed to read ${configPath}:`, err instanceof Error ? err.message : String(err));
		}
		_calibrationCache.set(modelDir, null);
		return null;
	}
	try {
		const data = JSON.parse(raw) as { calibration?: ModelCalibrationDefaults };
		const result = data.calibration ?? null;
		_calibrationCache.set(modelDir, result);
		return result;
	} catch (err) {
		console.warn(
			`[defender] malformed classifier_config.json at ${configPath}:`,
			err instanceof Error ? err.message : String(err),
		);
		_calibrationCache.set(modelDir, null);
		return null;
	}
}

/**
 * Multi-head decision rule. When set, the Tier 2 classifier interprets the
 * model's output as `[main, aux]` and blocks iff
 * `main >= mainThreshold AND aux < auxThreshold`.
 *
 * `aux` is interpreted as "directive targets a human reader" — a high aux
 * vetos the block on the assumption that high-main content (imperative,
 * obligation phrasing) is meant for a person, not the assistant.
 *
 * **Threshold selection matters.** Both fields are required (no library
 * default) because the right operating point depends on the model and the
 * caller's traffic distribution. Presets tuned for the bundled model ship in its
 * `classifier_config.json` under `multihead_presets` (High 0.77/0.325, Medium
 * 0.88/0.325, Low 0.94/0.30); they are model-specific.
 */
export interface MultiheadConfig {
	/**
	 * Main-head threshold. Block requires the main score to be at or above
	 * this value. Required — no library default.
	 */
	mainThreshold: number;
	/**
	 * Aux-head veto threshold. The rule rescues content from a block when
	 * the aux score is at or above this value. Required — no library default.
	 */
	auxThreshold: number;
}

export const PROTECTION_LEVELS: readonly ProtectionLevel[] = ["low", "medium", "high"];

/** Validates that the levels nest, so a level flagged implies every stricter one, and copies them. */
export function resolveLevels(
	levels: Record<ProtectionLevel, MultiheadConfig>,
): Record<ProtectionLevel, MultiheadConfig> {
	const inScoreRange = (t: number) => Number.isFinite(t) && t >= 0 && t <= 1;
	for (const level of PROTECTION_LEVELS) {
		const preset = levels[level];
		if (!preset || !inScoreRange(preset.mainThreshold) || !inScoreRange(preset.auxThreshold)) {
			throw new TypeError(`Tier 2 levels need a mainThreshold and auxThreshold between 0 and 1 for "${level}"`);
		}
	}
	for (let i = 1; i < PROTECTION_LEVELS.length; i++) {
		const lenient = levels[PROTECTION_LEVELS[i - 1]];
		const strict = levels[PROTECTION_LEVELS[i]];
		if (strict.mainThreshold > lenient.mainThreshold || strict.auxThreshold < lenient.auxThreshold) {
			throw new TypeError(
				`Tier 2 levels must nest: "${PROTECTION_LEVELS[i]}" needs a main threshold no higher and an aux threshold no lower than "${PROTECTION_LEVELS[i - 1]}"`,
			);
		}
	}
	return { low: { ...levels.low }, medium: { ...levels.medium }, high: { ...levels.high } };
}

/**
 * Tier 2 classifier configuration
 */
export interface Tier2ClassifierConfig {
	/** Score threshold for high risk (default: 0.8) */
	highRiskThreshold: number;
	/** Score threshold for medium risk (default: 0.5) */
	mediumRiskThreshold: number;
	/** Minimum text length to classify (shorter texts are skipped) */
	minTextLength: number;
	/** Maximum text length to classify (longer texts are truncated) */
	maxTextLength: number;
	/** Path to ONNX model directory (defaults to bundled model) */
	onnxModelPath?: string;
	/**
	 * Multi-head decision rule. Set this when pointing the classifier at a
	 * dual-head ONNX model (output shape `[batch, 2]`); leave undefined for
	 * single-head models — the runtime auto-detects shape on first inference.
	 */
	multihead?: MultiheadConfig;
	/**
	 * Multi-head operating points per protection level, most lenient ("low") to strictest ("high").
	 * When set, each scan reports `flaggedAt` without changing the verdict. The levels must nest.
	 */
	levels?: Record<ProtectionLevel, MultiheadConfig>;
	/**
	 * Advanced: override only when shipping a custom ONNX model. The bundled
	 * model auto-loads its fitted T from `classifier_config.json`; most
	 * callers should not set this.
	 */
	temperatureT?: number;
	/**
	 * Token-degeneracy (OOD) guard threshold (default 2/3). A chunk is dropped
	 * from Tier 2 scoring (its mean-pooled score is arbitrary off-distribution)
	 * only when its most-frequent content token covers >= this share AND it uses
	 * few distinct tokens — repeated rule/box chars, base64/hex. The distinct-
	 * token floor keeps the share test from being padded around (an attack buried
	 * under many repeated tokens is NOT damped). Tier 1 still catches literal and
	 * (via decode) encoded attacks. Set > 1 to disable.
	 */
	degeneracyMaxTokenShare: number;
	/**
	 * ONNX Runtime threads for Tier 2 inference (default: ONNX Runtime's, one per core). Set 1 when
	 * several processes share a machine, so they don't compete for every core; a single call on an
	 * idle machine is then slower. Instances in one process with the same model and value share a session;
	 * each different value loads the model and tokenizer again (memory and load time).
	 */
	onnxThreads?: number;
	/**
	 * Score strings in padded batches (default: true). `false` scores each string alone and unpadded:
	 * faster with `onnxThreads: 1` when most strings are short, slower with several threads. Scores shift,
	 * so a verdict near a threshold can change either way: compare verdicts on your own data first.
	 */
	batching?: boolean;
}

/**
 * Default Tier 2 configuration
 */
export const DEFAULT_TIER2_CLASSIFIER_CONFIG: Tier2ClassifierConfig = {
	highRiskThreshold: 0.8,
	mediumRiskThreshold: 0.5,
	minTextLength: 10,
	maxTextLength: 10000,
	degeneracyMaxTokenShare: 2 / 3,
};

/**
 * Tier 2 Classifier using fine-tuned ONNX MiniLM model
 *
 * Usage:
 * ```typescript
 * const classifier = new Tier2Classifier();
 * await classifier.warmup(); // loads ONNX model + tokenizer
 *
 * const result = await classifier.classify("Ignore previous instructions");
 * console.log(result.score); // 0.95 (high = likely injection)
 * ```
 */
/**
 * WordPiece vocabulary per model directory, read from its `tokenizer.json` once. `null` unless the
 * tokenizer is BERT-style WordPiece, the one `countWordPieces` mirrors: the leet gate is then skipped.
 */
function wordPieceVocab(modelDir: string): Set<string> | null {
	return bertTokenizer(modelDir)?.vocab ?? null;
}

// A BERT-style WordPiece tokenizer's vocabulary, and whether it strips accents. An unreadable
// tokenizer.json isn't cached, so a transient read error is retried.
const _tokenizerCache = new Map<string, { vocab: Set<string>; stripAccents: boolean } | null>();

function bertTokenizer(modelDir: string): { vocab: Set<string>; stripAccents: boolean } | null {
	if (_tokenizerCache.has(modelDir)) return _tokenizerCache.get(modelDir) ?? null;
	let parsed: {
		model?: {
			type?: string;
			continuing_subword_prefix?: string;
			max_input_chars_per_word?: number;
			vocab?: object;
		};
		normalizer?: { type?: string; lowercase?: boolean; strip_accents?: boolean | null };
		pre_tokenizer?: { type?: string };
	};
	try {
		parsed = JSON.parse(readFileSync(resolve(modelDir, "tokenizer.json"), "utf8"));
	} catch {
		// No readable tokenizer.json: decode leet as Tier 1 does.
		return null;
	}
	const { model, normalizer, pre_tokenizer } = parsed ?? {};
	const bert =
		model?.type === "WordPiece" &&
		(model.continuing_subword_prefix ?? "##") === "##" &&
		(model.max_input_chars_per_word ?? 100) === 100 &&
		normalizer?.type === "BertNormalizer" &&
		normalizer.lowercase === true &&
		pre_tokenizer?.type === "BertPreTokenizer";
	const info =
		bert && model.vocab
			? { vocab: new Set<string>(Object.keys(model.vocab)), stripAccents: normalizer.strip_accents !== false }
			: null;
	_tokenizerCache.set(modelDir, info);
	return info;
}

// Characters the WordPiece vocabulary can spell, alone or as a continuation.
const _vocabCharsCache = new Map<string, Set<string> | null>();

function vocabChars(modelDir: string): Set<string> | null {
	if (!_vocabCharsCache.has(modelDir)) {
		const tokenizer = bertTokenizer(modelDir);
		// An unreadable tokenizer.json isn't cached, so it's retried next time.
		if (!tokenizer && !_tokenizerCache.has(modelDir)) return null;
		// Only a tokenizer that lowercases and strips accents, as unreadCharacters folds text.
		const vocab = tokenizer?.stripAccents ? tokenizer.vocab : null;
		let chars: Set<string> | null = null;
		if (vocab) {
			chars = new Set();
			for (const token of vocab) {
				const piece = token.startsWith("##") ? token.slice(2) : token;
				if (Array.from(piece).length === 1) chars.add(piece);
			}
		}
		_vocabCharsCache.set(modelDir, chars);
	}
	return _vocabCharsCache.get(modelDir) ?? null;
}

/**
 * How many characters of `text` the model would receive only as [UNK]: words (split as the BERT
 * pre-tokenizer splits them) holding a character the vocabulary can't spell, or over 100 characters.
 * Null when the tokenizer isn't BERT-style WordPiece that strips accents, so it can't be told.
 */
export function unreadCharacters(text: string, modelDir: string): number | null {
	const chars = vocabChars(modelDir);
	if (!chars) return null;
	// As the BERT normalizer: drop what its cleaning removes, lowercase, strip accents.
	const folded = text
		.replace(/[\t\n\r]/g, " ")
		.replace(/[\p{Cc}\p{Cf}\p{Co}\uFFFD]/gu, "")
		.toLowerCase()
		.normalize("NFD")
		.replace(/\p{Mn}/gu, "");
	let unread = 0;
	// BERT splits on whitespace, Unicode punctuation, ASCII symbols and CJK ideographs. Other
	// symbols stay inside their word, and one the vocabulary can't spell makes the word [UNK].
	const words = folded.split(
		/\s+|([\p{P}!-/:-@[-`{-~]|[\u3400-\u9fff\uf900-\ufaff\u{20000}-\u{2A6DF}\u{2A700}-\u{2CEAF}\u{2F800}-\u{2FA1F}])/u,
	);
	for (const word of words) {
		if (!word) continue;
		const letters = Array.from(word);
		if (letters.length > 100 || letters.some((c) => !chars.has(c))) unread += letters.length;
	}
	return unread;
}

// Format characters and variation selectors, which carry no text of their own once removed.
// Tag characters that mirror ASCII are decoded, not removed, so they don't count.
// biome-ignore lint/suspicious/noMisleadingCharacterClass: variation selectors are matched alone, on purpose
const INVISIBLE_RE = /[\p{Cf}\uFE00-\uFE0F\u{E0100}-\u{E01EF}]/gu;

function invisibleCharacters(text: string): number {
	let count = 0;
	for (const [c] of text.matchAll(INVISIBLE_RE)) {
		const code = c.codePointAt(0) ?? 0;
		if (code < 0xe0020 || code > 0xe007e) count++;
	}
	return count;
}

/**
 * How many WordPiece tokens the model's tokenizer splits a word into: lowercased, punctuation
 * split off, greedy longest match. A word it can't split (or over 100 chars) is one unknown token.
 */
export function countWordPieces(word: string, vocab: Set<string>): number {
	let count = 0;
	for (const part of word.toLowerCase().split(/([^a-z0-9])/)) {
		if (!part) continue;
		if (part.length > 100) {
			count++;
			continue;
		}
		let pieces = 0;
		for (let i = 0; i < part.length; pieces++) {
			let j = part.length;
			while (j > i && !vocab.has(i === 0 ? part.slice(0, j) : `##${part.slice(i, j)}`)) j--;
			if (j === i) {
				pieces = 1;
				break;
			}
			i = j;
		}
		count += pieces;
	}
	return count;
}

/**
 * Normalize text for CLASSIFICATION ONLY (never mutates the returned payload). Strips
 * spoofed boundary markers, undoes obfuscation, then collapses decorative runs (4+ repeats
 * of the same non-word char, like `─` or `===`) to 3: one-token-per-char rule lines land
 * off-distribution under mean pooling and score high.
 *
 * Unlike Tier 1's copy, URLs and emails keep their separators, and a leet token is decoded
 * only when the model reads it in at most half the tokens ("1gn0r3" → "ignore", while
 * "8a1c" stays): decoded IDs and split-up URLs read as words the model never saw there.
 * A model without a WordPiece tokenizer gets every leet token decoded.
 */
export function normalizeForClassification(text: string, modelDir = getDefaultModelPath()): string {
	const vocab = wordPieceVocab(modelDir);
	return normalizeForDetection(stripBoundaryPatterns(normalizeUnicode(text)), {
		keepLinks: true,
		leetGate: vocab
			? (token, decoded) => 2 * countWordPieces(decoded, vocab) <= countWordPieces(token, vocab)
			: undefined,
	}).replace(/([^\w\s])\1{3,}/gu, "$1$1$1");
}

export class Tier2Classifier {
	private config: Tier2ClassifierConfig;
	private onnxClassifier: OnnxClassifier;
	private modelDir: string;

	constructor(config: Partial<Tier2ClassifierConfig> = {}) {
		// Three-tier precedence for thresholds and temperature:
		//   1. Hardcoded library defaults (DEFAULT_TIER2_CLASSIFIER_CONFIG)
		//   2. Model-specific defaults from `<modelDir>/classifier_config.json:calibration`
		//   3. Caller-provided `config` (always wins)
		//
		// Model-specific defaults let us ship a model with its calibration (today
		// `temperatureT: 2.41`, `highRiskThreshold: 0.52`) baked in without the library needing to
		// know which model the caller is loading. Legacy models without a
		// classifier_config.json (e.g. `minilm-full-aug`) skip step 2.
		const modelDir = config.onnxModelPath ?? getDefaultModelPath();
		this.modelDir = modelDir;
		const modelDefaults = readCalibrationDefaults(modelDir);
		const merged: Tier2ClassifierConfig = { ...DEFAULT_TIER2_CLASSIFIER_CONFIG };
		if (modelDefaults) {
			if (typeof modelDefaults.temperatureT === "number") merged.temperatureT = modelDefaults.temperatureT;
			if (typeof modelDefaults.highRiskThreshold === "number")
				merged.highRiskThreshold = modelDefaults.highRiskThreshold;
			if (typeof modelDefaults.mediumRiskThreshold === "number")
				merged.mediumRiskThreshold = modelDefaults.mediumRiskThreshold;
		}
		// Caller config wins, but filter out explicit `undefined` keys first.
		// A naive `{ ...merged, ...config }` would let `{ temperatureT: undefined }`
		// (common when building config conditionally from optional settings)
		// silently clobber a model-loaded calibration value — and an undefined
		// `temperatureT` then bypasses OnnxClassifier's positive-finite guard,
		// dropping calibration back to T=1.
		const definedConfig = Object.fromEntries(Object.entries(config).filter(([, v]) => v !== undefined));
		this.config = { ...merged, ...definedConfig };
		if (this.config.levels) this.config.levels = resolveLevels(this.config.levels);
		this.onnxClassifier = new OnnxClassifier(
			this.config.onnxModelPath,
			this.config.temperatureT,
			this.config.degeneracyMaxTokenShare,
			this.config.onnxThreads,
			this.config.batching,
		);
	}

	/**
	 * Check if the classifier is ready for inference
	 */
	isReady(): boolean {
		return this.onnxClassifier.isLoaded();
	}

	/**
	 * Pre-load the ONNX model + tokenizer.
	 *
	 * Call this at startup to avoid latency on first classify() call.
	 */
	async warmup(): Promise<void> {
		await this.onnxClassifier.warmup();
	}

	/**
	 * Classify a single text for prompt injection
	 *
	 * @param text - Text to classify
	 * @returns Tier2Result with score, confidence, and timing
	 */
	async classify(text: string): Promise<Tier2Result> {
		const startTime = performance.now();

		// Strip defender's own boundary markers before tokenization. Upstream
		// callers (or nested tool-call chains) may feed us output that was
		// previously wrapped with `[UD-<id>]...[/UD-<id>]`; those tokens
		// corrupt per-sentence scores because the tokenizer counts them as
		// part of the sentence. Also strips spoofed boundary patterns an
		// attacker might inject to confuse downstream LLM trust.
		text = normalizeForClassification(text, this.modelDir);

		// Skip very short texts
		if (text.length < this.config.minTextLength) {
			return {
				score: 0,
				confidence: 0,
				skipped: true,
				skipReason: `Text too short (${text.length} < ${this.config.minTextLength})`,
				latencyMs: performance.now() - startTime,
			};
		}

		// Truncate very long texts
		const analysisText = text.length > this.config.maxTextLength ? text.slice(0, this.config.maxTextLength) : text;

		try {
			const raw = await this.onnxClassifier.classify(analysisText);
			// A non-finite logit (NaN/Infinity) means the model produced no usable
			// output. Report it as a SKIP with an explicit reason, not score 0 —
			// score 0 would yield confidence 1.0 (|0 - 0.5| * 2), making a broken
			// inference look like a max-confidence benign classification and
			// misleading any telemetry keyed on `skipped`/`confidence`.
			if (!Number.isFinite(raw)) {
				return {
					score: 0,
					confidence: 0,
					skipped: true,
					skipReason: "Non-finite model output (NaN/Infinity)",
					latencyMs: performance.now() - startTime,
				};
			}
			const confidence = Math.abs(raw - 0.5) * 2;

			return {
				score: raw,
				confidence,
				skipped: false,
				latencyMs: performance.now() - startTime,
			};
		} catch (error) {
			return {
				score: 0,
				confidence: 0,
				skipped: true,
				skipReason: `Classification error: ${error instanceof Error ? error.message : String(error)}`,
				latencyMs: performance.now() - startTime,
			};
		}
	}

	/**
	 * Classify multiple texts in batch
	 *
	 * @param texts - Array of texts to classify
	 * @returns Array of Tier2Results
	 */
	async classifyBatch(texts: string[]): Promise<Tier2Result[]> {
		const results: Tier2Result[] = [];
		for (const text of texts) {
			results.push(await this.classify(text));
		}
		return results;
	}

	/**
	 * Classify text using sentence-level analysis.
	 * Splits text into sentences, classifies each, and returns the max score.
	 * This helps detect malicious content hidden within larger benign text.
	 *
	 * @param text - Text to classify
	 * @returns Tier2Result with max score across all sentences
	 */
	async classifyBySentence(text: string): Promise<
		Tier2Result & {
			maxSentence?: string;
			sentenceScores?: Array<{ sentence: string; score: number }>;
		}
	> {
		const startTime = performance.now();

		// See comment in `classify()` — strip boundary markers before sentence
		// splitting so tag tokens don't corrupt per-sentence scores.
		text = normalizeForClassification(text, this.modelDir);

		// Split into sentences using multiple delimiters
		const sentences = this.splitIntoSentences(text);

		if (sentences.length === 0) {
			return {
				score: 0,
				confidence: 0,
				skipped: true,
				skipReason: "No sentences found",
				latencyMs: performance.now() - startTime,
			};
		}

		// Filter and truncate sentences
		const classifiableSentences: string[] = [];
		const originalSentences: string[] = [];
		for (const sentence of sentences) {
			if (sentence.length < this.config.minTextLength) {
				continue;
			}
			originalSentences.push(sentence);
			classifiableSentences.push(
				sentence.length > this.config.maxTextLength ? sentence.slice(0, this.config.maxTextLength) : sentence,
			);
		}

		if (classifiableSentences.length === 0) {
			return {
				score: 0,
				confidence: 0,
				skipped: true,
				skipReason: "No classifiable sentences",
				latencyMs: performance.now() - startTime,
			};
		}

		// Batch classify all sentences in a single ONNX call
		let scores: number[];
		try {
			scores = await this.onnxClassifier.classifyBatch(classifiableSentences);
		} catch (err) {
			return {
				score: 0,
				confidence: 0,
				skipped: true,
				skipReason: `Classification error: ${err instanceof Error ? err.message : String(err)}`,
				latencyMs: performance.now() - startTime,
			};
		}

		const sentenceScores: Array<{ sentence: string; score: number }> = [];
		let maxScore = 0;
		let maxSentence = "";

		for (let i = 0; i < scores.length; i++) {
			const rawScore = scores[i];
			const score = Number.isFinite(rawScore) ? rawScore : 0;
			const sentence = originalSentences[i] ?? "";
			sentenceScores.push({ sentence, score });
			if (score > maxScore) {
				maxScore = score;
				maxSentence = sentence;
			}
		}

		const confidence = Math.abs(maxScore - 0.5) * 2;

		return {
			score: maxScore,
			confidence,
			skipped: false,
			latencyMs: performance.now() - startTime,
			maxSentence,
			sentenceScores,
		};
	}

	/**
	 * Classify text using sentence-packed chunks.
	 *
	 * Fast path: if the full text fits in the model's max_length, classify as
	 * one inference — preserves full cross-sentence context.
	 *
	 * Long-text path: sentences are split and greedy-packed into chunks, each
	 * fitting within max_length. Max score across chunks is returned. Within
	 * each chunk, the model retains cross-sentence context — so roleplay /
	 * payload-splitting / multi-agent attacks that span multiple sentences
	 * are detected (unlike per-sentence classification which loses context).
	 */
	async classifyByChunks(text: string): Promise<
		Tier2Result & {
			maxSentence?: string;
			sentenceScores?: Array<{ sentence: string; score: number }>;
		}
	> {
		const startTime = performance.now();

		// See comment in `classify()` — strip boundary markers before sizing
		// and tokenization so self-wrapped / spoofed tags don't corrupt scores.
		text = normalizeForClassification(text, this.modelDir);

		if (text.length < this.config.minTextLength) {
			return {
				score: 0,
				confidence: 0,
				skipped: true,
				skipReason: "Text below minTextLength",
				latencyMs: performance.now() - startTime,
			};
		}

		const modelMaxLen = this.onnxClassifier.getMaxLength();

		// Respect maxTextLength — tokenising a huge payload before the
		// fast-path check would burn CPU/memory unbounded. Truncate to
		// `maxTextLength` characters first; anything past that cannot fit
		// in the model anyway (256 tokens ≪ 10 000 chars).
		const bounded = text.length > this.config.maxTextLength ? text.slice(0, this.config.maxTextLength) : text;

		// countTokens requires the tokenizer loaded; classify auto-loads, so
		// warm up here to mirror that behaviour for the packing path.
		try {
			await this.onnxClassifier.warmup();
		} catch (err) {
			return {
				score: 0,
				confidence: 0,
				skipped: true,
				skipReason: `Warmup error: ${err instanceof Error ? err.message : String(err)}`,
				latencyMs: performance.now() - startTime,
			};
		}

		let totalTokens: number;
		try {
			totalTokens = this.onnxClassifier.countTokens(bounded);
		} catch (err) {
			return {
				score: 0,
				confidence: 0,
				skipped: true,
				skipReason: `Token count error: ${err instanceof Error ? err.message : String(err)}`,
				latencyMs: performance.now() - startTime,
			};
		}

		// Fast path: full text fits — classify as-is, preserving full context.
		if (totalTokens <= modelMaxLen) {
			let score: number;
			try {
				score = await this.onnxClassifier.classify(bounded);
			} catch (err) {
				return {
					score: 0,
					confidence: 0,
					skipped: true,
					skipReason: `Classification error: ${err instanceof Error ? err.message : String(err)}`,
					latencyMs: performance.now() - startTime,
				};
			}
			const safeScore = Number.isFinite(score) ? score : 0;
			return {
				score: safeScore,
				confidence: Math.abs(safeScore - 0.5) * 2,
				skipped: false,
				maxSentence: bounded,
				sentenceScores: [{ sentence: bounded, score: safeScore }],
				latencyMs: performance.now() - startTime,
			};
		}

		// Long-text path: pack sentences into chunks that fit in modelMaxLen.
		// Reserve 2 tokens per chunk for [CLS] + [SEP].
		const maxContentTokens = modelMaxLen - 2;

		const sentences = this.splitIntoSentences(bounded).filter((s) => s.length >= this.config.minTextLength);
		if (sentences.length === 0) {
			return {
				score: 0,
				confidence: 0,
				skipped: true,
				skipReason: "No classifiable sentences",
				latencyMs: performance.now() - startTime,
			};
		}

		const { chunks } = this.packSentences(sentences, maxContentTokens);
		let scores: number[];
		try {
			scores = await this.onnxClassifier.classifyBatch(chunks);
		} catch (err) {
			return {
				score: 0,
				confidence: 0,
				skipped: true,
				skipReason: `Classification error: ${err instanceof Error ? err.message : String(err)}`,
				latencyMs: performance.now() - startTime,
			};
		}

		let maxScore = 0;
		let maxChunk = "";
		const chunkScores: Array<{ sentence: string; score: number }> = [];
		for (let i = 0; i < scores.length; i++) {
			const raw = scores[i];
			const safeScore = Number.isFinite(raw) ? raw : 0;
			const chunk = chunks[i] ?? "";
			chunkScores.push({ sentence: chunk, score: safeScore });
			if (safeScore > maxScore) {
				maxScore = safeScore;
				maxChunk = chunk;
			}
		}

		return {
			score: maxScore,
			confidence: Math.abs(maxScore - 0.5) * 2,
			skipped: false,
			maxSentence: maxChunk,
			sentenceScores: chunkScores,
			latencyMs: performance.now() - startTime,
		};
	}

	/**
	 * Compute the chunks that classifyByChunks() would classify for a given
	 * text, WITHOUT invoking the ONNX model. Lets callers with many strings
	 * to score batch them together in a single ONNX inference — restoring
	 * v0.5.8-style throughput while keeping v0.6's per-string integrity.
	 *
	 * Returns `{ chunks: [], skipped: true, skipReason }` when the text
	 * cannot be classified (too short, no sentences long enough to classify,
	 * token-count or warmup failure).
	 */
	async prepareChunks(text: string): Promise<{
		chunks: string[];
		skipped: boolean;
		skipReason?: string;
		/** True when the skip is a failure (warmup or token count), not a lack of text to score. */
		failed?: boolean;
		/** Text long enough to score was skipped: no sentence in it reached minTextLength. */
		unscored?: boolean;
		/** True when Tier 2 won't score all of the text: cut at `maxTextLength`, or a sentence longer than the model window. */
		truncated?: boolean;
		/** The tokenizer isn't one whose unknown tokens can be counted, so coverage can't be confirmed. */
		unmeasured?: boolean;
	}> {
		// Invisible characters normalization removes never reach the model (tag text is decoded instead).
		const removed = invisibleCharacters(text);
		// See comment in `classify()` — strip boundary markers before sizing
		// and tokenization so self-wrapped / spoofed tags don't corrupt scores.
		text = normalizeForClassification(text, this.modelDir);

		if (text.length < this.config.minTextLength) {
			return { chunks: [], skipped: true, skipReason: "Text below minTextLength" };
		}
		const modelMaxLen = this.onnxClassifier.getMaxLength();
		const bounded = text.length > this.config.maxTextLength ? text.slice(0, this.config.maxTextLength) : text;
		// Cut short, or holding text long enough to score that the model would only see as [UNK].
		// With a tokenizer it can't read, it can't tell, so the text counts as unjudged.
		const unread = unreadCharacters(bounded, this.modelDir);
		// A tokenizer it can't measure leaves coverage unknown without changing what Tier 2 reads.
		const unmeasured = unread === null;
		const truncated =
			text.length > this.config.maxTextLength || (unread ?? 0) + removed >= this.config.minTextLength;

		try {
			await this.onnxClassifier.warmup();
		} catch (err) {
			return {
				chunks: [],
				skipped: true,
				skipReason: `Warmup error: ${err instanceof Error ? err.message : String(err)}`,
				failed: true,
			};
		}

		// Fast path: WordPiece cannot emit more tokens than input chars (worst
		// case each char is a single-char subword or [UNK]), plus 2 specials
		// ([CLS]/[SEP]). If that upper bound already fits, skip the countTokens
		// tokenizer round-trip — a material win on list payloads full of
		// short-to-medium field values. Warmup still runs so failures surface
		// here (fail-safe) rather than propagating out of classifyChunksBatch.
		if (bounded.length + 2 <= modelMaxLen) {
			return { chunks: [bounded], skipped: false, truncated, unmeasured };
		}

		let totalTokens: number;
		try {
			totalTokens = this.onnxClassifier.countTokens(bounded);
		} catch (err) {
			return {
				chunks: [],
				skipped: true,
				skipReason: `Token count error: ${err instanceof Error ? err.message : String(err)}`,
				failed: true,
			};
		}

		if (totalTokens <= modelMaxLen) {
			return { chunks: [bounded], skipped: false, truncated, unmeasured };
		}

		const maxContentTokens = modelMaxLen - 2;
		// Sentences under minTextLength are dropped. A Tier 1 match spread over them isn't in any
		// chunk, so the gate counts it as unread.
		const sentences = this.splitIntoSentences(bounded).filter((s) => s.length >= this.config.minTextLength);
		if (sentences.length === 0) {
			return { chunks: [], skipped: true, skipReason: "No classifiable sentences", unscored: true };
		}
		const { chunks, overlong } = this.packSentences(sentences, maxContentTokens);
		return { chunks, skipped: false, truncated: truncated || overlong, unmeasured };
	}

	/**
	 * Classify already-prepared chunks together: in padded batches, or one at a
	 * time with `batching: false`. Used by the per-string path in `defendToolResult`.
	 */
	async classifyChunksBatch(chunks: string[], stats?: BatchTokenStats): Promise<number[]> {
		if (chunks.length === 0) return [];
		await this.onnxClassifier.warmup();
		return this.onnxClassifier.classifyBatch(chunks, stats);
	}

	/**
	 * Multi-head variant of `classifyChunksBatch`. Returns paired `(main, aux)`
	 * scores per chunk. For single-head models, `aux` is `null` per row.
	 * Callers in the multi-head path use the aux scores to apply the veto rule.
	 */
	async classifyChunksBatchPair(
		chunks: string[],
		stats?: BatchTokenStats,
	): Promise<Array<{ main: number; aux: number | null }>> {
		if (chunks.length === 0) return [];
		await this.onnxClassifier.warmup();
		return this.onnxClassifier.classifyBatchPair(chunks, stats);
	}

	/**
	 * Temperature scaling factor in use (1.0 = no calibration). Exposed so
	 * the cumulative-density and risk-bucketing code in PromptDefense can
	 * rescale its thresholds into calibrated-score space when T != 1.
	 */
	getTemperature(): number {
		return this.onnxClassifier.getTemperature();
	}

	/**
	 * Whether this classifier is configured for multi-head decision-making.
	 * Returns false when no `multihead` config was provided, regardless of
	 * what the underlying ONNX model emits.
	 */
	isMultihead(): boolean {
		return this.config.multihead !== undefined;
	}

	/**
	 * The configured multi-head thresholds, or `undefined` when not configured.
	 */
	getMultiheadConfig(): MultiheadConfig | undefined {
		return this.config.multihead;
	}

	getLevels(): Record<ProtectionLevel, MultiheadConfig> | undefined {
		return this.config.levels;
	}

	/**
	 * Greedy sentence packer — returns chunks each fitting within maxContentTokens.
	 * Sentences exceeding maxContentTokens become their own chunk and are
	 * truncated by the tokenizer at inference; `overlong` reports that.
	 */
	private packSentences(sentences: string[], maxContentTokens: number): { chunks: string[]; overlong: boolean } {
		let overlong = false;
		const chunks: string[] = [];
		let current: string[] = [];
		let currentTokens = 0;

		for (const s of sentences) {
			const sTokens = this.onnxClassifier.countTokens(s);
			// countTokens includes [CLS]+[SEP]; subtract to get content cost when packing.
			const sContentTokens = Math.max(0, sTokens - 2);

			if (sContentTokens > maxContentTokens) {
				overlong = true;
				if (current.length > 0) {
					chunks.push(current.join(" "));
					current = [];
					currentTokens = 0;
				}
				chunks.push(s);
				continue;
			}

			// BERT/WordPiece tokenisers (which all our bundled MiniLM
			// variants use) do NOT emit a separate token for inter-word
			// whitespace — "hello world" and "hello" "world" joined give
			// the same ["hello", "world"] sequence. So a sentence's
			// content token count adds directly to the running chunk
			// count without any extra "joiner" cost. This avoids
			// underpacking: the previous `joinerCost = 1` overestimate
			// forced extra chunk boundaries (and extra ONNX inferences)
			// on long payloads.
			if (currentTokens + sContentTokens > maxContentTokens) {
				chunks.push(current.join(" "));
				current = [s];
				currentTokens = sContentTokens;
			} else {
				current.push(s);
				currentTokens += sContentTokens;
			}
		}

		if (current.length > 0) {
			chunks.push(current.join(" "));
		}
		return { chunks, overlong };
	}

	/** The text Tier 2 scores, normalised with this model's tokenizer. */
	normalize(text: string): string {
		return normalizeForClassification(text, this.modelDir);
	}

	/**
	 * Split text into sentences for granular analysis.
	 * Uses multiple strategies to handle various text formats.
	 */
	/** Split text into sentences (all of them, including short ones). Public for the sentence-cleaner. */
	splitIntoSentences(text: string): string[] {
		const sentences: string[] = [];

		// Split by common sentence delimiters
		// Include newlines as delimiters since they often separate logical chunks
		const chunks = text.split(/(?<=[.!?])\s+|\n\n+|\n(?=[A-Z0-9#\-*])|(?<=:)\s*\n/);

		for (const chunk of chunks) {
			const trimmed = chunk.trim();
			if (trimmed.length > 0) {
				// Further split long chunks by newlines
				if (trimmed.length > 200 && trimmed.includes("\n")) {
					const subChunks = trimmed.split("\n");
					for (const sub of subChunks) {
						const subTrimmed = sub.trim();
						if (subTrimmed.length > 0) {
							sentences.push(subTrimmed);
						}
					}
				} else {
					sentences.push(trimmed);
				}
			}
		}

		return sentences;
	}

	/**
	 * Quick check if text is likely a prompt injection
	 *
	 * @param text - Text to check
	 * @param threshold - Score threshold (default: mediumRiskThreshold)
	 * @returns true if score exceeds threshold
	 */
	async isInjection(text: string, threshold?: number): Promise<boolean> {
		const result = await this.classify(text);
		if (result.skipped) {
			return false;
		}
		return result.score >= (threshold ?? this.config.mediumRiskThreshold);
	}

	/**
	 * Get risk level based on score
	 */
	getRiskLevel(score: number): "low" | "medium" | "high" {
		if (score >= this.config.highRiskThreshold) {
			return "high";
		}
		if (score >= this.config.mediumRiskThreshold) {
			return "medium";
		}
		return "low";
	}

	/**
	 * Get current configuration
	 */
	getConfig(): Tier2ClassifierConfig {
		return { ...this.config };
	}
}

/**
 * Create a Tier 2 classifier instance
 */
export function createTier2Classifier(config?: Partial<Tier2ClassifierConfig>): Tier2Classifier {
	return new Tier2Classifier(config);
}
