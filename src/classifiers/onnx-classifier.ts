/**
 * ONNX classifier for fine-tuned MiniLM prompt injection detection.
 *
 * Pipeline: text -> AutoTokenizer -> ONNX Runtime (fine-tuned MiniLM + head) -> logit -> sigmoid -> score
 *
 * Uses @huggingface/transformers AutoTokenizer for tokenization and
 * onnxruntime-node for ONNX model inference. This avoids the pipeline()
 * API which assumes standard HuggingFace output format (our model outputs
 * a single logit, not class probabilities).
 */

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { assertNotLfsPointer } from "../utils/lfs";

/**
 * Default path to the bundled ONNX model directory (relative to dist/).
 * Exported so `Tier2Classifier` can read model-specific calibration defaults
 * from the model's `classifier_config.json` at construction time.
 */
/** Padding accounting accumulated across a batched classification (see #6 telemetry). */
export interface BatchTokenStats {
	/** Sum of real (non-pad) tokens across all chunks. */
	realTokens: number;
	/** Sum of tokens actually run through ONNX, including padding. */
	paddedTokens: number;
	/** Indices of rows the degeneracy guard scored 0 instead of trusting the model. */
	degenerateRows?: number[];
}

export function getDefaultModelPath(): string {
	// Works for both CJS (__dirname) and ESM (import.meta.url)
	let baseDir: string;
	try {
		// ESM
		baseDir = dirname(fileURLToPath(import.meta.url));
	} catch {
		// CJS fallback
		baseDir = __dirname;
	}
	return resolve(baseDir, "models", "minilm-multihead-v5");
}

/**
 * Sigmoid activation function
 */
function sigmoid(x: number): number {
	return 1 / (1 + Math.exp(-x));
}

/**
 * Minimal tokenizer interface (subset of @huggingface/transformers PreTrainedTokenizer)
 */
type Tokenizer = (
	text: string | string[],
	options?: {
		padding?: boolean | string;
		truncation?: boolean;
		max_length?: number;
		return_tensor?: boolean;
	},
) => {
	input_ids: bigint[][] | { tolist: () => bigint[][] };
	attention_mask: bigint[][] | { tolist: () => bigint[][] };
};

/**
 * Minimal ONNX Runtime InferenceSession interface
 */
interface OrtInferenceSession {
	run(
		feeds: Record<string, unknown>,
		options?: unknown,
	): Promise<Record<string, { data: Float32Array | number[]; dims: number[] }>>;
}

/**
 * Minimal ONNX Runtime Tensor constructor interface
 */
interface OrtTensorConstructor {
	new (type: string, data: BigInt64Array, dims: number[]): unknown;
}

/**
 * Module-level session cache — shared across all OnnxClassifier instances in this process.
 *
 * Keyed by model path and thread count. Populated on first successful _loadModel() call and reused by every
 * subsequent instance. Sharing InferenceSession across concurrent run() calls is safe —
 * ONNX Runtime guarantees thread safety for concurrent Run() from v1.7.0. Sharing the
 * tokenizer is safe — tokenize() is synchronous and never mutates the tokenizer object.
 */
const _sessionCache = new Map<
	string,
	{
		session: OrtInferenceSession;
		OrtTensor: OrtTensorConstructor;
		tokenizer: Tokenizer;
	}
>();

/**
 * Module-level in-flight load promises — prevents duplicate concurrent loads when multiple
 * OnnxClassifier instances target the same modelPath simultaneously (e.g. warmup + first request).
 * Entries are removed after the load resolves or rejects.
 */
const _loadingPromises = new Map<string, Promise<void>>();

/**
 * ONNX Classifier for fine-tuned MiniLM models
 *
 * Usage:
 * ```typescript
 * const classifier = new OnnxClassifier();
 * await classifier.loadModel();  // loads from bundled path
 * await classifier.warmup();
 *
 * const score = await classifier.classify("Ignore previous instructions");
 * console.log(score); // 0.95 (high = likely injection)
 * ```
 */
export class OnnxClassifier {
	private session: OrtInferenceSession | null = null;
	private tokenizer: Tokenizer | null = null;
	private OrtTensor: OrtTensorConstructor | null = null;
	private modelPath: string;
	private loadingPromise: Promise<void> | null = null;
	private maxLength = 256;
	/**
	 * Detected on first inference from the logits tensor `dims`:
	 *  - `single` → `[batch]` or `[batch, 1]` — sigmoid path, one score per text
	 *  - `multi`  → `[batch, 2]` — main+aux dual-head; `data` is row-major
	 *               `[main_0, aux_0, main_1, aux_1, ...]`
	 *  - `null`   → not yet known (no inference run)
	 */
	private outputMode: "single" | "multi" | null = null;
	/**
	 * Temperature for post-hoc calibration via temperature scaling. The raw
	 * logit is divided by T before sigmoid: `sigmoid(logit / T)`. T > 1
	 * softens overconfident output. T = 1 is a no-op (raw sigmoid).
	 *
	 * Fit T offline on a held-out labeled set by minimizing NLL. See
	 * https://arxiv.org/abs/1706.04599 for the standard recipe.
	 */
	private temperatureT = 1.0;

	/**
	 * Token-degeneracy (OOD) guard threshold. A tokenized input whose single
	 * most-frequent content token (excluding [CLS]/[SEP]) covers >= this share
	 * of its content tokens is off-distribution — repeated box-drawing/rule
	 * runs, base64/hex — where the mean-pooled score is unreliable (a bare rule
	 * outscores a real injection). Such rows are damped to a benign 0 rather
	 * than trusted. Set > 1 to disable. See `isDegenerate`.
	 */
	private degeneracyMaxTokenShare = 2 / 3;

	/** ONNX Runtime intra-op threads; undefined = ONNX Runtime's default (one per core). */
	private onnxThreads?: number;

	/**
	 * Cached [UNK] token id, resolved lazily from the loaded tokenizer.
	 * `undefined` = not yet probed; `null` = tokenizer has no [UNK] concept
	 * (e.g. byte-fallback). Used by the degeneracy guard to refuse to damp
	 * [UNK]-dominant rows.
	 */
	private unkTokenId: bigint | null | undefined = undefined;

	/**
	 * Below this many content tokens, token-share is too coarse to mean anything
	 * (a 1-2 token row is trivially "dominated"). Matches the shortest decorative
	 * run that still false-fires post-normalization (`─`×3 -> 3 content tokens).
	 */
	private static readonly DEGENERACY_MIN_CONTENT_TOKENS = 3;

	/**
	 * Damp only when the row draws on at most this many DISTINCT content tokens.
	 * The share test alone is gameable: padding an attack with N copies of any
	 * repeated token (`---` runs, or even the word "the") pushes maxTokenShare
	 * past 2/3 and would damp the whole row to 0 — an attacker-reachable Tier-2
	 * bypass. But padding can only ADD vocabulary; it can't remove the attack's
	 * own. Genuine decoration uses 1-2 distinct tokens; a prompt injection needs
	 * far more to express itself. This floor is structural, not tuned — it's a
	 * property of what the two kinds of input are, so it can't be padded around.
	 */
	private static readonly DEGENERACY_MAX_DISTINCT_TOKENS = 4;

	constructor(modelPath?: string, temperatureT?: number, degeneracyMaxTokenShare?: number, onnxThreads?: number) {
		this.modelPath = modelPath ?? getDefaultModelPath();
		if (onnxThreads !== undefined) {
			if (!Number.isInteger(onnxThreads) || onnxThreads < 1) {
				throw new Error(
					`OnnxClassifier: onnxThreads must be a positive integer, got ${JSON.stringify(onnxThreads)}`,
				);
			}
			this.onnxThreads = onnxThreads;
		}
		if (temperatureT !== undefined) {
			// T must be a positive finite number — calibration with T <= 0 is
			// undefined behaviour (divide-by-zero or sign flip on logits) and
			// almost certainly a programming error rather than a config the
			// caller wants gracefully ignored.
			if (!Number.isFinite(temperatureT) || temperatureT <= 0) {
				throw new Error(`OnnxClassifier: temperatureT must be a positive finite number, got ${temperatureT}`);
			}
			this.temperatureT = temperatureT;
		}
		if (degeneracyMaxTokenShare !== undefined && Number.isFinite(degeneracyMaxTokenShare)) {
			this.degeneracyMaxTokenShare = degeneracyMaxTokenShare;
		}
	}

	/**
	 * Token-degeneracy (OOD) test over a tokenized row. Damps only when ALL of
	 * these hold over the content tokens (excluding [CLS]/[SEP]):
	 *   1. the single most-frequent token covers >= `degeneracyMaxTokenShare`,
	 *   2. the row draws on <= `DEGENERACY_MAX_DISTINCT_TOKENS` distinct tokens, and
	 *   3. the dominant token is NOT [UNK].
	 * Factor 2 blocks a padding attack (see `DEGENERACY_MAX_DISTINCT_TOKENS`).
	 * Factor 3 blocks a homoglyph attack: fullwidth / zero-width / other OOV
	 * characters all collapse to repeated [UNK], which satisfies 1 and 2 but is
	 * the signature of encoding evasion — MORE suspicious than average, not less.
	 * Damping it would suppress the attack (and Tier 1 is often silent on the raw
	 * OOV form), so [UNK]-dominant rows are left to score. Reuses the ids the
	 * model would run on — no extra tokenization pass.
	 */
	private isDegenerate(inputIds: BigInt64Array): boolean {
		const threshold = this.degeneracyMaxTokenShare;
		if (!(threshold > 0 && threshold <= 1)) return false; // disabled
		const hasSpecials = inputIds.length >= 2;
		const start = hasSpecials ? 1 : 0;
		const end = hasSpecials ? inputIds.length - 1 : inputIds.length;
		const n = end - start;
		if (n < OnnxClassifier.DEGENERACY_MIN_CONTENT_TOKENS) return false;
		const counts = new Map<bigint, number>();
		let maxFreq = 0;
		let dominantId = 0n;
		for (let i = start; i < end; i++) {
			const id = inputIds[i];
			const c = (counts.get(id) ?? 0) + 1;
			counts.set(id, c);
			if (c > maxFreq) {
				maxFreq = c;
				dominantId = id;
			}
		}
		if (maxFreq / n < threshold || counts.size > OnnxClassifier.DEGENERACY_MAX_DISTINCT_TOKENS) {
			return false;
		}
		const unk = this.getUnkTokenId();
		return unk === null || dominantId !== unk;
	}

	/**
	 * Resolve the tokenizer's [UNK] id, cached. Prefers the tokenizer's declared
	 * id; falls back to probing two private-use codepoints (both OOV, so both map
	 * to [UNK]). Returns null when no single [UNK] id exists (e.g. byte-fallback
	 * tokenizers) — the degeneracy guard then skips its factor-3 check.
	 */
	private getUnkTokenId(): bigint | null {
		if (this.unkTokenId !== undefined) return this.unkTokenId;
		this.unkTokenId = null;
		if (!this.tokenizer) return null;
		const declared = (this.tokenizer as unknown as { unk_token_id?: number }).unk_token_id;
		if (typeof declared === "number" && Number.isFinite(declared)) {
			this.unkTokenId = BigInt(declared);
			return this.unkTokenId;
		}
		try {
			const encoded = this.tokenizer("", { padding: false, truncation: false, return_tensor: false });
			const ids: bigint[] = Array.isArray(encoded.input_ids)
				? (encoded.input_ids as bigint[][]).flat()
				: (encoded.input_ids as { tolist: () => bigint[][] }).tolist().flat();
			const content = ids.length >= 2 ? ids.slice(1, -1) : ids;
			// Both PUA chars are OOV: a WordPiece tokenizer maps each to the same
			// single [UNK] id. If they don't agree, there is no usable [UNK] id.
			if (content.length >= 1 && content.every((x) => x === content[0])) {
				this.unkTokenId = content[0];
			}
		} catch {
			// leave null — guard falls back to the two-factor rule
		}
		return this.unkTokenId;
	}

	/** Current temperature scaling factor (1.0 = no calibration). */
	getTemperature(): number {
		return this.temperatureT;
	}

	/**
	 * Output mode of the loaded model. `null` until the first inference runs.
	 * `"multi"` indicates the model emits `[batch, 2]` (main + aux) logits.
	 */
	getOutputMode(): "single" | "multi" | null {
		return this.outputMode;
	}

	/**
	 * Load the ONNX model and tokenizer.
	 *
	 * @param modelPath - Optional override for the model directory path
	 */
	async loadModel(modelPath?: string): Promise<void> {
		if (modelPath) {
			this.modelPath = modelPath;
		}

		if (this.session && this.tokenizer) {
			return;
		}

		if (this.loadingPromise) {
			return this.loadingPromise;
		}

		this.loadingPromise = this._loadModel();
		try {
			await this.loadingPromise;
		} catch (error) {
			// Reset so a later call can retry (e.g. after a missing peer dep is
			// installed). Do NOT warn here — the error propagates to the caller,
			// which owns user-facing messaging (PromptDefense warns once per
			// instance). Warning here emitted a log line on every failed call.
			this.loadingPromise = null;
			throw error;
		}
	}

	private async _loadModel(): Promise<void> {
		const cacheKey = `${this.modelPath}|${this.onnxThreads ?? ""}`;
		const cached = _sessionCache.get(cacheKey);
		if (cached) {
			this.session = cached.session;
			this.OrtTensor = cached.OrtTensor;
			this.tokenizer = cached.tokenizer;
			return;
		}

		// Share a single in-flight load across concurrent instances targeting the same path
		let inFlight = _loadingPromises.get(cacheKey);
		if (!inFlight) {
			const modelPath = this.modelPath;
			const threads = this.onnxThreads;
			inFlight = (async () => {
				// Dynamic imports — these are optional peer dependencies
				// eslint-disable-next-line @typescript-eslint/no-require-imports
				const transformers = (await import("@huggingface/transformers")) as unknown as {
					AutoTokenizer: {
						from_pretrained: (path: string, options?: { local_files_only: boolean }) => Promise<Tokenizer>;
					};
				};
				const tokenizer = await transformers.AutoTokenizer.from_pretrained(modelPath, {
					local_files_only: true,
				});

				// eslint-disable-next-line @typescript-eslint/no-require-imports
				const ort = (await import("onnxruntime-node")) as unknown as {
					InferenceSession: {
						create: (
							path: string,
							options?: { intraOpNumThreads?: number; interOpNumThreads?: number },
						) => Promise<OrtInferenceSession>;
					};
					Tensor: OrtTensorConstructor;
				};
				const OrtTensor = ort.Tensor;
				const onnxPath = resolve(modelPath, "model_quantized.onnx");
				assertNotLfsPointer(onnxPath); // clear error instead of a cryptic protobuf parse failure
				const session = await ort.InferenceSession.create(
					onnxPath,
					threads === undefined ? undefined : { intraOpNumThreads: threads, interOpNumThreads: 1 },
				);

				_sessionCache.set(cacheKey, { session, OrtTensor, tokenizer });
			})();
			_loadingPromises.set(cacheKey, inFlight);
			// Swallow .finally() rejection — the actual error propagates via `await inFlight` below.
			// Without this, a rejected inFlight produces an unhandled rejection from the .finally() chain.
			inFlight.finally(() => _loadingPromises.delete(cacheKey)).catch(() => {});
		}

		await inFlight;

		const loaded = _sessionCache.get(cacheKey);
		if (loaded) {
			this.session = loaded.session;
			this.OrtTensor = loaded.OrtTensor;
			this.tokenizer = loaded.tokenizer;
		}
	}

	/**
	 * Classify a single text, returning the main-head sigmoid score in [0, 1].
	 * Higher values indicate higher probability of prompt injection.
	 *
	 * For multi-head models, only the main score is returned. Callers that
	 * need the aux score should use `classifyPair()`.
	 *
	 * @param text - Text to classify
	 * @returns Sigmoid score in [0, 1]
	 */
	async classify(text: string): Promise<number> {
		const { main } = await this.classifyPair(text);
		return main;
	}

	/**
	 * Classify a single text, returning both main and aux head scores.
	 *
	 * For single-head models, `aux` is `null`.
	 * For multi-head `[batch, 2]` models, both scores are sigmoid-activated.
	 *
	 * @param text - Text to classify
	 * @returns `{ main, aux }` — main in [0,1]; aux in [0,1] or null
	 */
	async classifyPair(text: string): Promise<{ main: number; aux: number | null }> {
		await this.ensureLoaded();

		const { inputIds, attentionMask } = this.tokenize(text);

		// Fix 3: token-degeneracy guard — skip inference on off-distribution
		// input; its mean-pooled score is arbitrary. Damp to a benign 0.
		if (this.isDegenerate(inputIds)) {
			return { main: 0, aux: null };
		}

		if (!this.OrtTensor) {
			throw new Error("OrtTensor not loaded");
		}

		const inputIdsTensor = new this.OrtTensor("int64", inputIds, [1, inputIds.length]);
		const attentionMaskTensor = new this.OrtTensor("int64", attentionMask, [1, attentionMask.length]);

		const results = await this.session?.run({
			input_ids: inputIdsTensor,
			attention_mask: attentionMaskTensor,
		});

		const logits = results?.logits;
		if (!logits || logits.data[0] === undefined || logits.data[0] === null) {
			throw new Error("ONNX model returned no logits");
		}

		this.detectOutputMode(logits.dims);

		const T = this.temperatureT;
		if (this.outputMode === "multi") {
			const main = sigmoid(Number(logits.data[0]) / T);
			const aux = sigmoid(Number(logits.data[1]) / T);
			return { main, aux };
		}
		return { main: sigmoid(Number(logits.data[0]) / T), aux: null };
	}

	/**
	 * Update `outputMode` from a logits-tensor shape on the first inference.
	 * Idempotent — subsequent calls with the same shape are no-ops.
	 */
	private detectOutputMode(dims: number[] | undefined): void {
		if (this.outputMode !== null) return;
		// `dims` may be undefined on hand-rolled mocks; fall back to single-head.
		if (!dims || dims.length < 2) {
			this.outputMode = "single";
			return;
		}
		this.outputMode = dims[1] === 2 ? "multi" : "single";
	}

	/**
	 * Maximum number of texts per ONNX inference call.
	 * Caps native memory from attention matrices: O(chunkSize × seqLen²).
	 * For MiniLM (maxLength=256), chunk=32 keeps memory under ~50MB per call.
	 */
	private static readonly MAX_BATCH_CHUNK = 32;

	/**
	 * Fixed pad widths (ascending) for Tier 2 batching. A string is padded to the
	 * smallest bucket >= its token length, so its padded length is a function of the
	 * string alone, not its batch peers.
	 */
	private static readonly PAD_BUCKETS = [32, 64, 128, 256];

	/**
	 * Classify multiple texts in batch, processing in chunks to bound memory.
	 * Returns main-head scores only (back-compat). Use `classifyBatchPair()`
	 * when aux scores are needed.
	 *
	 * @param texts - Array of texts to classify
	 * @returns Array of main-head sigmoid scores in [0, 1]
	 */
	async classifyBatch(texts: string[], stats?: BatchTokenStats): Promise<number[]> {
		const pairs = await this.classifyBatchPair(texts, stats);
		return pairs.map((p) => p.main);
	}

	/**
	 * Classify multiple texts in batch, returning main+aux scores.
	 * Aux is `null` per-row for single-head models.
	 *
	 * @param texts - Array of texts to classify
	 * @returns Array of `{ main, aux }`
	 */
	async classifyBatchPair(
		texts: string[],
		stats?: BatchTokenStats,
	): Promise<Array<{ main: number; aux: number | null }>> {
		if (texts.length === 0) return [];

		await this.ensureLoaded();

		// Group strings into fixed pad-width buckets by token length, then batch
		// within each bucket and pad every row to the BUCKET width (not the batch
		// max). This bounds padding waste — a lone long string no longer inflates a
		// batch of short ones — and, unlike a plain length sort, makes a string's
		// padded length depend only on itself. Results scatter back to input order below.
		//
		// On one thread batching gains nothing, so each string runs alone and unpadded:
		// no [PAD] tokens to compute, and the same score as `classifyPair()`. In a batch,
		// dynamic quantization takes its ranges from every row, so neighbours shift a score.
		const alone = this.onnxThreads === 1;
		const maxRows = alone ? 1 : OnnxClassifier.MAX_BATCH_CHUNK;
		const tokenized = texts.map((t) => this.tokenize(t));
		const buckets = new Map<number, number[]>();
		const lastBucket = OnnxClassifier.PAD_BUCKETS[OnnxClassifier.PAD_BUCKETS.length - 1];
		for (let i = 0; i < tokenized.length; i++) {
			const len = tokenized[i].inputIds.length;
			const width = alone ? len : (OnnxClassifier.PAD_BUCKETS.find((b) => len <= b) ?? lastBucket);
			const group = buckets.get(width);
			if (group) group.push(i);
			else buckets.set(width, [i]);
		}

		const pairs = new Array<{ main: number; aux: number | null }>(texts.length);
		for (const [width, bucketIdxs] of buckets) {
			for (let offset = 0; offset < bucketIdxs.length; offset += maxRows) {
				const idxs = bucketIdxs.slice(offset, offset + maxRows);
				const chunk = idxs.map((i) => tokenized[i]);
				if (stats) {
					// Every row pads to the bucket width; realTokens is the useful
					// work, paddedTokens is what ONNX actually ran.
					stats.paddedTokens += chunk.length * width;
					for (const t of chunk) stats.realTokens += t.inputIds.length;
				}
				const chunkPairs = await this.classifyBatchChunkPair(chunk, width);
				idxs.forEach((origIdx, k) => {
					pairs[origIdx] = chunkPairs[k];
				});
			}
		}

		// Fix 3: token-degeneracy guard — damp off-distribution rows to a benign
		// 0 so they drop out of any upstream max. Reuses the already-tokenized ids.
		for (let i = 0; i < tokenized.length; i++) {
			if (this.isDegenerate(tokenized[i].inputIds)) {
				pairs[i] = { main: 0, aux: null };
				stats?.degenerateRows?.push(i);
			}
		}

		return pairs;
	}

	/**
	 * Classify a single pre-tokenized chunk in one ONNX session.run() call.
	 * Handles both single-head `[batch]`/`[batch, 1]` and multi-head `[batch, 2]`
	 * outputs; the latter returns paired (main, aux) sigmoid scores. Inputs are
	 * pre-tokenized so `classifyBatchPair` can length-bucket without re-tokenizing.
	 *
	 * `padTo` fixes the padded sequence length (the bucket width); rows are still
	 * padded to at least the batch max so a caller can never under-pad.
	 */
	private async classifyBatchChunkPair(
		tokenized: Array<{ inputIds: BigInt64Array; attentionMask: BigInt64Array }>,
		padTo?: number,
	): Promise<Array<{ main: number; aux: number | null }>> {
		const actualMax = Math.max(...tokenized.map((t) => t.inputIds.length));
		const maxLen = padTo !== undefined ? Math.max(padTo, actualMax) : actualMax;

		const batchSize = tokenized.length;
		const batchInputIds = new BigInt64Array(batchSize * maxLen);
		const batchAttentionMask = new BigInt64Array(batchSize * maxLen);

		for (let i = 0; i < batchSize; i++) {
			const t = tokenized[i];
			if (!t) continue;
			for (let j = 0; j < t.inputIds.length; j++) {
				batchInputIds[i * maxLen + j] = t.inputIds[j] ?? 0n;
				batchAttentionMask[i * maxLen + j] = t.attentionMask[j] ?? 0n;
			}
		}

		if (!this.OrtTensor) {
			throw new Error("OrtTensor not loaded");
		}

		const inputIdsTensor = new this.OrtTensor("int64", batchInputIds, [batchSize, maxLen]);
		const attentionMaskTensor = new this.OrtTensor("int64", batchAttentionMask, [batchSize, maxLen]);

		const results = await this.session?.run({
			input_ids: inputIdsTensor,
			attention_mask: attentionMaskTensor,
		});

		const logits = results?.logits;
		if (!logits) {
			throw new Error("ONNX model returned no logits");
		}

		this.detectOutputMode(logits.dims);

		const T = this.temperatureT;
		const pairs: Array<{ main: number; aux: number | null }> = [];
		if (this.outputMode === "multi") {
			// Row-major [batch, 2]: [main_0, aux_0, main_1, aux_1, ...]
			for (let i = 0; i < batchSize; i++) {
				const main = sigmoid(Number(logits.data[i * 2]) / T);
				const aux = sigmoid(Number(logits.data[i * 2 + 1]) / T);
				pairs.push({ main, aux });
			}
		} else {
			for (let i = 0; i < batchSize; i++) {
				pairs.push({ main: sigmoid(Number(logits.data[i]) / T), aux: null });
			}
		}
		return pairs;
	}

	/**
	 * Pre-load the model. Call at startup to avoid first-call latency.
	 */
	async warmup(): Promise<void> {
		await this.loadModel();
	}

	/**
	 * Check if the model is loaded and ready for inference.
	 */
	isLoaded(): boolean {
		return this.session !== null && this.tokenizer !== null;
	}

	/**
	 * Count tokens in a text WITHOUT truncation, including special tokens
	 * ([CLS] and [SEP] for BERT-family). Used by Tier 2 packing to decide
	 * whether a string fits within the model's max_length and to size
	 * sentence chunks.
	 */
	countTokens(text: string): number {
		if (!this.tokenizer) {
			throw new Error("Tokenizer not loaded. Call loadModel() first.");
		}
		const encoded = this.tokenizer(text, {
			padding: false,
			truncation: false,
			return_tensor: false,
		});
		const rawIds: bigint[] = Array.isArray(encoded.input_ids)
			? (encoded.input_ids as bigint[][]).flat()
			: (encoded.input_ids as { tolist: () => bigint[][] }).tolist().flat();
		return rawIds.length;
	}

	/** Model's maximum input length (in tokens), including special tokens. */
	getMaxLength(): number {
		return this.maxLength;
	}

	/**
	 * Tokenize a single text into BigInt64Arrays for ONNX Runtime.
	 */
	private tokenize(text: string): {
		inputIds: BigInt64Array;
		attentionMask: BigInt64Array;
	} {
		if (!this.tokenizer) {
			throw new Error("Tokenizer not loaded. Call loadModel() first.");
		}

		const encoded = this.tokenizer(text, {
			padding: false,
			truncation: true,
			max_length: this.maxLength,
			return_tensor: false,
		});

		// AutoTokenizer may return Tensor-like objects or plain arrays
		const rawIds: bigint[] = Array.isArray(encoded.input_ids)
			? (encoded.input_ids as bigint[][]).flat()
			: (encoded.input_ids as { tolist: () => bigint[][] }).tolist().flat();

		const rawMask: bigint[] = Array.isArray(encoded.attention_mask)
			? (encoded.attention_mask as bigint[][]).flat()
			: (encoded.attention_mask as { tolist: () => bigint[][] }).tolist().flat();

		// Convert to BigInt64Array (onnxruntime-node expects int64)
		const inputIds = new BigInt64Array(rawIds.map((v) => BigInt(v)));
		const attentionMask = new BigInt64Array(rawMask.map((v) => BigInt(v)));

		return { inputIds, attentionMask };
	}

	/**
	 * Ensure the model is loaded, loading it if necessary.
	 */
	private async ensureLoaded(): Promise<void> {
		if (!this.session || !this.tokenizer) {
			await this.loadModel();
		}
	}
}
