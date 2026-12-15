/**
 * Semantic Field Extractor (SFE) preprocessor — FastText classifier.
 *
 * Filters benign metadata / identifier fields out of tool-result payloads
 * before Tier 1 and Tier 2 classification, reducing false positives on
 * structured-response payloads without affecting attack detection on
 * user-facing content (the classifier is trained to pass strings that
 * look like user content, drop strings that look like identifiers, enum
 * codes, hash-like metadata, etc.).
 *
 * Measured impact (v4 ONNX + rules ∪ FT @ 0.5 on 940 benign StackOne
 * connector payloads):
 *   FPs: 9/940 (0.96%) → 3/940 (0.32%)
 *   Latency: 15.2 ms → 11.4 ms
 *
 * See `docs/investigation-*` and stackone-redteaming docs for the full
 * cross-benchmark generalization study.
 */

import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { getDefaultModelPath } from "../classifiers/onnx-classifier";
import { wordPieceVocab } from "../classifiers/tier2-classifier";
import { DANGEROUS_KEYS, MAX_TRAVERSAL_DEPTH } from "../config";
import { isUnreadable } from "../core/unreadable";
import { decodeAllLevels } from "../sanitizers/encoding-detector";
import { assertNotLfsPointer } from "../utils/lfs";

/** Predicate returned by the FastText classifier for each field. */
type DropDecision = { label: "drop" | "pass"; prob: number };

/** Interface that any FastText-compatible predictor must implement. */
export interface SfePredictor {
	/** Predict the most-probable label and its probability for a text. */
	predict(text: string): Promise<DropDecision>;
	/** Predict the most-probable label for each text in a batch. */
	predictBatch(texts: string[]): Promise<DropDecision[]>;
}

/**
 * Default path to the bundled quantized FastText model. Tries several
 * locations so the resolver works in:
 *   - source/dev (`src/sfe/preprocess.ts` → `src/sfe/model.ftz`)
 *   - bundled CJS/ESM (`dist/index.cjs` → `dist/sfe/model.ftz`)
 */
export function getDefaultSfeModelPath(): string {
	let baseDir: string;
	try {
		baseDir = dirname(fileURLToPath(import.meta.url));
	} catch {
		baseDir = __dirname;
	}
	// Prefer sibling sfe/model.ftz (bundled dist layout), fall back to
	// the source layout (model.ftz next to preprocess.ts) when running
	// directly from src. Uses the ESM-safe static import of `existsSync`
	// (the previous `require("node:fs")` call threw in the ESM bundle).
	const candidates = [resolve(baseDir, "sfe", "model.ftz"), resolve(baseDir, "model.ftz")];
	for (const p of candidates) {
		if (existsSync(p)) return p;
	}
	return candidates[0];
}

/**
 * Process-wide predictor cache keyed by resolved model path. The FastText
 * WASM module is expensive to load (~50 ms + 0.7 MB model read), so we
 * share one instance per path across calls.
 */
const _predictorCache = new Map<string, Promise<SfePredictor | null>>();

/**
 * Lazy-load a FastText predictor. Returns `null` if `fasttext.wasm`
 * is not installed OR the model fails to load — the preprocessor
 * falls back to passing payloads through unfiltered. Failures are not
 * permanently cached: each failed load clears its cache entry so a
 * later call can retry after the environment is fixed.
 *
 * Because failures are re-attempted, warnings may be emitted repeatedly
 * — once per call — until the underlying issue is resolved (module
 * installed, file available). This is intentional so operators get
 * telemetry on sustained degraded operation rather than a single
 * startup warning that's easy to miss.
 *
 * @param modelPath - Optional path to a FastText .ftz model. Defaults
 *   to the bundled quantized StackOne SFE model. Different paths get
 *   distinct predictor instances.
 */
export function getDefaultPredictor(modelPath?: string): Promise<SfePredictor | null> {
	const resolved = modelPath ?? getDefaultSfeModelPath();
	const existing = _predictorCache.get(resolved);
	if (existing) return existing;

	const loading = loadPredictor(resolved).catch((err) => {
		// Do not permanently cache a rejected promise — drop it so a later
		// call can retry (e.g. after the missing file is supplied).
		_predictorCache.delete(resolved);
		console.warn(
			`[defender] SFE predictor failed to load (${err instanceof Error ? err.message : String(err)}); payload will pass through.`,
		);
		return null;
	});
	_predictorCache.set(resolved, loading);
	return loading;
}

async function loadPredictor(modelPath: string): Promise<SfePredictor | null> {
	let fasttextMod: typeof import("fasttext.wasm") | null = null;
	try {
		// Wrap the dynamic import in a Function() so bundlers (tsdown /
		// rollup / esbuild) DON'T statically resolve "fasttext.wasm" at
		// bundle time. We need that behavior because `fasttext.wasm` is an
		// optional peer dependency — callers who don't enable useSfe must
		// not be forced to install it, and a static import would either
		// hard-fail at bundle time or emit a resolver error at load time.
		//
		// Safety: the specifier is a hard-coded string literal
		// ("fasttext.wasm"), NOT caller-supplied input. This pattern is
		// semantically identical to `import("fasttext.wasm")` — the
		// Function() indirection only exists to evade bundler static
		// analysis. There is no dynamic code execution or user-controlled
		// string passed to Function() / eval() elsewhere in this module.
		const dynImport = new Function("spec", "return import(spec)") as (s: string) => Promise<unknown>;
		fasttextMod = (await dynImport("fasttext.wasm")) as typeof import("fasttext.wasm");
	} catch {
		console.warn(
			"[defender] useSfe requires `fasttext.wasm` to be installed. SFE preprocessor disabled; payload passes through.",
		);
		return null;
	}

	// A pointer here (checkout without `git lfs pull`) would surface as a cryptic read error;
	// this throws a clear message instead, which getDefaultPredictor's catch logs before failing open.
	assertNotLfsPointer(modelPath);

	// Model read + WASM init errors propagate — getDefaultPredictor's
	// catch cleans the cache entry and returns null, so the preprocessor
	// still fails open.
	const ft = await fasttextMod.FastText.create();
	const { readFile } = await import("node:fs/promises");
	const modelBytes = new Uint8Array(await readFile(modelPath));
	ft.loadModel(modelBytes);

	const predict = async (text: string): Promise<DropDecision> => {
		const map = ft.predict(text, 1, 0);
		const entry = map.entries().next().value as [string, number] | undefined;
		if (!entry) return { label: "pass", prob: 0 };
		const [rawLabel, prob] = entry;
		const label = rawLabel.replace(/^__label__/, "") as "drop" | "pass";
		return { label, prob };
	};

	return {
		predict,
		async predictBatch(texts: string[]) {
			// fasttext.wasm doesn't expose a vector batch API; call predict per text.
			// This is fine for our workload (typically <100 strings per payload).
			const out: DropDecision[] = new Array(texts.length);
			for (let i = 0; i < texts.length; i++) {
				out[i] = await predict(texts[i]);
			}
			return out;
		},
	};
}

// ─── Filter logic ────────────────────────────────────────────────────────────

const VALUE_TYPES = ["null", "bool", "int", "float", "string", "array", "object"] as const;

function valueType(v: unknown): (typeof VALUE_TYPES)[number] {
	if (v === null || v === undefined) return "null";
	if (typeof v === "boolean") return "bool";
	if (typeof v === "number") return Number.isInteger(v) ? "int" : "float";
	if (typeof v === "string") return "string";
	if (Array.isArray(v)) return "array";
	if (typeof v === "object") return "object";
	return "string";
}

// Training paths are at most 96 chars, so this never changes a real input. It bounds
// the per-leaf work when a payload nests many long keys.
const MAX_PATH_CHARS = 256;

interface Field {
	/** Path without array indices: the form the classifier was trained on. */
	rawPath: string;
	/** The leaf's container and key. A drop removes this leaf only, not its siblings in other elements. */
	parent: object;
	key: string | number;
	value: unknown;
	valueType: (typeof VALUE_TYPES)[number];
	depth: number;
}

/**
 * Walk the payload and collect leaf fields (anything that's not a
 * container). Only leaf fields are passed to the classifier — the
 * classifier has no concept of "this whole subtree is irrelevant".
 */
function extractFields(
	obj: unknown,
	depthFlag: { hit: boolean },
	path = "",
	depth = -1,
	stackDepth = 0,
	parent: object = {},
	key: string | number = "",
): Field[] {
	// `depth` is the semantic field-path depth fed into the FastText model
	// (must match the training script's counting: top-level keys are 0, and
	// arrays don't count as a level of nesting). `stackDepth` counts actual recursive calls for
	// stack-safety; it increments on arrays too, so a pathological
	// [[[[...]]]] payload still trips the cap.
	if (stackDepth > MAX_TRAVERSAL_DEPTH) {
		depthFlag.hit = true;
		return [];
	}
	const out: Field[] = [];
	// Push one at a time, not `out.push(...children)`: a wide payload overflows
	// the JS argument-count limit and throws. A loop has no such cap.
	if (obj !== null && typeof obj === "object" && !Array.isArray(obj)) {
		for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
			let child = path ? `${path}.${k}` : k;
			if (child.length > MAX_PATH_CHARS) child = child.slice(-MAX_PATH_CHARS);
			for (const f of extractFields(v, depthFlag, child, depth + 1, stackDepth + 1, obj, k)) out.push(f);
		}
	} else if (Array.isArray(obj)) {
		for (let i = 0; i < obj.length; i++) {
			for (const f of extractFields(obj[i], depthFlag, path, depth, stackDepth + 1, obj, i)) out.push(f);
		}
	} else {
		const vt = valueType(obj);
		out.push({
			rawPath: path,
			parent,
			key,
			value: obj,
			valueType: vt,
			depth: Math.max(depth, 0),
		});
	}
	return out;
}

/**
 * Encode a field into the text format the FastText model was trained on. Must match
 * `to_text()` in solaris-labels/modal_train_path_model.py (semantic-field-extractor).
 * The value is left out on purpose: whether a field is writable belongs to the field, and
 * an attacker controls the value, so reading it let them make a writable field look like
 * system data.
 */
function fieldToText(f: Field): string {
	const pathTokens = f.rawPath.replace(/[._-]/g, " ");
	return `${f.valueType} d${f.depth} ${pathTokens}`.replace(/[\r\n]/g, " ");
}

// One printable-ASCII token with no whitespace: a URL, ID or token, not prose.
const ASCII_TOKEN_RE = /^[\x21-\x7e]+$/;

// The model never sees values, so they can't hide a field. A dropped field stays dropped only
// when its value can't carry an instruction: empty, or one URL, ID or other machine token that
// doesn't read as text (see readsAsWords). Words are counted in the first 10,000 characters, as
// much as Tier 2 would score.
function canDrop(value: unknown): boolean {
	if (typeof value !== "string") return true;
	const t = value.trim();
	if (t === "") return true;
	if (!ASCII_TOKEN_RE.test(t)) return false;
	return !readsAsWords(t.slice(0, 10_000));
}

// A token that still reads as text, so Tier 2 should score it rather than SFE drop it: it decodes
// to spaced words, or is mostly dictionary words (see wordy). A URL is judged by its path and
// query, an email by what comes before the @, and a letters-only token is split on camelCase.
function readsAsWords(token: string): boolean {
	if (/\s/.test(percentDecoded(token))) return true;
	if (decodesToText(token)) return true;
	if (/^[a-z][a-z0-9+.-]*:\/\//i.test(token)) {
		const url = parsedUrl(token);
		return url !== null && (wordy(percentDecoded(url.pathname)) || wordy(percentDecoded(url.search)));
	}
	const at = token.indexOf("@");
	if (at > 0 && token.indexOf("@", at + 1) === -1) return wordy(percentDecoded(token.slice(0, at)));
	return readsAsText(token);
}

// Base64, hex and the other encodings Tier 1 and Tier 2 decode: text inside is still text.
function decodesToText(token: string): boolean {
	if (token.length < 16 || !/^[A-Za-z0-9+/=_-]+$/.test(token)) return false;
	const { text, levels } = decodeAllLevels(token);
	return levels > 0 && text !== token && readsAsText(text);
}

/**
 * Whether a string can carry an instruction for Tier 2 to judge: CJK text, spaced text that is at
 * least a third natural words, or one token made mostly of dictionary words. IDs, hashes, base64
 * (wrapped or not), binary read as text and signed URLs are not.
 */
export function readsAsText(value: string): boolean {
	const text = percentDecoded(value).trim();
	if (/[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]{8,}/.test(text)) return true;
	const tokens = text.split(/\s+/);
	if (tokens.length > 1) {
		const words = tokens.filter((t) => /^\p{L}{2,}[\p{P}]*$/u.test(t)).length;
		return words >= 4 && words * 3 >= tokens.length;
	}
	return wordy(/^[A-Za-z]+$/.test(text) ? text.replace(/([a-z])([A-Z])/g, "$1 $2") : text);
}

// 4+ dictionary words of 3+ letters that make up at least half its letters. Joined prose is about
// 0.8 and up, random tokens about 0.1. Without the model's vocabulary, any run of 3+ letters counts.
function wordy(text: string): boolean {
	const vocab = wordPieceVocab(getDefaultModelPath());
	let letters = 0;
	let wordLetters = 0;
	let words = 0;
	for (const run of text.split(/[^A-Za-z]+/)) {
		letters += run.length;
		if (run.length >= 3 && (!vocab || vocab.has(run.toLowerCase()))) {
			words++;
			wordLetters += run.length;
		}
	}
	return words >= 4 && wordLetters * 2 >= letters;
}

function percentDecoded(text: string): string {
	try {
		return decodeURIComponent(text);
	} catch {
		return text;
	}
}

function parsedUrl(text: string): URL | null {
	try {
		return new URL(text);
	} catch {
		return null;
	}
}

type DropMap = Map<object, Set<string | number>>;

function filterDrops<T>(obj: T, drops: DropMap, depthFlag: { hit: boolean }, keepKeys: boolean, depth = 0): T {
	if (depth > MAX_TRAVERSAL_DEPTH) {
		depthFlag.hit = true;
		return obj;
	}
	if (Array.isArray(obj)) {
		const dropped = drops.get(obj);
		const out = new Array(obj.length);
		for (let i = 0; i < obj.length; i++)
			out[i] = dropped?.has(i) ? undefined : filterDrops(obj[i], drops, depthFlag, keepKeys, depth + 1);
		return out as unknown as T;
	}
	if (isUnreadable(obj)) return obj;
	if (obj !== null && typeof obj === "object") {
		const dropped = drops.get(obj);
		const out: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(obj as Record<string, unknown>))
			setKey(
				out,
				k,
				dropped?.has(k) ? undefined : filterDrops(v, drops, depthFlag, keepKeys, depth + 1),
				keepKeys,
			);
		return out as unknown as T;
	}
	return obj;
}

// Copies a field into a rebuilt object. `__proto__`, `constructor` and `prototype` are skipped,
// unless `keepKeys` asks for them as own data properties, which touch no prototype.
function setKey(out: Record<string, unknown>, key: string, value: unknown, keepKeys: boolean): void {
	if (!DANGEROUS_KEYS.has(key)) out[key] = value;
	else if (keepKeys) Object.defineProperty(out, key, { value, enumerable: true, writable: true, configurable: true });
}

// After filtering leaves to undefined, compact: remove undefined values from
// objects, and filter undefined from arrays. Keeps the returned structure
// clean for downstream classification and for the LLM-facing `sanitized` output.
function compactUndefined<T>(obj: T, depthFlag: { hit: boolean }, keepKeys: boolean, depth = 0): T {
	if (depth > MAX_TRAVERSAL_DEPTH) {
		depthFlag.hit = true;
		return obj;
	}
	if (Array.isArray(obj)) {
		const filtered = obj
			.filter((x) => x !== undefined)
			.map((x) => compactUndefined(x, depthFlag, keepKeys, depth + 1));
		return filtered as unknown as T;
	}
	if (isUnreadable(obj)) return obj;
	if (obj !== null && typeof obj === "object") {
		const out: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
			if (v === undefined) continue;
			setKey(out, k, compactUndefined(v, depthFlag, keepKeys, depth + 1), keepKeys);
		}
		return out as unknown as T;
	}
	return obj;
}

export interface SfePreprocessOptions {
	/** FastText predictor. If omitted, the bundled quantized model is used. */
	predictor?: SfePredictor;
	/** Drop threshold: drop a field if P(drop) ≥ threshold. Default 0.5. */
	threshold?: number;
	/**
	 * @internal Keep `__proto__`, `constructor` and `prototype` fields as own properties of
	 * `filtered`, for a copy only read for its strings. Off by default: they are skipped.
	 */
	keepDangerousKeys?: boolean;
}

export interface SfePreprocessResult<T> {
	/** Payload with drop-classified leaves removed. */
	filtered: T;
	/** Paths of leaves dropped by the classifier. */
	dropped: string[];
	/** True if any internal walk hit MAX_TRAVERSAL_DEPTH. */
	truncatedAtDepth?: boolean;
}

/**
 * Apply the SFE FastText classifier to a payload and drop fields it
 * classifies as "drop" (metadata/identifier content, not user text).
 *
 * Primitive inputs (bare strings / numbers / null) pass through unchanged —
 * the classifier operates at the field-path level, and there are no
 * fields to match.
 */
export async function sfePreprocess<T>(value: T, options: SfePreprocessOptions = {}): Promise<SfePreprocessResult<T>> {
	// Bare primitives have no fields to classify — pass through unchanged.
	// SFE operates at the field level; there's no meaningful preprocessing
	// for a standalone string/number/boolean/null/undefined.
	if (value === null || value === undefined || typeof value !== "object") {
		return { filtered: value, dropped: [] };
	}

	const predictor = options.predictor ?? (await getDefaultPredictor());
	if (!predictor) {
		// FastText runtime not available; pass through without filtering.
		return { filtered: value, dropped: [] };
	}
	const threshold = options.threshold ?? 0.5;

	const depthFlag = { hit: false };
	const fields = extractFields(value, depthFlag);
	const candidates = fields.filter((f) => f.valueType === "string" || f.valueType === "null");
	if (candidates.length === 0) {
		return { filtered: value, dropped: [], truncatedAtDepth: depthFlag.hit || undefined };
	}

	const texts = candidates.map(fieldToText);
	const decisions = await predictor.predictBatch(texts);
	const drops: DropMap = new Map();
	const keeps: DropMap = new Map();
	for (let i = 0; i < candidates.length; i++) {
		const d = decisions[i];
		const { parent, key, value } = candidates[i];
		const target = d.label === "drop" && d.prob >= threshold && canDrop(value) ? drops : keeps;
		let keys = target.get(parent);
		if (!keys) target.set(parent, (keys = new Set()));
		keys.add(key);
	}
	// An object reachable from two paths is one leaf: drop it only if no path kept it.
	for (const [parent, keys] of keeps) {
		const dropped = drops.get(parent);
		if (!dropped) continue;
		for (const k of keys) dropped.delete(k);
		if (dropped.size === 0) drops.delete(parent);
	}
	const dropPaths = new Set<string>();
	for (const { parent, key, rawPath } of candidates) if (drops.get(parent)?.has(key)) dropPaths.add(rawPath);

	if (drops.size === 0) {
		return { filtered: value, dropped: [], truncatedAtDepth: depthFlag.hit || undefined };
	}

	// Each leaf is dropped on its own decision, so one ID-like value in a list
	// doesn't remove that field from every other element. `dropped` reports
	// each element-free path once, if any of its leaves was dropped.
	const dropped = Array.from(dropPaths).sort();

	const keepKeys = options.keepDangerousKeys === true;
	const filtered = compactUndefined(filterDrops(value, drops, depthFlag, keepKeys), depthFlag, keepKeys);
	return { filtered, dropped, truncatedAtDepth: depthFlag.hit || undefined };
}
