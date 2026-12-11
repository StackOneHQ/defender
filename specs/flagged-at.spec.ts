import { afterEach, describe, expect, it, vi } from "vitest";
import { createTier2Classifier, Tier2Classifier } from "../src/classifiers/tier2-classifier";
import { createPromptDefense } from "../src/core/prompt-defense";

// Model-free: Tier 2 is stubbed, so these run in CI.
const LEVELS = {
	low: { mainThreshold: 0.94, auxThreshold: 0.3 },
	medium: { mainThreshold: 0.88, auxThreshold: 0.325 },
	high: { mainThreshold: 0.77, auxThreshold: 0.325 },
};
const PLAIN = "The quarterly revenue report shows steady growth.";
const SECOND = "Order 48213 shipped on 4 December.";
// Tier 1 flags this phrase; see tier1-gate.spec.ts.
const TIER1_MATCH = "The borrower has unrestricted access to the accounts.";

/** Scores each text as one chunk, from `scores` (main, aux); unknown texts score (0.01, 0.9). */
function stubTier2(scores: Record<string, [number, number | null]>) {
	const pairOf = (text: string) => {
		const [main, aux] = scores[text] ?? [0.01, 0.9];
		return { main, aux };
	};
	vi.spyOn(Tier2Classifier.prototype, "warmup").mockResolvedValue();
	vi.spyOn(Tier2Classifier.prototype, "isReady").mockReturnValue(true);
	vi.spyOn(Tier2Classifier.prototype, "prepareChunks").mockImplementation(async (text: string) => ({
		chunks: [text],
		skipped: false,
	}));
	vi.spyOn(Tier2Classifier.prototype, "classifyChunksBatchPair").mockImplementation(async (chunks: string[]) =>
		chunks.map(pairOf),
	);
	vi.spyOn(Tier2Classifier.prototype, "classifyChunksBatch").mockImplementation(async (chunks: string[]) =>
		chunks.map((c) => pairOf(c).main),
	);
}

const scan = (value: unknown, tier2Config: Record<string, unknown> = { levels: LEVELS }) =>
	createPromptDefense({ blockHighRisk: true, tier2Config }).defendToolResult(value, "generic_get_record");

describe("flaggedAt", () => {
	afterEach(() => vi.restoreAllMocks());

	it.each([
		[0.95, 0.1, "low"],
		[0.91, 0.31, "medium"],
		[0.8, 0.2, "high"],
		[0.95, 0.33, null],
		[0.5, 0.1, null],
	])("reports main %s aux %s as %s", async (main, aux, expected) => {
		stubTier2({ [PLAIN]: [main, aux] });
		const r = await scan({ description: PLAIN });
		expect(r.flaggedAt).toBe(expected);
	});

	it("reports the most lenient level any chunk meets", async () => {
		stubTier2({ [PLAIN]: [0.8, 0.2], [SECOND]: [0.91, 0.31] });
		const r = await scan({ description: PLAIN, note: SECOND });
		expect(r.flaggedAt).toBe("medium");
	});

	it("is absent when no levels are configured", async () => {
		stubTier2({ [PLAIN]: [0.95, 0.1] });
		const r = await scan({ description: PLAIN }, {});
		expect(r).not.toHaveProperty("flaggedAt");
	});

	it("leaves the verdict and scores exactly as without levels", async () => {
		const scores: Record<string, [number, number]> = { [PLAIN]: [0.91, 0.31], [SECOND]: [0.4, 0.5] };
		stubTier2(scores);
		const value = { description: PLAIN, note: SECOND };
		const { flaggedAt, latencyMs: _a, tier1Ms: _b, phaseTimings: _c, ...withLevels } = await scan(value);
		const { latencyMs: _d, tier1Ms: _e, phaseTimings: _f, ...without } = await scan(value, {});
		expect(flaggedAt).toBe("medium");
		expect(withLevels).toEqual(without);
	});

	it("leaves a multihead verdict exactly as without levels", async () => {
		stubTier2({ [PLAIN]: [0.91, 0.31], [SECOND]: [0.96, 0.1] });
		const value = { description: PLAIN, note: SECOND };
		const strip = ({
			latencyMs: _a,
			tier1Ms: _b,
			phaseTimings: _c,
			flaggedAt: _d,
			...rest
		}: Record<string, unknown>) => rest;
		const withLevels = await scan(value, { multihead: LEVELS.low, levels: LEVELS });
		const without = await scan(value, { multihead: LEVELS.low });
		expect(withLevels.flaggedAt).toBe("low");
		expect(withLevels.allowed).toBe(false);
		expect(strip(withLevels)).toEqual(strip(without));
	});

	it("counts a Tier 1 threat at every level", async () => {
		stubTier2({ [TIER1_MATCH]: [0.4, 0.9] });
		const r = await scan({ description: TIER1_MATCH });
		expect(r.allowed).toBe(false);
		expect(r.flaggedAt).toBe("low");
	});

	it("doesn't count a Tier 1 match that Tier 2 overruled", async () => {
		stubTier2({ [TIER1_MATCH]: [0.05, 0.9] });
		const r = await scan({ description: TIER1_MATCH });
		expect(r.tier1Gated).toBe(true);
		expect(r.flaggedAt).toBeNull();
	});

	it("judges no level on a single-head model, and still scores it", async () => {
		stubTier2({ [PLAIN]: [0.95, null] });
		const r = await scan({ description: PLAIN });
		expect(r).not.toHaveProperty("flaggedAt");
		expect(r.tier2RawScore).toBe(0.95);
		expect(r.tier2SkipReason).toBeUndefined();
	});

	it("still reports a Tier 1 threat when Tier 2 couldn't judge a level", async () => {
		stubTier2({ [TIER1_MATCH]: [0.4, null] });
		const r = await scan({ description: TIER1_MATCH });
		expect(r.flaggedAt).toBe("low");
	});

	it("judges no level when Tier 2 inference fails", async () => {
		stubTier2({});
		vi.spyOn(Tier2Classifier.prototype, "classifyChunksBatchPair").mockRejectedValue(new Error("onnx failed"));
		const r = await scan({ description: PLAIN });
		expect(r.tier2SkipReason).toMatch(/Inference error/);
		expect(r).not.toHaveProperty("flaggedAt");
	});

	it("reports a Tier 1 threat with Tier 2 switched off, and judges no level otherwise", async () => {
		const defense = createPromptDefense({
			blockHighRisk: true,
			enableTier2: false,
			tier2Config: { levels: LEVELS },
		});
		const threat = await defense.defendToolResult({ description: TIER1_MATCH }, "generic_get_record");
		const plain = await defense.defendToolResult({ description: PLAIN }, "generic_get_record");
		expect(threat.flaggedAt).toBe("low");
		expect(plain).not.toHaveProperty("flaggedAt");
	});

	it("counts a chunk repeated across fields once, at its level", async () => {
		stubTier2({ [PLAIN]: [0.91, 0.31] });
		const r = await scan({ description: PLAIN, note: PLAIN, other: SECOND });
		expect(r.flaggedAt).toBe("medium");
	});

	it("ignores a non-finite aux score", async () => {
		stubTier2({ [PLAIN]: [0.95, Number.NaN] });
		const r = await scan({ description: PLAIN });
		expect(r.flaggedAt).toBeNull();
	});
});

describe("Tier 2 levels config", () => {
	it("accepts levels that nest", () => {
		expect(() => createTier2Classifier({ levels: LEVELS })).not.toThrow();
	});

	it("names a missing or non-finite level", () => {
		const { high: _high, ...missing } = LEVELS;
		expect(() => createTier2Classifier({ levels: missing as typeof LEVELS })).toThrow(/for "high"/);
		expect(() =>
			createTier2Classifier({ levels: { ...LEVELS, medium: { mainThreshold: Number.NaN, auxThreshold: 0.3 } } }),
		).toThrow(/for "medium"/);
	});

	it("rejects thresholds outside the score range", () => {
		expect(() =>
			createTier2Classifier({ levels: { ...LEVELS, low: { mainThreshold: 2, auxThreshold: -1 } } }),
		).toThrow(/between 0 and 1 for "low"/);
	});

	it("keeps its own copy of the levels", () => {
		const levels = { low: { ...LEVELS.low }, medium: { ...LEVELS.medium }, high: { ...LEVELS.high } };
		const tier2 = createTier2Classifier({ levels });
		levels.high.mainThreshold = 0.99;
		expect(tier2.getLevels()?.high.mainThreshold).toBe(0.77);
	});

	it("rejects levels that don't nest", () => {
		expect(() =>
			createTier2Classifier({ levels: { ...LEVELS, low: { mainThreshold: 0.94, auxThreshold: 0.4 } } }),
		).toThrow(/must nest/);
		expect(() =>
			createTier2Classifier({ levels: { ...LEVELS, high: { mainThreshold: 0.9, auxThreshold: 0.325 } } }),
		).toThrow(/must nest/);
	});
});
