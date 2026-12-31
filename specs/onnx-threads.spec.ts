import { resolve } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";

type Feeds = { input_ids: { dims: number[]; data: BigInt64Array } };
// Each row's main logit comes from its first word, so a score on the wrong row shows.
const run = vi.fn(async ({ input_ids: { dims, data } }: Feeds) => ({
	logits: {
		dims: [dims[0], 2],
		data: Float32Array.from({ length: dims[0] * 2 }, (_, i) => Number(data[(i >> 1) * dims[1] + 1]) / 10000),
	},
}));
const create = vi.fn(async () => ({ run }));
class Tensor {
	constructor(
		public type: string,
		public data: BigInt64Array,
		public dims: number[],
	) {}
}
vi.mock("onnxruntime-node", () => ({ InferenceSession: { create }, Tensor }));

const { OnnxClassifier } = await import("../src/classifiers/onnx-classifier");
const { createTier2Classifier } = await import("../src/classifiers/tier2-classifier");
const modelPath = resolve(__dirname, "../src/classifiers/models/minilm-multihead-v5");

describe("#OnnxClassifier onnxThreads session options", () => {
	beforeEach(() => {
		create.mockClear();
		run.mockClear();
	});

	it("passes the thread count to ONNX Runtime and keeps one session per count", async () => {
		await new OnnxClassifier(modelPath, undefined, undefined, 2).loadModel();
		await new OnnxClassifier(modelPath, undefined, undefined, 2).loadModel();
		await new OnnxClassifier(modelPath).loadModel();
		expect(create.mock.calls.map((c) => (c as unknown[])[1])).toEqual([
			{ intraOpNumThreads: 2, interOpNumThreads: 1 },
			undefined,
		]);
	});

	it("batches and pads strings by default, and runs them one at a time and unpadded with batching off", async () => {
		const runs = async (config: { onnxThreads?: number; batching?: boolean }) => {
			run.mockClear();
			const classifier = createTier2Classifier(config);
			const texts = ["The cat sat.", "ok", "Some dogs ran.", "A cat sat on the mat."];
			const scores = await classifier.classifyChunksBatch(texts);
			const dims = run.mock.calls.map(([feeds]) => feeds.input_ids.dims);
			const alone: number[] = [];
			for (const text of texts) alone.push(...(await classifier.classifyChunksBatch([text])));
			expect(new Set(alone).size).toBe(texts.length);
			expect(scores).toEqual(alone);
			return dims;
		};
		// Token counts include [CLS] and [SEP].
		expect(await runs({ onnxThreads: 1, batching: false })).toEqual([
			[1, 6],
			[1, 6],
			[1, 3],
			[1, 9],
		]);
		expect(await runs({ onnxThreads: 1 })).toEqual([[4, 32]]);
		expect(await runs({})).toEqual([[4, 32]]);
		expect(await runs({ batching: null as unknown as boolean })).toEqual([[4, 32]]);
	});

	it("names a string value in the error", () => {
		expect(() => new OnnxClassifier(modelPath, undefined, undefined, "1" as unknown as number)).toThrow('got "1"');
	});
});
