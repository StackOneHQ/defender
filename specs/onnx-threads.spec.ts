import { resolve } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";

type Feeds = { input_ids: { dims: number[] } };
const run = vi.fn(async ({ input_ids: { dims } }: Feeds) => ({
	logits: { dims: [dims[0], 2], data: new Float32Array(dims[0] * 2) },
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

	it("runs strings one at a time and unpadded on one thread, batched and padded otherwise", async () => {
		const runs = async (threads?: number) => {
			run.mockClear();
			const classifier = new OnnxClassifier(modelPath, undefined, undefined, threads);
			const scores = await classifier.classifyBatch(["The cat sat.", "ok", "The cat sat on the mat."]);
			expect(scores).toEqual([0.5, 0.5, 0.5]);
			return run.mock.calls.map(([feeds]) => feeds.input_ids.dims);
		};
		// Token counts include [CLS] and [SEP].
		expect(await runs(1)).toEqual([
			[1, 6],
			[1, 3],
			[1, 9],
		]);
		expect(await runs(2)).toEqual([[3, 32]]);
		expect(await runs()).toEqual([[3, 32]]);
	});

	it("names a string value in the error", () => {
		expect(() => new OnnxClassifier(modelPath, undefined, undefined, "1" as unknown as number)).toThrow('got "1"');
	});
});
