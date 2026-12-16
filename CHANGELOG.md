# Changelog

## [0.9.9](https://github.com/StackOneHQ/defender/compare/defender-v0.9.8...defender-v0.9.9) (2026-12-16)


### Bug Fixes

* **ENG-5098:** count SFE-dropped fields as judged when reporting flaggedAt ([#170](https://github.com/StackOneHQ/defender/issues/170)) ([a489801](https://github.com/StackOneHQ/defender/commit/a489801a114b4a9630c060c4914ee69ee731fbcf))

## [0.9.8](https://github.com/StackOneHQ/defender/compare/defender-v0.9.7...defender-v0.9.8) (2026-12-15)


### Bug Fixes

* **ENG-5098:** report flaggedAt null when Tier 2 has nothing to score ([#166](https://github.com/StackOneHQ/defender/issues/166)) ([861aeaa](https://github.com/StackOneHQ/defender/commit/861aeaacde9168deca2a3b724c53534d7b8efe62))

## [0.9.7](https://github.com/StackOneHQ/defender/compare/defender-v0.9.6...defender-v0.9.7) (2026-12-11)


### Features

* **ENG-3265:** report the most lenient protection level that flags a result ([#163](https://github.com/StackOneHQ/defender/issues/163)) ([030bdd3](https://github.com/StackOneHQ/defender/commit/030bdd3f6356257c0a9025009b773e7dd9c8d489))

## [0.9.6](https://github.com/StackOneHQ/defender/compare/defender-v0.9.5...defender-v0.9.6) (2026-11-18)


### Features

* **ENG-3692:** let cascade's Tier 3 review the whole result ([#150](https://github.com/StackOneHQ/defender/issues/150)) ([fd4be30](https://github.com/StackOneHQ/defender/commit/fd4be301e6ac06ed7f7ae5a608a65c80a7f9117b))
* **ENG-4207:** block on Tier 1 only when Tier 2 agrees ([#155](https://github.com/StackOneHQ/defender/issues/155)) ([de4af52](https://github.com/StackOneHQ/defender/commit/de4af5258b3818fc2d8ad1b074de74065768f485))
* **ENG-4342:** decode UTF-8 encoded values in every field, for every tier ([#160](https://github.com/StackOneHQ/defender/issues/160)) ([c9931e9](https://github.com/StackOneHQ/defender/commit/c9931e942f0cabc6ac1550e2a6e25dd349dfda94))
* **ENG-4364:** opt-in tier3.dropShapeOnlyFields for whole-result reviews ([#157](https://github.com/StackOneHQ/defender/issues/157)) ([fe80823](https://github.com/StackOneHQ/defender/commit/fe80823aa5bd9123dc912f80ea626311fcc46b61))


### Bug Fixes

* **ENG-3692:** skip decide when a cascade whole-result review had nothing to review ([#154](https://github.com/StackOneHQ/defender/issues/154)) ([e644e83](https://github.com/StackOneHQ/defender/commit/e644e83b5a53da1a547143019839d8551d2501d9))
* **ENG-4207:** check occurrences only Tier 1's normalised copy holds ([#156](https://github.com/StackOneHQ/defender/issues/156)) ([da9c05f](https://github.com/StackOneHQ/defender/commit/da9c05fecce112740df7534dbe1cc81492cf4f42))

## [0.9.5](https://github.com/StackOneHQ/defender/compare/defender-v0.9.4...defender-v0.9.5) (2026-11-13)


### Features

* **ENG-3595:** let callers pin ONNX Runtime threads for Tier 2 ([#147](https://github.com/StackOneHQ/defender/issues/147)) ([a714c44](https://github.com/StackOneHQ/defender/commit/a714c444214a661b513fcb8d0b1e0dd78595f92b))
* **ENG-3690:** pass the tool's connector and call arguments to Tier 3 providers ([#146](https://github.com/StackOneHQ/defender/issues/146)) ([609aa59](https://github.com/StackOneHQ/defender/commit/609aa591198b3dc0df285f4ed4378da4aeeb182d))


### Bug Fixes

* **deps:** pin @huggingface/transformers back to 3.8.1 ([#141](https://github.com/StackOneHQ/defender/issues/141)) ([5501569](https://github.com/StackOneHQ/defender/commit/550156993358df463f14d6ae85a2e3f64baf2b6c))
* **ENG-3677:** score the payload when SFE keeps no scorable text ([#137](https://github.com/StackOneHQ/defender/issues/137)) ([11f48d6](https://github.com/StackOneHQ/defender/commit/11f48d6599088c26475e77f991b3018315348234))
* **ENG-3677:** score word-joined tokens in the SFE fallback ([#140](https://github.com/StackOneHQ/defender/issues/140)) ([addc93b](https://github.com/StackOneHQ/defender/commit/addc93bbf93e58c07d5384662059a022961cb8f7))
* **ENG-3867:** classify SFE fields by path, not value ([#145](https://github.com/StackOneHQ/defender/issues/145)) ([0e0bc0a](https://github.com/StackOneHQ/defender/commit/0e0bc0a57d186944e740f5f6e2032ac406e92a7d))
* **ENG-3868:** stop Tier 2 cleanup from mangling IDs, emails and URLs ([#143](https://github.com/StackOneHQ/defender/issues/143)) ([088fe8b](https://github.com/StackOneHQ/defender/commit/088fe8b052a8ba63bc72b068b691954bac6f1556))
* **ENG-3868:** undo obfuscation before Tier 1 and Tier 2 scan text ([#142](https://github.com/StackOneHQ/defender/issues/142)) ([621108e](https://github.com/StackOneHQ/defender/commit/621108ee7d55ac6d80c82f795eeb41f96ea7da04))
* **ENG-4070:** report unreadable payloads as unscanned, not high risk ([#139](https://github.com/StackOneHQ/defender/issues/139)) ([1be6a62](https://github.com/StackOneHQ/defender/commit/1be6a62e2870328c76935cef809970b713d28d11))


### Miscellaneous Chores

* **main:** release 0.9.5 ([#148](https://github.com/StackOneHQ/defender/issues/148)) ([1df36fc](https://github.com/StackOneHQ/defender/commit/1df36fc98347bc269a1dafb067856ae1bc4e95e5))

## [0.9.4](https://github.com/StackOneHQ/defender/compare/defender-v0.9.3...defender-v0.9.4) (2026-10-21)


### Bug Fixes

* **ENG-3542:** drop SFE fields per element in list responses ([#118](https://github.com/StackOneHQ/defender/issues/118)) ([fd5be21](https://github.com/StackOneHQ/defender/commit/fd5be21fa34114a769f317ae3d5e674fc5a82cc5))

## [0.9.3](https://github.com/StackOneHQ/defender/compare/defender-v0.9.2...defender-v0.9.3) (2026-10-20)


### Bug Fixes

* **ENG-3282:** swap the Tier-2 model and recalibrate its threshold ([#115](https://github.com/StackOneHQ/defender/issues/115)) ([2769666](https://github.com/StackOneHQ/defender/commit/2769666beded19bc5b8213b9d237c6d4965d7187))
* **ENG-3500:** Tier-3 hardening found while porting to Python ([#112](https://github.com/StackOneHQ/defender/issues/112)) ([f73f336](https://github.com/StackOneHQ/defender/commit/f73f336e84f21267973e10562e42a51d83f7d2e2))

## [0.9.2](https://github.com/StackOneHQ/defender/compare/defender-v0.9.1...defender-v0.9.2) (2026-10-19)


### Bug Fixes

* **ENG-1249:** close Tier-3 gaps found by the conformance review, harden fixtures ([#110](https://github.com/StackOneHQ/defender/issues/110)) ([e4b4e4a](https://github.com/StackOneHQ/defender/commit/e4b4e4afa9ee67f1d52d1307855bc1a971c785a2))

## [0.9.1](https://github.com/StackOneHQ/defender/compare/defender-v0.9.0...defender-v0.9.1) (2026-10-19)


### Features

* **ENG-3495:** bring-your-own-LLM Tier 3 with policy options and examples ([#106](https://github.com/StackOneHQ/defender/issues/106)) ([1057078](https://github.com/StackOneHQ/defender/commit/1057078d35e5369a32fa49e3f66ecdf2697b2e6b))


### Performance Improvements

* **deps-dev:** use native TypeScript for checks and declaration builds ([#102](https://github.com/StackOneHQ/defender/issues/102)) ([d6846e8](https://github.com/StackOneHQ/defender/commit/d6846e80a76e626fcc31531ea8e75daeeeebc217))


### Miscellaneous Chores

* **main:** release 0.9.1 ([#107](https://github.com/StackOneHQ/defender/issues/107)) ([80cecb0](https://github.com/StackOneHQ/defender/commit/80cecb072026e21fed53b0a41cee7d40a31fda07))

## [0.9.0](https://github.com/StackOneHQ/defender/compare/defender-v0.8.3...defender-v0.9.0) (2026-10-09)


### Features

* **ENG-1339:** chunk oversized Tier-3 input instead of truncating ([#96](https://github.com/StackOneHQ/defender/issues/96)) ([7128877](https://github.com/StackOneHQ/defender/commit/71288778ee14bb0d72f825b14c47ae9998afd92c))
* **ENG-2530:** decouple Tier-3 resource bound from the review cap (Phase 1) ([#98](https://github.com/StackOneHQ/defender/issues/98)) ([ff83e70](https://github.com/StackOneHQ/defender/commit/ff83e70981099f9261520e0e9bc6cb85bb9789da))

## [0.8.3](https://github.com/StackOneHQ/defender/compare/defender-v0.8.2...defender-v0.8.3) (2026-09-23)


### Bug Fixes

* **ENG-2455:** record-oriented Tier-3 reviewer input (fix tier3_only FPs) ([#94](https://github.com/StackOneHQ/defender/issues/94)) ([851d8db](https://github.com/StackOneHQ/defender/commit/851d8db4aad2798385c90b7d204ca6de32cf1119))

## [0.8.2](https://github.com/StackOneHQ/defender/compare/defender-v0.8.1...defender-v0.8.2) (2026-08-19)


### Bug Fixes

* **deps:** trigger build ([#91](https://github.com/StackOneHQ/defender/issues/91)) ([e244797](https://github.com/StackOneHQ/defender/commit/e244797c35033bce4496a55657f9316fc89fb065))

## [0.8.1](https://github.com/StackOneHQ/defender/compare/defender-v0.8.0...defender-v0.8.1) (2026-08-19)


### Bug Fixes

* trigger build ([#89](https://github.com/StackOneHQ/defender/issues/89)) ([0dc8726](https://github.com/StackOneHQ/defender/commit/0dc8726ab5a7c48273f51b327a0ea83b7ec3c3eb))

## [0.8.0](https://github.com/StackOneHQ/defender/compare/defender-v0.7.4...defender-v0.8.0) (2026-08-19)


### Features

* **ENG-1084:** detect-and-gate + review hardening (v0.8.0) ([#85](https://github.com/StackOneHQ/defender/issues/85)) ([45d7233](https://github.com/StackOneHQ/defender/commit/45d72330113b03869ee2b489310eb082d3f2bf98))

## [0.7.4](https://github.com/StackOneHQ/defender/compare/defender-v0.7.3...defender-v0.7.4) (2026-08-11)


### Bug Fixes

* **ENG-1536:** length-bucket Tier 2 batches to cut padding cost ([#82](https://github.com/StackOneHQ/defender/issues/82)) ([bba3dcb](https://github.com/StackOneHQ/defender/commit/bba3dcb5d8c4af9c7470a45b71d08c65525106d2))

## [0.7.3](https://github.com/StackOneHQ/defender/compare/defender-v0.7.2...defender-v0.7.3) (2026-07-22)


### Bug Fixes

* **ENG-1279:** let Tier 3 decide on score, not the model's word ([#74](https://github.com/StackOneHQ/defender/issues/74)) ([01aba74](https://github.com/StackOneHQ/defender/commit/01aba7450b3fdd4bdae0071fd46b6909c7a7c6fe))

## [0.7.2](https://github.com/StackOneHQ/defender/compare/defender-v0.7.1...defender-v0.7.2) (2026-06-30)


### Bug Fixes

* **tier3:** add optional usage field to Tier3Verdict ([#71](https://github.com/StackOneHQ/defender/issues/71)) ([c40bd0a](https://github.com/StackOneHQ/defender/commit/c40bd0aeb417ac3712bd03848a9778508114b285))

## [0.7.1](https://github.com/StackOneHQ/defender/compare/defender-v0.7.0...defender-v0.7.1) (2026-06-11)


### Bug Fixes

* **ENG-769:** add Tier 3 provider interface + cascade orchestration ([#67](https://github.com/StackOneHQ/defender/issues/67)) ([d44ce66](https://github.com/StackOneHQ/defender/commit/d44ce66a897966006ea00daaa4271eba1c98d0d6))

## [0.7.0](https://github.com/StackOneHQ/defender/compare/defender-v0.6.3...defender-v0.7.0) (2026-05-14)


### Features

* **ENG-335:** multi-head ONNX + temperature scaling + API contract fixes (v0.7) ([#63](https://github.com/StackOneHQ/defender/issues/63)) ([616cc10](https://github.com/StackOneHQ/defender/commit/616cc102c8c1c633e96bfa85aa1ee5ec7727f77a))


### Bug Fixes

* **ENG-129:** add obfuscation normalisation chain to Tier 1 detection ([#39](https://github.com/StackOneHQ/defender/issues/39)) ([2544d3f](https://github.com/StackOneHQ/defender/commit/2544d3f49f07c86f2e8b2dd0b432c124264bf265))

## [0.6.3](https://github.com/StackOneHQ/defender/compare/defender-v0.6.2...defender-v0.6.3) (2026-04-23)


### Bug Fixes

* **ENG-12707, ENG-12708:** make boundary annotation opt-in (annotateBoundary flag) ([#57](https://github.com/StackOneHQ/defender/issues/57)) ([bf10849](https://github.com/StackOneHQ/defender/commit/bf10849dcc6226c6d29b1c043a0cc9069a152d24))

## [0.6.2](https://github.com/StackOneHQ/defender/compare/defender-v0.6.1...defender-v0.6.2) (2026-04-21)


### Bug Fixes

* **ENG-12702:** strip boundary markers from input before classification ([#55](https://github.com/StackOneHQ/defender/issues/55)) ([0fdd9d4](https://github.com/StackOneHQ/defender/commit/0fdd9d447d932735e4821890e7b0499ca979af22))

## [0.6.1](https://github.com/StackOneHQ/defender/compare/defender-v0.6.0...defender-v0.6.1) (2026-04-21)


### Features

* ** ENG-12684:** v4 ONNX model + cumulative risk fixes + opt-in SFE preprocessor (includes ENG-12671) ([#52](https://github.com/StackOneHQ/defender/issues/52)) ([6fb1ff9](https://github.com/StackOneHQ/defender/commit/6fb1ff91fdc0fbbce33bf3b8987321e0945db861))


### Miscellaneous Chores

* release 0.6.1 ([#54](https://github.com/StackOneHQ/defender/issues/54)) ([3611f4b](https://github.com/StackOneHQ/defender/commit/3611f4b039297ebfe3782cb1320b924b80cdb2b9))

## [0.6.0](https://github.com/StackOneHQ/defender/compare/defender-v0.5.8...defender-v0.6.0) (2026-04-16)


### Features

* **ENG-12658:** sentence density adjustment to reduce email notification FPs ([#50](https://github.com/StackOneHQ/defender/issues/50)) ([b4a272d](https://github.com/StackOneHQ/defender/commit/b4a272d69d949ec7c1c0cc4f010703ad81b283c5))


### Bug Fixes

* **ENG-12643:** prevent prototype pollution during object traversal ([#47](https://github.com/StackOneHQ/defender/issues/47)) ([97f85b7](https://github.com/StackOneHQ/defender/commit/97f85b7512fe33415123aa1f7761ccca8cb39fa4))

## [0.5.8](https://github.com/StackOneHQ/defender/compare/defender-v0.5.7...defender-v0.5.8) (2026-04-08)


### Bug Fixes

* **ENG-12604:** chunk batch classification to bound ONNX memory usage ([#44](https://github.com/StackOneHQ/defender/issues/44)) ([46e6548](https://github.com/StackOneHQ/defender/commit/46e65483d87d1a26d503c345b3fdcc55dc800cc0))

## [0.5.7](https://github.com/StackOneHQ/defender/compare/defender-v0.5.6...defender-v0.5.7) (2026-04-08)


### Bug Fixes

* **ENG-12594:** remove per-tool sanitization rules ([#42](https://github.com/StackOneHQ/defender/issues/42)) ([eb4664b](https://github.com/StackOneHQ/defender/commit/eb4664bf73df26961ac5a9ab524a688be775ca6b))

## [0.5.6](https://github.com/StackOneHQ/defender/compare/defender-v0.5.5...defender-v0.5.6) (2026-04-01)


### Bug Fixes

* **ENG-12540:** prevent unhandled rejection cascade on ONNX load failure ([#37](https://github.com/StackOneHQ/defender/issues/37)) ([52c99e3](https://github.com/StackOneHQ/defender/commit/52c99e329b22af2e96106fb1e1f9950e66855c43))

## [0.5.5](https://github.com/StackOneHQ/defender/compare/defender-v0.5.4...defender-v0.5.5) (2026-03-31)


### Bug Fixes

* **ENG-12518:** fix field filter and batch sentence classification ([#35](https://github.com/StackOneHQ/defender/issues/35)) ([878b542](https://github.com/StackOneHQ/defender/commit/878b542261feab7d32b1a24db73a55521bf1930d))

## [0.5.4](https://github.com/StackOneHQ/defender/compare/defender-v0.5.3...defender-v0.5.4) (2026-03-30)


### Bug Fixes

* **ENG-12506:** cache ONNX session at module level to eliminate per-request ([#33](https://github.com/StackOneHQ/defender/issues/33)) ([bd1c580](https://github.com/StackOneHQ/defender/commit/bd1c5806ac4a55703d081d984ec4566efd4d2a3d))

## [0.5.3](https://github.com/StackOneHQ/defender/compare/defender-v0.5.2...defender-v0.5.3) (2026-03-27)


### Bug Fixes

* **ENG-12470:** update inline docs to match implementation, scope Tier 2 to Tier 1 risky fields by default    ([#30](https://github.com/StackOneHQ/defender/issues/30)) ([c103072](https://github.com/StackOneHQ/defender/commit/c10307242ac214e27cb207a876c729ddea5d4e5f))

## [0.5.2](https://github.com/StackOneHQ/defender/compare/defender-v0.5.1...defender-v0.5.2) (2026-03-26)


### Bug Fixes

* use absolute URLs for README images to fix npm display ([#28](https://github.com/StackOneHQ/defender/issues/28)) ([beeb2ef](https://github.com/StackOneHQ/defender/commit/beeb2ef1e2c1dd0806045846f66a586d2576c804))

## [0.5.1](https://github.com/StackOneHQ/defender/compare/defender-v0.5.0...defender-v0.5.1) (2026-03-25)


### Bug Fixes

* **ENG-12448:** upgrade ML classifier to jbv2 (AgentShield 73.7 → 79.8) ([#25](https://github.com/StackOneHQ/defender/issues/25)) ([3061239](https://github.com/StackOneHQ/defender/commit/30612391690390112fe5da5eb065c7205da43378))

## [0.5.0](https://github.com/StackOneHQ/defender/compare/defender-v0.4.5...defender-v0.5.0) (2026-03-23)


### Features

* **ENG-12396:** upgrade ML classifier to jbv5 (AgentShield 73.7 → 81.1) ([#22](https://github.com/StackOneHQ/defender/issues/22)) ([51f50ce](https://github.com/StackOneHQ/defender/commit/51f50ce8af1859468ffb400bac3212a074cfaa6a))
* **ENG-12397:** remove legacy MLP inference mode ([#23](https://github.com/StackOneHQ/defender/issues/23)) ([556dc38](https://github.com/StackOneHQ/defender/commit/556dc38af0148c5bac0580d6b63c11db7387b5d5))

## [0.4.5](https://github.com/StackOneHQ/defender/compare/defender-v0.4.4...defender-v0.4.5) (2026-03-12)


### Bug Fixes

* downgrade nanoid to 3.3.11 to fix CJS compatibility ([#19](https://github.com/StackOneHQ/defender/issues/19)) ([06c1713](https://github.com/StackOneHQ/defender/commit/06c17136c454e5fbb03258183e5a2568417cacc5))

## [0.4.4](https://github.com/StackOneHQ/defender/compare/defender-v0.4.3...defender-v0.4.4) (2026-03-11)


### Bug Fixes

* **ENG-12332:** export ToolSanitizationRule and add tier2Fields option ([#16](https://github.com/StackOneHQ/defender/issues/16)) ([90bfa68](https://github.com/StackOneHQ/defender/commit/90bfa68a4b7ec99285ecb4889a4ef9caafea9561))

## [0.4.3](https://github.com/StackOneHQ/defender/compare/defender-v0.4.2...defender-v0.4.3) (2026-03-09)


### Bug Fixes

* **ENG-12109:** sync toolRules passthrough fix and test updates from connect ([#13](https://github.com/StackOneHQ/defender/issues/13)) ([f1eb775](https://github.com/StackOneHQ/defender/commit/f1eb77595cf67c8f6ff8c8f768eeb30a1a5e6057))

## [0.4.2](https://github.com/StackOneHQ/defender/compare/defender-v0.4.1...defender-v0.4.2) (2026-03-03)


### Bug Fixes

* **DEF-1:** document useDefaultToolRules and add ATS/CRM tool rules ([53764e6](https://github.com/StackOneHQ/defender/commit/53764e625332b4de02d28875641c478dd487fb68))
* **ENG-12236:** document useDefaultToolRules and add ATS/CRM tool rules ([a563ad3](https://github.com/StackOneHQ/defender/commit/a563ad3fa5875552417310f85b09a77d3151c42f))

## [0.4.1](https://github.com/StackOneHQ/defender/compare/defender-v0.4.0...defender-v0.4.1) (2026-03-03)


### Bug Fixes

* **DEF-1:** fix tsconfig extending missing monorepo base and add biome linter config ([44993ba](https://github.com/StackOneHQ/defender/commit/44993ba2b3d6dcbf30e5f0d8e3e7f582ea67aa4f))
* **DEF-1:** fix tsconfig extending missing monorepo base and add biome linter config ([2469987](https://github.com/StackOneHQ/defender/commit/2469987c0adaa2c653aebb08229463d8e5fc15f3))

## [0.4.0](https://github.com/StackOneHQ/defender/compare/defender-v0.3.1...defender-v0.4.0) (2026-03-03)


### Features

* add biome configuration file and fix code formatting ([219526f](https://github.com/StackOneHQ/defender/commit/219526f13f2a24ac6034550a50c4f497447b56b6))
* initial release of @stackone/injection-guard v0.1.0 ([039db9e](https://github.com/StackOneHQ/defender/commit/039db9eecf8a9125e0efbcfd40af45b12f922ec1))
* v0.2.0 — ONNX-based Tier 2 classifier, API improvements ([bbb204d](https://github.com/StackOneHQ/defender/commit/bbb204d562c5d385149e627baea4f5ae888718cf))

## [0.3.1](https://github.com/StackOneHQ/connect/compare/defender-v0.3.0...defender-v0.3.1) (2026-02-19)


### Bug Fixes

* **ENG-12119:** release v0.3.1 - add SSPL-1.0 LICENSE and update docs ([#767](https://github.com/StackOneHQ/connect/issues/767)) ([d250563](https://github.com/StackOneHQ/connect/commit/d250563fff5ab013bbd5dad1388511d733cd728c))

## [0.3.0](https://github.com/StackOneHQ/connect/compare/defender-v0.2.0...defender-v0.3.0) (2026-02-19)


### Features

* **ENG-12119:** add @stackone/defender package   ([#747](https://github.com/StackOneHQ/connect/issues/747)) ([55f4ffb](https://github.com/StackOneHQ/connect/commit/55f4ffbda979946a0270309b6ccea75228d70bf3))


### Bug Fixes

* **ENG-11940:** update core dependency ([#702](https://github.com/StackOneHQ/connect/issues/702)) ([abbc31c](https://github.com/StackOneHQ/connect/commit/abbc31c29c3c4cb9c1daf9c8c3cd5807df2d189e))

## 0.2.0

### Added

- **ONNX-based Tier 2 classifier.** Fine-tuned MiniLM-L6-v2 model exported to ONNX with int8 quantization (~22MB), bundled in the package. Now the default Tier 2 mode (`mode: 'onnx'`). Significantly more accurate than the previous MLP approach — 2-bench avg F1 0.876 vs 0.70.
- **`defendToolResults()` batch method.** Defends multiple tool results concurrently via `Promise.all`.
- **`fieldsSanitized` and `patternsByField` in `DefenseResult`.** Provides per-field observability into which fields triggered sanitization and which patterns were found in each.
- **Tier 2 lazy loading.** ONNX model auto-loads on first `defendToolResult()` call if `warmupTier2()` wasn't called explicitly. `warmupTier2()` is still recommended to avoid first-call latency.

### Changed

- **`defendToolResult()` is now the primary API.** Single method that runs Tier 1 pattern detection + Tier 2 ML classification and returns a unified `DefenseResult`.
- **Default Tier 2 mode switched from `'mlp'` to `'onnx'`.** Existing MLP mode is still available via `tier2Config: { mode: 'mlp' }`.
- **Public API surface reduced from ~116 to 8 exports.** Cleaner API: `PromptDefense`, `createPromptDefense`, `PromptDefenseOptions`, `DefenseResult`, `RiskLevel`, `Tier1Result`, `MLP_WEIGHTS`.
- **`onnxruntime-node` added as optional peer dependency** (alongside existing `@huggingface/transformers`).

### Removed

- 7 redundant public methods and 2 standalone functions consolidated into `defendToolResult()`.
- ~108 internal type/constant exports removed from the public API surface.

## 0.1.0

Initial release with Tier 1 pattern detection and Tier 2 MLP classifier.
