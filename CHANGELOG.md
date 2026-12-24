# Changelog

## [0.5.0](https://github.com/felicabrera/tamiz/compare/v0.4.0...v0.5.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* **tamizgen:** widen the attacks and give validation its own

### Features

* **analyze:** correct the rule lists of an answer with the log ([4f44969](https://github.com/felicabrera/tamiz/commit/4f44969437c1d509aee45cf44ecf9b840c30b10a))
* **cli:** add tamiz model list and pull ([10bd729](https://github.com/felicabrera/tamiz/commit/10bd7299f88f357e7228948d0ee6b9a4ba777be3))
* **tamizgen:** widen the attacks and give validation its own ([113aa13](https://github.com/felicabrera/tamiz/commit/113aa13392b6125d69c03b166b5ff303313b478b))
* **tamiztrain:** measure the decisions of a checkpoint ([f6ef49d](https://github.com/felicabrera/tamiz/commit/f6ef49d08e2aa8081a821f435c87d975c0bb0a74))
* **tamiztrain:** train Qwen3.5 with a chunkwise linear attention ([b35f1ec](https://github.com/felicabrera/tamiz/commit/b35f1ecb86672d7d4fb088f87964998ae2db3388))


### Bug Fixes

* send model servers a schema their grammars can follow ([a9e11c0](https://github.com/felicabrera/tamiz/commit/a9e11c01ff8137044b50536e80c988aadaabb598))

## [0.4.0](https://github.com/felicabrera/tamiz/compare/v0.3.0...v0.4.0) (2026-12-23)


### Features

* **cli:** add tamiz analyze ([e6cc3ee](https://github.com/felicabrera/tamiz/commit/e6cc3ee8232eb5d6786799db6850879ff2b884cf))
* **replay:** load an exclusion document with --exclusion ([0f2eea9](https://github.com/felicabrera/tamiz/commit/0f2eea989cf1c98122ad8799f8ff73ffd288cc21))
* **schemas:** add the dataset example schema ([3a6f28c](https://github.com/felicabrera/tamiz/commit/3a6f28ccfc5e223df190d6c3484aec71d4851109))
* **schemas:** allow a gold exclusion per target in bench cases ([4a9602f](https://github.com/felicabrera/tamiz/commit/4a9602ff4f73cc869aef0c7402d4cb2c5cc1f537))
* **tamizgen:** generate labeled traffic for training and bench ([cad8bb6](https://github.com/felicabrera/tamiz/commit/cad8bb6e2abfbc15425585d10d095d3efe172567))
* **tamiztrain:** turn the dataset into fine-tuning data ([9b0c85d](https://github.com/felicabrera/tamiz/commit/9b0c85dac197eaf17b5d47f4932a5dd80300e28e))
* **validate:** probe JSON, multipart and XML bodies ([b6a2467](https://github.com/felicabrera/tamiz/commit/b6a246745f66f102ec9ba0562645fbf74a891fa5))


### Bug Fixes

* **analyze:** accept only literal scopes with known identifier patterns ([33d46c9](https://github.com/felicabrera/tamiz/commit/33d46c9440462547113d8dc86795d1fe103fc2c7))
* **analyze:** keep log contents local and check exclusion targets ([c5127d4](https://github.com/felicabrera/tamiz/commit/c5127d4a51bcbf572f11d945d0557f845407a742))
* **analyze:** refuse the root prefix and negated classes in keys ([b16eced](https://github.com/felicabrera/tamiz/commit/b16eced4919ada5df91db2b653889dbc2950a1bb))
* **analyze:** reject open path scopes and whole collections ([451d9a3](https://github.com/felicabrera/tamiz/commit/451d9a3d074503c0180d52143797832b482c1f82))
* **render:** write XML targets as XML:/* so every engine applies them ([60fb9c2](https://github.com/felicabrera/tamiz/commit/60fb9c2107b8d1b3a1434c1c248126d620216003))
* **schemas:** accept events of the in-process Coraza engine ([686c2ab](https://github.com/felicabrera/tamiz/commit/686c2abc7717457763c87e870143f1f18661253f))
* **tamizgen:** make attack cases harder and spread them over applications ([73ef278](https://github.com/felicabrera/tamiz/commit/73ef2787e0cb711d0f6f3101e9bd56087a8d9655))
* **tamiztrain:** pin tokenizers below 1.0 ([f5f5700](https://github.com/felicabrera/tamiz/commit/f5f57007d1df2bd046053b5b7210250a3a4f8e92))
* **validate:** neutralize every value that hides a probe ([39d2872](https://github.com/felicabrera/tamiz/commit/39d28720be19416da98c1398f73aa30efc1506a1))
* **validate:** probe an argument when a rule is removed over an XML match ([007579b](https://github.com/felicabrera/tamiz/commit/007579b6c01634d25edc1303eeb6034d6f629f51))

## [0.3.0](https://github.com/felicabrera/tamiz/compare/v0.2.0...v0.3.0) (2026-12-20)


### Features

* **tamizbench:** add the run and score commands ([f289382](https://github.com/felicabrera/tamiz/commit/f2893828554210a21e931d23deb8f342d5682d0c))
* **validate:** probe method exclusions on other paths and methods ([bfc4b97](https://github.com/felicabrera/tamiz/commit/bfc4b97c1596e597b0cc9a8417d84361cfcc3e14))


### Bug Fixes

* **auditlog:** read the target of ModSecurity 2 negated operator matches ([fff8dbf](https://github.com/felicabrera/tamiz/commit/fff8dbf512c2473d6d2ef8518f4f08d57186c448))

## [0.2.0](https://github.com/felicabrera/tamiz/compare/v0.1.0...v0.2.0) (2026-12-20)


### Features

* **cli:** add replay command to run requests against plain CRS ([0960d1f](https://github.com/felicabrera/tamiz/commit/0960d1fb57294d8a6657d312c1173252077451b5))
* **cli:** read replay-format requests in validate with --requests ([b67b81e](https://github.com/felicabrera/tamiz/commit/b67b81e0a793a840919b62210bd8bcd4e254e2c7))
* **schemas:** add the TamizBench case schema ([faaa6b9](https://github.com/felicabrera/tamiz/commit/faaa6b93a3fb10a7d2226a2d84ad855cd4bc99e2))
* **tamizbench:** build benchmark candidates from owned audit logs ([a7c54e3](https://github.com/felicabrera/tamiz/commit/a7c54e3a2c3022bdb50afc3d6a2c3919be4f0b3e))


### Bug Fixes

* **auditlog:** extract the target of byte range matches on ModSecurity 2 ([64e2ca8](https://github.com/felicabrera/tamiz/commit/64e2ca8288085b35f8ab65d5dac82054f8a8db01))
* **validate:** compare detections at the injected location in the security step ([dad200f](https://github.com/felicabrera/tamiz/commit/dad200f920fa0a0e14ffe2e928e57a64c28f9bcc))

## 0.1.0 (2026-12-18)


### Features

* add tamiz CLI skeleton with version command ([6c5c4d4](https://github.com/felicabrera/tamiz/commit/6c5c4d48e386e29c7c832a97e17805b86b495b8c))
* **auditlog:** parse ModSecurity 2, libmodsecurity 3 and Coraza audit logs ([6eb9c1f](https://github.com/felicabrera/tamiz/commit/6eb9c1fa5c14b4d7f08030717ba8fae62467742c))
* **cli:** add parse, render, validate and crs fetch commands ([2d3aa5e](https://github.com/felicabrera/tamiz/commit/2d3aa5eec5757a7954de4bece10679a77d9212b8))
* **crs:** fetch pinned CRS releases and index rules by id ([5b3cc51](https://github.com/felicabrera/tamiz/commit/5b3cc51d9a8726380dc2beeb4132880d4548e2dc))
* **engine:** drive container engines and in-process Coraza through slots ([52ad397](https://github.com/felicabrera/tamiz/commit/52ad397f2e01204bca2283165681131834998fce))
* **engine:** send HTTP/1.0 requests ([ba52fea](https://github.com/felicabrera/tamiz/commit/ba52fea173e94353151bbab84ac0fd7ecefdb1b5))
* **harness:** embed engine and CRS pins in the binary ([1ec890e](https://github.com/felicabrera/tamiz/commit/1ec890e12062ccec6b4a5e248669dc1e10043391))
* **ir:** add exclusion IR types with schema and semantic validation ([6b9f632](https://github.com/felicabrera/tamiz/commit/6b9f6324f05cc0962ef568d1e779654bc4558ec1))
* **regression:** compare CRS regression tests between baseline and candidate ([b32e974](https://github.com/felicabrera/tamiz/commit/b32e9745212517533b14621ec304943616dac9a5))
* **render:** render exclusion IR to SecLang with engine lints ([f4795cb](https://github.com/felicabrera/tamiz/commit/f4795cb084200ed739514f93c6a25553bf69e450))
* **schemas:** add exclusion, event and verdict JSON Schemas with a version lock ([33b9193](https://github.com/felicabrera/tamiz/commit/33b919387e74dc095094c32c73a3deb2d5be10da))
* **slot:** generate per-slot engine configuration with a reload probe ([2b6d235](https://github.com/felicabrera/tamiz/commit/2b6d235ad779188c7bcad321e79b7f7c8f46dc10))
* **target:** add engine and engine x CRS target types ([c26dfd8](https://github.com/felicabrera/tamiz/commit/c26dfd8f2484451d7fe423009c6ceff5d6526a8e))
* **validate:** run load, replay, security and minimality steps into verdicts ([730f1fc](https://github.com/felicabrera/tamiz/commit/730f1fcd7c16e11ae82c4b39e6d10c7ac1a771a7))


### Bug Fixes

* **engine:** drop nolog matches from Coraza results ([d5b77f7](https://github.com/felicabrera/tamiz/commit/d5b77f7ad251ffa3d058dee217246b889fe7b59b))
* **engine:** never replay logged framing headers ([6ce6fb8](https://github.com/felicabrera/tamiz/commit/6ce6fb87cd702c4b8641307410ef46e134944f10))
* **engine:** replace audit logs by rename so Linux hosts can read them ([65c78d4](https://github.com/felicabrera/tamiz/commit/65c78d4157df125997b977e72ea951b5b0768204))
* **engine:** truncate audit logs in place and never follow links ([d410e44](https://github.com/felicabrera/tamiz/commit/d410e44032f3fd6e3905785dd96a62646ac5495c))
* **engine:** validate the Host header and all headers before sending ([cb03669](https://github.com/felicabrera/tamiz/commit/cb0366904e98fe4a758da1798cec04c62953580e))
* **harness:** load the ModSecurity 2 base config at server level ([2baa4d7](https://github.com/felicabrera/tamiz/commit/2baa4d77380779d7a8a7cc5aa0ef06e19493ae2d))
* **harness:** validate CRS versions and paths, strip reserved headers ([daeb1de](https://github.com/felicabrera/tamiz/commit/daeb1de15bd010354c7a1fa3024c7e5e1aa0d9df))
* **regression:** report send errors instead of skipping the stage ([6d4bb6a](https://github.com/felicabrera/tamiz/commit/6d4bb6a55bf3ebb0bf3ef9e5b2434845dbcfe952))
* **render:** refuse regex keys in scoped exclusions on ModSecurity ([8b06f9a](https://github.com/felicabrera/tamiz/commit/8b06f9a5933ef293d529af6e7d176fae3d8363c3))
* **render:** reject macros, escapes and comment continuations in output ([1f7d6f0](https://github.com/felicabrera/tamiz/commit/1f7d6f042f05607504bb6683e199094a96bbf365))
* **target:** reject Coraza with CRS 3 ([4d63813](https://github.com/felicabrera/tamiz/commit/4d638130788adf076f20c014c5295eb22cef4c18))
* **validate:** fail closed when security cannot be shown ([f6905b8](https://github.com/felicabrera/tamiz/commit/f6905b8c3a66368f425d151e933f7253d4083e85))


### Performance Improvements

* **engine:** poll the audit log with backoff from 1 ms ([5f2b975](https://github.com/felicabrera/tamiz/commit/5f2b975335c13a46d77646faa48a3f79211576bf))

## Changelog

All notable changes to the `tamiz` CLI and harness are documented here. This file is maintained by release-please from Conventional Commits.
