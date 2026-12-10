# Changelog

## [1.1.5](https://github.com/hushboxapp/crypto-ts/compare/v1.1.4...v1.1.5) (2026-12-10)


### Bug Fixes

* bump @vitest/browser from 4.1.12 to 5.1.1 ([#90](https://github.com/hushboxapp/crypto-ts/issues/90)) ([d5ca9e4](https://github.com/hushboxapp/crypto-ts/commit/d5ca9e4d5ff4deaee8647e7d376eed4447999594))
* bump @vitest/browser-playwright from 4.1.12 to 5.1.1 ([#91](https://github.com/hushboxapp/crypto-ts/issues/91)) ([9f8ab05](https://github.com/hushboxapp/crypto-ts/commit/9f8ab05e3168ea0a605a9bf2a018c6d0d23b19f7))
* bump @vitest/coverage-v8 from 4.1.12 to 5.1.1 ([#92](https://github.com/hushboxapp/crypto-ts/issues/92)) ([e96f17d](https://github.com/hushboxapp/crypto-ts/commit/e96f17d37f7f0351c0c2b7ddeb2e0d575775172a))
* bump the codeql group with 3 updates ([#89](https://github.com/hushboxapp/crypto-ts/issues/89)) ([9b700eb](https://github.com/hushboxapp/crypto-ts/commit/9b700eb5395f420b3443d57ee10941098f6c267a))
* bump the codeql group with 3 updates ([#94](https://github.com/hushboxapp/crypto-ts/issues/94)) ([39202b2](https://github.com/hushboxapp/crypto-ts/commit/39202b2897e7c258d78aa96eff14520e6df7864d))

## [1.1.4](https://github.com/hushboxapp/crypto-ts/compare/v1.1.3...v1.1.4) (2026-11-22)


### Bug Fixes

* use npm staged publishing with OIDC ([#87](https://github.com/hushboxapp/crypto-ts/issues/87)) ([b1f0551](https://github.com/hushboxapp/crypto-ts/commit/b1f0551e88209f26f4abb747afde1b086e8bef22))

## [1.1.3](https://github.com/hushboxapp/crypto-ts/compare/v1.1.2...v1.1.3) (2026-11-22)


### Bug Fixes

* bump hash-wasm from 4.12.0 to 4.13.0 ([#82](https://github.com/hushboxapp/crypto-ts/issues/82)) ([72b9bfa](https://github.com/hushboxapp/crypto-ts/commit/72b9bfa818dd40ad4563af8c8cdcc56e14c183e6))
* integrate Coveralls and enforce 90% test coverage ([#86](https://github.com/hushboxapp/crypto-ts/issues/86)) ([56e536d](https://github.com/hushboxapp/crypto-ts/commit/56e536dbe05dc9dc485ff6ae34c12cb1c4331784))
* migrate library from TypeScript 6.0.3 to 7.0.2 ([#63](https://github.com/hushboxapp/crypto-ts/issues/63)) ([e7e8d26](https://github.com/hushboxapp/crypto-ts/commit/e7e8d26a37ae852a70ff5c5783dee7a23be969db))

## [1.1.2](https://github.com/hushboxapp/crypto-ts/compare/v1.1.1...v1.1.2) (2026-06-03)


### Bug Fixes

* **deps:** tmp & brace-expansion vulnerabilities ([#44](https://github.com/hushboxapp/crypto-ts/issues/44)) ([9555c61](https://github.com/hushboxapp/crypto-ts/commit/9555c61bcdea14312442bd90b83ca45a6cf4cf22))

## [1.1.1](https://github.com/hushboxapp/crypto-ts/compare/v1.1.0...v1.1.1) (2026-05-02)


### Bug Fixes

* allow Shamir threshold of 1, relaxing validation and combine lower bound ([#31](https://github.com/hushboxapp/crypto-ts/issues/31)) ([4263900](https://github.com/hushboxapp/crypto-ts/commit/42639002a94abd9fd90a3e40fb482858cb7bab29))
* check for getRandomValues availability in NativeProvider ([#26](https://github.com/hushboxapp/crypto-ts/issues/26)) ([81bdf20](https://github.com/hushboxapp/crypto-ts/commit/81bdf2085b6234b6c16ef4706f630d1edb5eba55))
* correct misleading InvalidThresholdError default message for Key context ([#25](https://github.com/hushboxapp/crypto-ts/issues/25)) ([4bcbfe2](https://github.com/hushboxapp/crypto-ts/commit/4bcbfe27e7a5a44213878f82f534d656d5d71baf))
* **examples:** use template literals for multiline strings in node-cli ([#22](https://github.com/hushboxapp/crypto-ts/issues/22)) ([1d6e773](https://github.com/hushboxapp/crypto-ts/commit/1d6e773c92746b783a2acfa09e9e64b71f25911b))
* null worker handlers before terminate in handleFatal to prevent re-entry ([#27](https://github.com/hushboxapp/crypto-ts/issues/27)) ([0e98eed](https://github.com/hushboxapp/crypto-ts/commit/0e98eedc664e3a44c0277f9db4bb3579418f2f20))
* remove [@ts-ignore](https://github.com/ts-ignore) and type hacks with proper type assertions ([#29](https://github.com/hushboxapp/crypto-ts/issues/29)) ([a6a9600](https://github.com/hushboxapp/crypto-ts/commit/a6a96003c66971192f3e723e28d9af32bbf58a44))
* validate AES-256 key length in AESGCMProvider ([#30](https://github.com/hushboxapp/crypto-ts/issues/30)) ([65669e6](https://github.com/hushboxapp/crypto-ts/commit/65669e635bf92a129f9a6ef8f2403f6c9271c223))
* validate JSON structure in EncryptedKey.decode and Document.decode ([#28](https://github.com/hushboxapp/crypto-ts/issues/28)) ([eea7679](https://github.com/hushboxapp/crypto-ts/commit/eea7679992485d197d2ad28ec9ae64529ec816bb))
* wrap JSON.parse errors in InvalidFormatError within decode methods ([#24](https://github.com/hushboxapp/crypto-ts/issues/24)) ([1c3c1f1](https://github.com/hushboxapp/crypto-ts/commit/1c3c1f1abf236431543ad4d7abdf10f6f7b20b38))

## [1.1.0](https://github.com/hushboxapp/crypto-ts/compare/v1.0.1...v1.1.0) (2026-04-28)


### Features

* bump typescript from 5.9.3 to 6.0.3 ([#10](https://github.com/hushboxapp/crypto-ts/issues/10)) ([f3501f1](https://github.com/hushboxapp/crypto-ts/commit/f3501f1da86d3f4668723a3190555b04fb582955))
* **crypto:** allowlist providers on decode and zero key material ([#14](https://github.com/hushboxapp/crypto-ts/issues/14)) ([e49da3d](https://github.com/hushboxapp/crypto-ts/commit/e49da3db8d6b5f7b9c51f08e41e20ff9336ae40d))
* **crypto:** bind envelope metadata via AES-GCM AAD ([#13](https://github.com/hushboxapp/crypto-ts/issues/13)) ([15d2841](https://github.com/hushboxapp/crypto-ts/commit/15d28417041e5ffe820fd37d24e0aad2acc5641e))
* **hashing:** harden KDF defaults, format, and worker ([#12](https://github.com/hushboxapp/crypto-ts/issues/12)) ([71a3cd6](https://github.com/hushboxapp/crypto-ts/commit/71a3cd6f387a86d456066aa225600a370e129528))


### Bug Fixes

* **encoding:** chunked base64 encode and unblock DTS build ([#17](https://github.com/hushboxapp/crypto-ts/issues/17)) ([20b6c38](https://github.com/hushboxapp/crypto-ts/commit/20b6c388de71bfc25e191ccbd3d5f03af40ff294))
* **hashing:** Argon2 worker checks origin ([#11](https://github.com/hushboxapp/crypto-ts/issues/11)) ([96e7d42](https://github.com/hushboxapp/crypto-ts/commit/96e7d42a618c979286d819d153c28f523b19f794))
* **key:** skip unlocked protectors on decrypt ([#18](https://github.com/hushboxapp/crypto-ts/issues/18)) ([0dbf734](https://github.com/hushboxapp/crypto-ts/commit/0dbf7345aa6dfc891ec7adaa11ce713dd6f88881))
* Shamir validation fix & OpenSSF improvements ([#3](https://github.com/hushboxapp/crypto-ts/issues/3)) ([09db114](https://github.com/hushboxapp/crypto-ts/commit/09db114deecc4e55bb17a4ce7d05c494aa05d5ef))

## [1.0.1](https://github.com/hushboxapp/crypto-ts/compare/v1.0.0...v1.0.1) (2026-03-28)


### Bug Fixes

* dependency vulnerabilities ([c898d39](https://github.com/hushboxapp/crypto-ts/commit/c898d39540a5727ba0d9886177e16d03d657b420))
* migrate organization from vaultick to hushboxapp ([a4167fa](https://github.com/hushboxapp/crypto-ts/commit/a4167fad9b36c1a683b66e709b08e9d14d3e5bc3))
* update github actions versions ([4775744](https://github.com/hushboxapp/crypto-ts/commit/4775744b7d0612b0b765774f0f4b6b80d0ec907a))

## 1.0.0 (2026-03-01)


### Features

* Argon2 Worker Implementation ([c626c4d](https://github.com/hushboxapp/crypto-ts/commit/c626c4d5f17fe5448850180eab6b139cb2302c89))
* CI Pipeline ([e392818](https://github.com/hushboxapp/crypto-ts/commit/e3928189dadf5937af531e1feddfd4bf6eb640ee))
* Code Coverage ([13cfec0](https://github.com/hushboxapp/crypto-ts/commit/13cfec08a73ad350a2ea5fc50d0f5338e1b49df5))
* Document And Key Versioning ([79ded53](https://github.com/hushboxapp/crypto-ts/commit/79ded530db8cdc2938b1887139fb12c3c11d3ce1))
* Initial Library ([60afe44](https://github.com/hushboxapp/crypto-ts/commit/60afe44117286bedcc36d77d03b27bd08813ad02))
* Initial Vault Interface ([e3c244b](https://github.com/hushboxapp/crypto-ts/commit/e3c244b46bceb2eae0e7ee3218bc9276dc8ee562))
* Linting And Formatting ([7b5797a](https://github.com/hushboxapp/crypto-ts/commit/7b5797a6567ac5dfca6616e50c08e6b82ad082de))
* NPM Publish Pipeline ([7cc68b2](https://github.com/hushboxapp/crypto-ts/commit/7cc68b284dab4bb9c81a970a1f4c753f149699c7))
* Refactored Interface ([aa56323](https://github.com/hushboxapp/crypto-ts/commit/aa56323596db81d98629ba746a5892f21b94b617))
* Robust Error Handling ([e22df17](https://github.com/hushboxapp/crypto-ts/commit/e22df176096ecea5aefdeeb1c3a835f6bd9a4b47))
* Secure Context Verification ([89aac6e](https://github.com/hushboxapp/crypto-ts/commit/89aac6e79dc21d015252a769e437a82837f9ea7c))


### Bug Fixes

* Add Firefox And Webkit Testing ([713205d](https://github.com/hushboxapp/crypto-ts/commit/713205dc3a2cd1a7843d49e07e2f61d0028ffc3b))
* Browser Compatibility ([c4b318d](https://github.com/hushboxapp/crypto-ts/commit/c4b318d550b4830da7056e8081e665efab46d0c9))
* Remove Node v16 Support ([5cb1fac](https://github.com/hushboxapp/crypto-ts/commit/5cb1face678570384ec17f236467d9a9cd311b25))
* Remove Node v18 Support ([17e1ae5](https://github.com/hushboxapp/crypto-ts/commit/17e1ae5a9f342eddef8a95ffe9566c7323b4feba))
* Resolve Release Please Permissions ([0ed02ed](https://github.com/hushboxapp/crypto-ts/commit/0ed02ed252c8ccddb71374b4dde708dfc75e0364))
* Unused Imports ([00723a6](https://github.com/hushboxapp/crypto-ts/commit/00723a60c4cbc67f82d9a9f7bc934a4e74ba649f))
