# Changelog
All notable changes to this project will be documented in this file. See [conventional commits](https://www.conventionalcommits.org/) for commit guidelines.

- - -
## [v0.18.0](https://github.com/gregbacchus/bot-marshal/compare/9638dff91a7ac956d116ed8483eb9ef082891acf..v0.18.0) - 2026-12-30
#### Features
- (**judge**) log a decision model's scores and confidence as fields - ([9638dff](https://github.com/gregbacchus/bot-marshal/commit/9638dff91a7ac956d116ed8483eb9ef082891acf)) - test, Claude Sonnet 5.6

- - -

## [v0.17.0](https://github.com/gregbacchus/bot-marshal/compare/e2d3f63141c2b68c2ba2507473f96090bc7b3a23..v0.17.0) - 2026-12-29
#### Features
- (**docker**) publish a llama-server image with the d3-lite model - ([e2d3f63](https://github.com/gregbacchus/bot-marshal/commit/e2d3f63141c2b68c2ba2507473f96090bc7b3a23)) - Claude, Claude
#### Bug Fixes
- (**docker**) check the d3-lite image's health on the port it listens on - ([5f3c062](https://github.com/gregbacchus/bot-marshal/commit/5f3c0626786cfbf18899b99c03278f18d5ed3301)) - Claude, Claude
- (**http**) keep the absolute form for token requests - ([ac3e837](https://github.com/gregbacchus/bot-marshal/commit/ac3e8374aaaafe2ec5233f26c31dd2987763b634)) - Claude, Claude
- (**http**) send an origin server the path alone, not the whole URL - ([6f570ca](https://github.com/gregbacchus/bot-marshal/commit/6f570ca055a4658314aad4aec683378b3647cae1)) - Claude, Claude
#### Documentation
- (**adr**) record that ADR-0049 supersedes part of ADR-0047 - ([2ce00f4](https://github.com/gregbacchus/bot-marshal/commit/2ce00f4ab8835696643a682cfcde05e3fd902ccc)) - Claude, Claude
#### Continuous Integration
- build marshal for the d3-lite image's judge check - ([07f15f1](https://github.com/gregbacchus/bot-marshal/commit/07f15f1bb533a6ea102e9016db39dd4af709fb16)) - Claude, Claude
- have a released marshal use the d3-lite image as a judge before publishing - ([b65584e](https://github.com/gregbacchus/bot-marshal/commit/b65584e4e80baf7ebc69fe8dfba4a275f163079e)) - Claude, Claude
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) stop publishing the images with ONNX Runtime and Laya - ([6843eaa](https://github.com/gregbacchus/bot-marshal/commit/6843eaaf7ee2e975734cb69a11023495008e98fc)) - Claude, Claude
- build the d3-lite image only when its own files change - ([53c3f28](https://github.com/gregbacchus/bot-marshal/commit/53c3f2860f887eeea2ca9571bc835984f3426e51)) - Claude, Claude
#### Miscellaneous Chores
- (**deps**) weekly update (4 packages, 0 actions) - ([0cd9953](https://github.com/gregbacchus/bot-marshal/commit/0cd99530b758d08a01440ff677ce369c9549a448)) - hermes-bot

- - -

## [v0.16.0](https://github.com/gregbacchus/bot-marshal/compare/94ca76c3e9d9a716e69ca2e9b16f55672c680382..v0.16.0) - 2026-12-25
#### Features
- (**decide**) enable the bundled decision model in the laya-q8 image without config - ([94ca76c](https://github.com/gregbacchus/bot-marshal/commit/94ca76c3e9d9a716e69ca2e9b16f55672c680382)) - Greg Bacchus, Claude Sonnet 5.6

- - -

## [v0.15.0](https://github.com/gregbacchus/bot-marshal/compare/fcf645f706ba8396a628d7cb58fafd31e46c88b0..v0.15.0) - 2026-12-25
#### Features
- (**secrets**) scope secret injection rules by path - ([fcf645f](https://github.com/gregbacchus/bot-marshal/commit/fcf645f706ba8396a628d7cb58fafd31e46c88b0)) - test, Claude Sonnet 5.6

- - -

## [v0.14.1](https://github.com/gregbacchus/bot-marshal/compare/47846b8f24b6acb6f333805ece2456e1ea8675c9..v0.14.1) - 2026-12-24
#### Bug Fixes
- (**decide**) quantize Laya's weights to 7 bits so x86 CPUs without VNNI answer correctly - ([47846b8](https://github.com/gregbacchus/bot-marshal/commit/47846b8f24b6acb6f333805ece2456e1ea8675c9)) - Claude, Claude Opus 5.5
- (**release**) build Apple Silicon on macos-15 - ([9deb89a](https://github.com/gregbacchus/bot-marshal/commit/9deb89a042e0151f7e82011da8934b86574c8323)) - Claude, Claude Opus 5.5

- - -

## [v0.14.0](https://github.com/gregbacchus/bot-marshal/compare/cf39905aadb129ca45634b0186c0a3d6a2696c33..v0.14.0) - 2026-12-24
#### Features
- (**decide**) run the System One model in-process, and serve it - ([cf39905](https://github.com/gregbacchus/bot-marshal/commit/cf39905aadb129ca45634b0186c0a3d6a2696c33)) - Claude, Claude Opus 5.5
- (**docker**) images with ONNX Runtime and the 8-bit Laya model, and Kubernetes docs - ([3b990b1](https://github.com/gregbacchus/bot-marshal/commit/3b990b16c00eb73d102a878338372a26ee1de42d)) - Claude, Claude Opus 5.5
#### Bug Fixes
- (**docker**) make the model files readable by the image's user - ([db119c9](https://github.com/gregbacchus/bot-marshal/commit/db119c90aa8a5393644beb1b4f53d2e82fba7178)) - Claude, Claude Opus 5.5
- (**docker**) create /models before quantizing in Dockerfile.decision - ([c185935](https://github.com/gregbacchus/bot-marshal/commit/c185935d79eb6b1717e3fc77a925c66476bc0b10)) - Claude, Claude Opus 5.5
- (**docker**) give the distroless image marshal as its entrypoint - ([59ef029](https://github.com/gregbacchus/bot-marshal/commit/59ef0297d473852c152cd7d07318aeffac8bf312)) - Claude, Claude Opus 5.5
- (**scripts**) drop the export's recorded intermediate shapes before quantizing - ([65d7b7b](https://github.com/gregbacchus/bot-marshal/commit/65d7b7b88c70d4dc8b2e2c181c735a11ddb2d145)) - Claude, Claude Opus 5.5
- give the CA's paths from the working directory, which is how marshal reads them - ([f4ec7be](https://github.com/gregbacchus/bot-marshal/commit/f4ec7beac786dfbe7990c4349ecb1a87c5b7f2ed)) - Claude, Claude Opus 5.5
#### Documentation
- (**kubernetes**) real-weight memory and what the image workflow does and doesn't show - ([8743298](https://github.com/gregbacchus/bot-marshal/commit/8743298cfebc53bcdb48c67d3e9f1487d2bdbe56)) - Claude, Claude Opus 5.5
- list embedded decision models in the README, docs index and site home - ([c5fb221](https://github.com/gregbacchus/bot-marshal/commit/c5fb2217b203836e890e8f0262431415f5dabb74)) - Claude, Claude Opus 5.5
#### Continuous Integration
- (**decision-image**) leave the CA files' modes to the user that wrote them - ([719cb5e](https://github.com/gregbacchus/bot-marshal/commit/719cb5e6d04753fccef0a13832f66b02beca753f)) - Claude, Claude Opus 5.5
- (**decision-image**) let the image's own user write the test CA - ([602d84e](https://github.com/gregbacchus/bot-marshal/commit/602d84e18b0c5ceb5d73e47f5abb055be4ef630c)) - Claude, Claude Opus 5.5

- - -

## [v0.13.0](https://github.com/gregbacchus/bot-marshal/compare/1db58dafedfe414857eea25ffd933efd9b39ef1d..v0.13.0) - 2026-12-24
#### Features
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**imap**) log in to the mail server with XOAUTH2 from an OAuth2 source - ([3ba6434](https://github.com/gregbacchus/bot-marshal/commit/3ba6434362a81c842361c86d8143cd38c9a4bc0e)) - Claude, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**imap**) configure each writable mailbox with its own checks - ([bce2259](https://github.com/gregbacchus/bot-marshal/commit/bce2259f2b16359f7a30b6f9de2d135d658befca)) - Claude, Claude Opus 5.5
- (**imap**) serve filtered, read-only mail to agents over IMAP - ([61838f7](https://github.com/gregbacchus/bot-marshal/commit/61838f78ec0d4fdd373a86502a7159bc8be0fadf)) - Claude, Claude Opus 5.5
- (**mail**) add the mail filter for agent mailbox access - ([1db58da](https://github.com/gregbacchus/bot-marshal/commit/1db58dafedfe414857eea25ffd933efd9b39ef1d)) - Claude, Claude Opus 5.5
#### Documentation
- (**mail**) explain why mail apps need no client registration and marshal does - ([566fb8a](https://github.com/gregbacchus/bot-marshal/commit/566fb8a87b4646fee9a6bb059f1503ae16e19a96)) - Claude, Claude Opus 5.5

- - -

## [v0.12.0](https://github.com/gregbacchus/bot-marshal/compare/85828e29496f1887e303e1b17fc58d33f0b3d0be..v0.12.0) - 2026-12-23
#### Features
- publish distroless container image on release - ([85828e2](https://github.com/gregbacchus/bot-marshal/commit/85828e29496f1887e303e1b17fc58d33f0b3d0be)) - gregbacchus, copilot-swe-agent[bot]
#### Bug Fixes
- (**deps**) update serde_json and yanked crates for cargo-deny - ([da18cf6](https://github.com/gregbacchus/bot-marshal/commit/da18cf67548ec462366e9763afccabc8b4732688)) - Claude, Claude Opus 5.5
- (**docker**) use Debian 13 distroless base - ([d7f2860](https://github.com/gregbacchus/bot-marshal/commit/d7f286052d192dde9d06291cb7a96e8040069aca)) - gregbacchus, Copilot, copilot-swe-agent[bot]
- (**release**) restrict publishing to main branch - ([42951c3](https://github.com/gregbacchus/bot-marshal/commit/42951c3de3d56c1eaa4636c50ab997c4770bdd97)) - gregbacchus, Copilot, copilot-swe-agent[bot]

- - -

## [v0.11.0](https://github.com/gregbacchus/bot-marshal/compare/bda363ef075633516e74053a9d729fe6f7ef39cd..v0.11.0) - 2026-11-29
#### Features
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) update dependencies and accept ISO 8601 durations - ([bda363e](https://github.com/gregbacchus/bot-marshal/commit/bda363ef075633516e74053a9d729fe6f7ef39cd)) - test, OpenAI

- - -

## [v0.10.0](https://github.com/gregbacchus/bot-marshal/compare/50a99dbb991fdf82c6b54adc8fa111bc53aaf6ea..v0.10.0) - 2026-10-10
#### Features
- implement caching for documentation loader and add search indexing integration - ([9604572](https://github.com/gregbacchus/bot-marshal/commit/96045724c91f651098c7b768590e8566039220fc)) - test

- - -

## [v0.9.0](https://github.com/gregbacchus/bot-marshal/compare/e1f3caf000788e38630ae7478d79aad97777f909..v0.9.0) - 2026-10-09
#### Features
- add Google Analytics tracking script to enhance site analytics - ([e1f3caf](https://github.com/gregbacchus/bot-marshal/commit/e1f3caf000788e38630ae7478d79aad97777f909)) - test

- - -

## [v0.8.0](https://github.com/gregbacchus/bot-marshal/compare/79d3ff4b168f6b414d80693b0b4dd4b1ffa440d0..v0.8.0) - 2026-10-09
#### Features
- add read-only GitHub access guide and update navigation links - ([79d3ff4](https://github.com/gregbacchus/bot-marshal/commit/79d3ff4b168f6b414d80693b0b4dd4b1ffa440d0)) - test

- - -

## [v0.7.0](https://github.com/gregbacchus/bot-marshal/compare/13089ba187fa0ace9db433f3d964b527673bb6f0..v0.7.0) - 2026-10-09
#### Features
- enhance SEO and discovery with structured data, update homepage metadata, and improve documentation - ([13089ba](https://github.com/gregbacchus/bot-marshal/commit/13089ba187fa0ace9db433f3d964b527673bb6f0)) - test

- - -

## [v0.6.1](https://github.com/gregbacchus/bot-marshal/compare/f221f3a04e1f47d25a70843e53d4a88fd1ec4010..v0.6.1) - 2026-10-09
#### Bug Fixes
- update documentation links to use the new domain and adjust base paths - ([f221f3a](https://github.com/gregbacchus/bot-marshal/commit/f221f3a04e1f47d25a70843e53d4a88fd1ec4010)) - test

- - -

## [v0.6.0](https://github.com/gregbacchus/bot-marshal/compare/ecb945b34dc37f965cc785793efa6b12ab549abd..v0.6.0) - 2026-10-02
#### Features
- add support for native decision APIs and System One dialect - ([d313cbe](https://github.com/gregbacchus/bot-marshal/commit/d313cbe6c9342dde0dfaa762f89c1652180b6a96)) - test
#### Documentation
- clarify capabilities and improve onboarding - ([ecb945b](https://github.com/gregbacchus/bot-marshal/commit/ecb945b34dc37f965cc785793efa6b12ab549abd)) - test, Codex

- - -

## [v0.5.0](https://github.com/gregbacchus/bot-marshal/compare/195ab1eff244f290e8c7bf4531df45134f17384d..v0.5.0) - 2026-10-01
#### Features
- add LLM model routing - ([30e875c](https://github.com/gregbacchus/bot-marshal/commit/30e875c1d5460e276180945a4a3688c0c607aaf5)) - test, OpenAI Codex
#### Bug Fixes
- update rustls version to 0.23.45 and checksum - ([95315a7](https://github.com/gregbacchus/bot-marshal/commit/95315a7169a02e9f98468909026176d60e1d08f8)) - test
- update VSCode settings for activity and status bar colors - ([9bdca0a](https://github.com/gregbacchus/bot-marshal/commit/9bdca0aec98ae3aa4d5f0e9205eada57b39718be)) - test
#### Documentation
- (**production**) add activityBar and activityBarTop active border colors to settings - ([b584019](https://github.com/gregbacchus/bot-marshal/commit/b584019297390210177e5a1576ca935b7bec9726)) - Greg Bacchus
- (**production**) specify user for marshal command in config check - ([d31e462](https://github.com/gregbacchus/bot-marshal/commit/d31e46282dc1422bbf1fd7f104f9f4a4365986b8)) - Greg Bacchus
- (**production**) move the Homebrew PATH fix before ca init - ([59e0c4b](https://github.com/gregbacchus/bot-marshal/commit/59e0c4b5b85a541ca3c60251b8661b159a77d6d7)) - test, Claude Sonnet 5
- (**production**) note the Homebrew PATH gotcha for the systemd unit - ([a3ae74f](https://github.com/gregbacchus/bot-marshal/commit/a3ae74f2832705b59ca087c2133c8e30c25a7639)) - test, Claude Sonnet 5
- (**production**) add unix_socket to the minimum config - ([f895824](https://github.com/gregbacchus/bot-marshal/commit/f895824ea7ffecf513562dbddf34ce3b4e7b36c3)) - test, Claude Sonnet 5
- (**production**) write the minimum config directly instead of copying the example - ([b65e832](https://github.com/gregbacchus/bot-marshal/commit/b65e832efc057602cff4faea73ce3f99315e2f31)) - test, Claude Sonnet 5
- (**production**) script the baseline config seed, rename to config.yaml - ([d534e42](https://github.com/gregbacchus/bot-marshal/commit/d534e42bc96585d06948874c130274b8de6eab4f)) - test, Claude Sonnet 5
- clarify journalctl filter for CLI-run marshal vs systemd unit - ([8520072](https://github.com/gregbacchus/bot-marshal/commit/85200725fb0d5948d846ae2e5491947d7bc1d0a6)) - test, Claude Sonnet 5
- add docker/podman documentation - ([195ab1e](https://github.com/gregbacchus/bot-marshal/commit/195ab1eff244f290e8c7bf4531df45134f17384d)) - test

- - -

## [v0.4.0](https://github.com/gregbacchus/bot-marshal/compare/68f5aa7a9c920aca7e04df73fa244a7950ceb66f..v0.4.0) - 2026-09-06
#### Features
- (**audit**) add redacted request/response headers to every audit record - ([e97febd](https://github.com/gregbacchus/bot-marshal/commit/e97febdaca93b9ebd284d68863656a55c714acfb)) - test, Claude Sonnet 5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**config**) profile.transforms is a list, composing multiple bundles - ([74433ee](https://github.com/gregbacchus/bot-marshal/commit/74433ee2c34ade8ac5ae63e5d23d01c0dad0b976)) - test, Claude Sonnet 5
- (**secrets**) defer bootstrap's report until the tool exits, persist discovery - ([fb27207](https://github.com/gregbacchus/bot-marshal/commit/fb27207dc4a455c2a38154d78fe43b72980d6b15)) - test, Claude Sonnet 5
- (**secrets**) add --audit-log to oauth login - ([2d73d8a](https://github.com/gregbacchus/bot-marshal/commit/2d73d8a5648468f84cf6e7eb42b4fa1093e9ecbd)) - test, Claude Sonnet 5
- (**secrets**) make bootstrap capture debuggable when nothing gets captured - ([7cbaa0b](https://github.com/gregbacchus/bot-marshal/commit/7cbaa0bc096ef1e5d7ae6be9a1fda107c4f0323c)) - test, Claude Sonnet 5
- (**secrets**) add --bind/--bind-group to oauth login --run - ([21c450d](https://github.com/gregbacchus/bot-marshal/commit/21c450d7721d7c7bb3c47669b15620737701ba8d)) - test, Claude Sonnet 5
- add support for reading ID token claims from OAuth2 swaps - ([b787cde](https://github.com/gregbacchus/bot-marshal/commit/b787cde2a11c886fe6c4222f6867a18badaa0428)) - test
#### Bug Fixes
- (**ci**) stop re-dispatching a release for an already-released tag - ([dec7404](https://github.com/gregbacchus/bot-marshal/commit/dec740492a717408ff167627e6ff5bb3e0802bf7)) - test, Claude Sonnet 5
- (**http**) prefer IPv4 and retry once in the upstream guard's connect - ([9366186](https://github.com/gregbacchus/bot-marshal/commit/936618683aaf6fd7b3c3498b55ab4baf372b851d)) - test, Claude Sonnet 5
- (**secrets**) authorization_endpoint/redirect_uri aren't needed once enrolled - ([cad973b](https://github.com/gregbacchus/bot-marshal/commit/cad973b017ca55c23c040a754c2e15a4a8c4a713)) - test, Claude Sonnet 5
- (**secrets**) bootstrap's deferred report can hang forever under --mode steal - ([1406435](https://github.com/gregbacchus/bot-marshal/commit/1406435b1afad42949cce900b9677182ec2f2e2b)) - test, Claude Sonnet 5
- (**secrets**) bootstrap capture handles a JSON token request body - ([463a22f](https://github.com/gregbacchus/bot-marshal/commit/463a22f7102db2704d883a605fb7eab5c114c2c1)) - test, Claude Sonnet 5
- (**secrets**) decode Content-Encoding before parsing a bootstrap capture response - ([4b6a4de](https://github.com/gregbacchus/bot-marshal/commit/4b6a4de93cb60630ebe8411bb1aafccb907ddeb8)) - test, Claude Sonnet 5
#### Documentation
- (**cli**) don't recommend --log-sink stdout for oauth login --run - ([1659a9c](https://github.com/gregbacchus/bot-marshal/commit/1659a9c95db0d509a7601135d2acdd08d9790587)) - test, Claude Sonnet 5
- (**oauth2**) explain why in-band capture doesn't harvest client_id - ([2ee9ff2](https://github.com/gregbacchus/bot-marshal/commit/2ee9ff2e25cf64dc9a96a407eeec2951e7418d6f)) - test, Claude Sonnet 5
- (**site**) add bind groups to the Configuration sidebar - ([8538e5f](https://github.com/gregbacchus/bot-marshal/commit/8538e5fdc816d6fc2cf2fb3791c31c4fc682694c)) - test, Claude Sonnet 5
- explain why --isolation netns breaks a loopback OAuth callback - ([6d91da3](https://github.com/gregbacchus/bot-marshal/commit/6d91da3d77b04dd8c7e28dd0ce79dc30124689ca)) - test, Claude Sonnet 5
- give bootstrap capture its own section, explain in_band's client_id - ([2abb694](https://github.com/gregbacchus/bot-marshal/commit/2abb69439bee7dbd97d17e4ed2752bba09efab9d)) - test, Claude Sonnet 5
- add a decision table for the four OAuth2 credential paths - ([c734b4f](https://github.com/gregbacchus/bot-marshal/commit/c734b4f8a2ea14a95949e0ae0ad9cdc3125e9c08)) - test, Claude Sonnet 5
- split OAuth2 credentials out of Transforms into its own page - ([fddbd9c](https://github.com/gregbacchus/bot-marshal/commit/fddbd9cf8c7d7b66790e133be545b8952b311a4d)) - test, Claude Sonnet 5
- fix broken relative link to bundles.md in ADR-0036 - ([68f5aa7](https://github.com/gregbacchus/bot-marshal/commit/68f5aa7a9c920aca7e04df73fa244a7950ceb66f)) - test, Claude Sonnet 5

- - -

## [v0.3.0](https://github.com/gregbacchus/bot-marshal/compare/c5a6e5a7a126ed64b2f59977d771a6aaa032865f..v0.3.0) - 2026-09-05
#### Features
- (**identity**) identify marshal run agents without --profile - ([8f24b3b](https://github.com/gregbacchus/bot-marshal/commit/8f24b3bb4f589e34bd2d8fe536764f1056b8a5c4)) - test, Claude Sonnet 5
- rename 'launched' to 'run' in identity resolvers and related documentation - ([6b8562a](https://github.com/gregbacchus/bot-marshal/commit/6b8562a128271b86b4eeadbe62d711c7684343f7)) - test
#### Bug Fixes
- remove redundant warn-mode summary at serve startup - ([c5a6e5a](https://github.com/gregbacchus/bot-marshal/commit/c5a6e5a7a126ed64b2f59977d771a6aaa032865f)) - test, Claude Sonnet 5

- - -

## [v0.2.0](https://github.com/gregbacchus/bot-marshal/compare/f100e985a57189756f2b14548b0715af0d7ea7ff..v0.2.0) - 2026-09-04
#### Features
- allow marshal run to launch under the default profile - ([f100e98](https://github.com/gregbacchus/bot-marshal/commit/f100e985a57189756f2b14548b0715af0d7ea7ff)) - test, Claude Sonnet 5
#### Documentation
- clarify marshal run depends on a running marshal serve - ([8932301](https://github.com/gregbacchus/bot-marshal/commit/89323016f59743f393230c2e6ac150487a268d61)) - test, Claude Sonnet 5

- - -

## [v0.1.2](https://github.com/gregbacchus/bot-marshal/compare/e0be6421e4250c1e9600c251e945a067c3069a15..v0.1.2) - 2026-09-04
#### Bug Fixes
- push the prefixed tag, not the bare version, in cog's post-bump hook - ([e0be642](https://github.com/gregbacchus/bot-marshal/commit/e0be6421e4250c1e9600c251e945a067c3069a15)) - test, Claude Sonnet 5

- - -

## [v0.1.1](https://github.com/gregbacchus/bot-marshal/compare/6443d1ef2c5ecb0ee9ffdd91d71103e75a8a9619..v0.1.1) - 2026-09-04
#### Bug Fixes
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) replace release-plz with cocogitto for version automation - ([3089110](https://github.com/gregbacchus/bot-marshal/commit/3089110d47dcd84b649cc33ce1628681ace570e6)) - test, Claude Sonnet 5
- skip cargo package for unpublished workspace crates in release-plz - ([d5de0de](https://github.com/gregbacchus/bot-marshal/commit/d5de0de9ab19babd2d7d5890daf5e07d0fd02878)) - Greg Bacchus, Claude Sonnet 5
- keep marshal-cli distable after publish = false - ([0f37468](https://github.com/gregbacchus/bot-marshal/commit/0f3746878b07bb961f37f22e51e1ac286f6b9275)) - Greg Bacchus, Claude Sonnet 5
- mark every crate as not published - ([ddb5e38](https://github.com/gregbacchus/bot-marshal/commit/ddb5e3804f4f7f5219884fc1fb2f9349f2edc1b4)) - Greg Bacchus, Claude Opus 5
#### Continuous Integration
- build only x86_64-linux on pull requests, every target on release - ([d0f9ccd](https://github.com/gregbacchus/bot-marshal/commit/d0f9ccdb08378aa53027fd3914b94cd4383850f1)) - test, Claude Sonnet 5
- allow the plan job's workflow hand-edit through dist's drift check - ([d52d6c0](https://github.com/gregbacchus/bot-marshal/commit/d52d6c0060c375cb431538eb76a0122424db9185)) - Greg Bacchus, Claude Sonnet 5
- skip the release build on release pull requests - ([e76faf6](https://github.com/gregbacchus/bot-marshal/commit/e76faf6413a4935c92db86f89382a7b2e3ad945a)) - Greg Bacchus, Claude Opus 5

- - -

## [0.1.0](https://github.com/gregbacchus/bot-marshal/releases/tag/v0.1.0) - 2026-09-04

### Added

- add release workflow and update documentation for Homebrew installation
- introduce env_file support for loading environment variables from a file

### Other

- Take the bootstrap command after `--`, as the rest of the CLI does
- Add bootstrap capture: learn a credential from a login you don't own
- Fix seven defects found reviewing the OAuth2 work
- Add RFC 7523: jwt_bearer grant and private_key_jwt client auth
- Add in-band OAuth2 capture: the agent drives the flow, holds nothing
- Add `marshal secrets oauth login` for the interactive grants
- Add OAuth2 as a secret source
- Add query-string and AWS SigV4 secret injection kinds
- Add an arbitrary-header injection kind for API-key style secrets
- Collapse secret injection to unconditional-only, drop the placeholder model
- Add blind credential injection, for a client that presents nothing
- Fix finding 4: netns isolation no longer binds the whole host filesystem
- Add set_headers request transform and response body size limiting
- Remove transparent capture; restore listener_port via multi-port explicit listeners
- Security review fixes: management auth, audit log mode, transparent ingress label
- Rename session to identity throughout
- Embed the default profile; remove extends; add named transform bundles
- Add gid, username, and groupname to the peer_cred resolver
- Change --log-channels (a set) to --log-detail (a level)
- Default --log-channels to log,access, not log,access,audit
- Rework logging around three named channels: log, access, audit
- Simplify logging to one sink + TTY-aware format, drop --audit-sink
- Let --audit-sink-file - mean stdout, for full JSON on the console
- Rename --audit-log to --audit-sink-file
- Rename --log-sink to --trace-sink; add --audit-sink
- Add --log-sink to force a specific log destination
- Defer to OS-level log management instead of a bespoke sink
- Default --config to the XDG user config path
- secret injection was scoped to the fallback profile, not per-profile
- Make interception mandatory; close the SOCKS5 laundering gap
- warn mode, atomic reload, management API and metrics
- transparent and DNS interception
- MCP tool-level policy
- netns isolation: enforce rather than identify
- session identity, per-session profiles, and `marshal run`
- boundary secret injection, egress DLP, and CEL rules
- TLS interception with streaming preserved
- certificate authority and per-SNI leaf minting
- explicit proxy — CONNECT, SOCKS5, upstream guard, audit trail
- workspace scaffold, core traits, config load and validation

- - -

Changelog generated by [cocogitto](https://github.com/cocogitto/cocogitto).
