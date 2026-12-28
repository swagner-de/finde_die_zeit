# CHANGELOG

<!-- version list -->

## [2.1.5](https://github.com/swagner-de/finde_die_zeit/compare/v2.1.4...v2.1.5) (2026-12-28)


### Dependencies

* **deps:** update debian:13-slim docker digest to faa19aa ([#52](https://github.com/swagner-de/finde_die_zeit/issues/52)) ([192849f](https://github.com/swagner-de/finde_die_zeit/commit/192849f4c3a04a7463da01337bf0d9788240ef3f))

## [2.1.4](https://github.com/swagner-de/finde_die_zeit/compare/v2.1.3...v2.1.4) (2026-12-17)


### Fixes

* restore env var config for the installed console script ([#48](https://github.com/swagner-de/finde_die_zeit/issues/48)) ([396187c](https://github.com/swagner-de/finde_die_zeit/commit/396187c11351624e61f6e0de03bf6c4c62a85bc4))

## [2.1.3](https://github.com/swagner-de/finde_die_zeit/compare/v2.1.2...v2.1.3) (2026-12-12)


### Fixes

* replace removed ePaper HTML scraping with the editions.json API ([c1e22a3](https://github.com/swagner-de/finde_die_zeit/commit/c1e22a3a685b494e03d7a99943311966ac6c5f14))


### Dependencies

* **deps:** bump pinned base image digests ([e8ce27b](https://github.com/swagner-de/finde_die_zeit/commit/e8ce27be19e7363c724348208bb21ebdfdb0890b))

## [2.1.2](https://github.com/swagner-de/finde_die_zeit/compare/v2.1.1...v2.1.2) (2026-11-05)


### Fixes

* prevent crashloop on expired session and chart docs drift ([1a14942](https://github.com/swagner-de/finde_die_zeit/commit/1a149426b9c48e8ade6383d2cdbd975ecc2cd7a4))


### Dependencies

* **deps:** update debian:13-slim docker digest to f6b08b0 ([#36](https://github.com/swagner-de/finde_die_zeit/issues/36)) ([4e106da](https://github.com/swagner-de/finde_die_zeit/commit/4e106dab2f709e21cf95f73d5101ba2ef95c82d4))

## [2.1.1](https://github.com/swagner-de/finde_die_zeit/compare/v2.1.0...v2.1.1) (2026-10-28)


### Fixes

* **chart:** check documentation drift and sync release versions ([4620600](https://github.com/swagner-de/finde_die_zeit/commit/4620600e7313d340f5aa3df61e3df2def4f7b3f1))


### Dependencies

* **deps:** pin dependencies ([#26](https://github.com/swagner-de/finde_die_zeit/issues/26)) ([bada556](https://github.com/swagner-de/finde_die_zeit/commit/bada5568091e011b1c13744f3304aea0e214c2a0))
* **deps:** update debian:13-slim docker digest to 89c1ea9 ([#30](https://github.com/swagner-de/finde_die_zeit/issues/30)) ([2f99aa1](https://github.com/swagner-de/finde_die_zeit/commit/2f99aa11dc8878b40149154125fd29286ddb7bab))

## v2.1.0 (2026-04-26)

### Bug Fixes

- Semantic-release build_command must be string, not bool
  ([`2b5db4a`](https://github.com/swagner-de/finde_die_zeit/commit/2b5db4a74a68ff3a9ee7fd834b24f5b033953eb2))

### Chores

- Security and code cleanup
  ([`9b26032`](https://github.com/swagner-de/finde_die_zeit/commit/9b26032b409a55d53ea6498563d7c6ba9e974339))

- **deps**: Update actions/checkout action to v6
  ([`45ee1ff`](https://github.com/swagner-de/finde_die_zeit/commit/45ee1ff12595801245331507499f7c07df81adc1))

- **deps**: Update docker/metadata-action digest to b13d25e
  ([`726dab9`](https://github.com/swagner-de/finde_die_zeit/commit/726dab91eeb653cb29d4a5f1356a1c5cad0f33d4))

### Continuous Integration

- Add unified CI/CD pipelines
  ([`bd49c37`](https://github.com/swagner-de/finde_die_zeit/commit/bd49c37bd49adb256ada2ff999469d17fd742566))

### Documentation

- Rewrite README for public release
  ([`1e42850`](https://github.com/swagner-de/finde_die_zeit/commit/1e42850fba139b8d91e51ae1d87d8fbfbc7bd136))

### Features

- Add Helm chart with helm-docs
  ([`da43367`](https://github.com/swagner-de/finde_die_zeit/commit/da4336786a33539234a0a41b37502f947c1efabe))

- Make pip installable
  ([`9bd3194`](https://github.com/swagner-de/finde_die_zeit/commit/9bd31945c99a54db20458a3901df916b8838b9c8))


## v2.0.2 (2025-07-21)

### Bug Fixes

- Datetime type error
  ([`a57f18c`](https://github.com/swagner-de/finde_die_zeit/commit/a57f18c99cf988948a6faf971a302abd2a2388ef))


## v2.0.1 (2025-07-21)

### Features

- Add support for captcha solving
  ([`4cbc9e7`](https://github.com/swagner-de/finde_die_zeit/commit/4cbc9e7c6e263ae9e641097770e306848be74cc8))


## v1.2.0 (2024-12-07)


## v1.1.3 (2024-12-07)


## v1.1.2 (2024-12-07)


## v1.1.1 (2024-08-15)


## v1.1.0 (2024-06-04)


## v1.0.1 (2024-03-05)


## v1.0.0 (2024-03-05)

- Initial Release
