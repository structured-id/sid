# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.7](https://github.com/structured-id/sid/compare/sid-crypto-v0.1.6...sid-crypto-v0.1.7) - 2026-12-21

### Added

- *(storage)* one approved disclosure per Binding, committed by its evidence owner ([#1152](https://github.com/structured-id/sid/pull/1152))

## [0.1.6](https://github.com/structured-id/sid/compare/sid-crypto-v0.1.5...sid-crypto-v0.1.6) - 2026-12-16

### Added

- *(authn)* sign ID tokens with RS256 as agreed at client registration ([#1123](https://github.com/structured-id/sid/pull/1123))

## [0.1.5](https://github.com/structured-id/sid/compare/sid-crypto-v0.1.4...sid-crypto-v0.1.5) - 2026-12-10

### Added

- *(work)* report the installation Work holder to the host's platform ([#1047](https://github.com/structured-id/sid/pull/1047))

## [0.1.4](https://github.com/structured-id/sid/compare/sid-crypto-v0.1.3...sid-crypto-v0.1.4) - 2026-11-23

### Fixed

- *(deps)* move sid-crypto to rsa 0.10.0 ([#753](https://github.com/structured-id/sid/pull/753))

## [0.1.3](https://github.com/structured-id/sid/compare/sid-crypto-v0.1.2...sid-crypto-v0.1.3) - 2026-11-21

### Other

- *(deps)* bump the cargo group with 11 updates ([#720](https://github.com/structured-id/sid/pull/720))

## [0.1.2](https://github.com/structured-id/sid/compare/sid-crypto-v0.1.1...sid-crypto-v0.1.2) - 2026-11-13

### Other

- *(deps)* bump the cargo group with 8 updates ([#623](https://github.com/structured-id/sid/pull/623))

## [0.1.1](https://github.com/structured-id/sid/compare/sid-crypto-v0.1.0...sid-crypto-v0.1.1) - 2026-10-28

### Fixed

- *(http)* let the host select the TLS backend ([#233](https://github.com/structured-id/sid/pull/233))

### Other

- release sid-crypto ([#231](https://github.com/structured-id/sid/pull/231))

## [0.1.0](https://github.com/structured-id/sid/releases/tag/sid-crypto-v0.1.0) - 2026-10-24

### Added

- *(crypto)* [**breaking**] publish shared TLS/JWT adapters ([#230](https://github.com/structured-id/sid/pull/230))
- StructuredID community edition

### Fixed

- *(crypto)* sign and verify JWTs on aws-lc ([#224](https://github.com/structured-id/sid/pull/224))

### Other

- *(deps)* [**breaking**] move to the current RustCrypto, rand and halo2 lines
