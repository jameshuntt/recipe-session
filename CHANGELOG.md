# Changelog

## 0.1.2 (unreleased)

the library does the same as in 0.1.1. nothing changes for a crate that uses it.

- the tests can be run from the published package. they use `recipe_writer` and `recipes`, and the manifest named them by path only. cargo leaves such a dev-dependency out of the package without a word, so `cargo test` in 0.1.1 as it is on crates.io does not compile. both have a version now.
- CI tests the unpacked package as well, and no longer puts copies of the two crates next to the checkout.
- `rust-version` is in the published manifest: 1.85. 0.1.1 has none.
- CI asks for formatting and for clippy with warnings denied. the source was formatted already; clippy's one complaint is about the eight arguments of `locked_contract`, which is published like that and stays.
