# recipe-session

`recipe-session` defines generic recipe-backed ingress/egress contract primitives.

This crate intentionally does not parse bytes, open sockets, implement cryptography,
or know about NodePlan. It only validates the contract shape that later layers can
use to negotiate and lock recipe-backed session streams.

Core responsibilities in this pass:

- participants and roles
- recipe references
- recipe/path manifest hashes
- ingress/egress path permissions
- session limits
- receipt policy placeholders
- security policy placeholders
- deterministic canonical contract material

## Releasing

1. Set `version` in Cargo.toml. In CHANGELOG.md give its entry a date: `## <version> (YYYY-MM-DD)`. Commit and push.
   This publishes nothing, on `main` or on another branch.
2. `git tag v<version> && git push origin v<version>` on that commit. **This publishes.** CI
   (.github/workflows/ci.yml) runs the tests and clippy, compares the tag with Cargo.toml and CHANGELOG.md, and
   publishes that version to crates.io.

If it stops half way, choose "Re-run failed jobs": what is out already is skipped. Any commit can be tagged, so an older
line is released from its own branch.
