# Dependency Policy

This project treats dependency advisories as release blockers.

## Security Checks

- `cargo audit` must exit successfully. Vulnerabilities require a dependency update or a documented RustSec ignore with a launch-risk justification.
- Informational `cargo audit` warnings may remain only when this file documents the dependency path, impact, and follow-up.
- `cargo deny check` must exit successfully. Warnings are acceptable only when they are reviewed and noted here.
- Lockfile-only updates are acceptable when they move a transitive dependency to a patched version inside the existing semver range.

## v0.3.11 dependency changes

- The minimum `serde_json` version is 1.0.157. This covers the [RawValue recursion advisory](https://rustsec.org/advisories/RUSTSEC-2026-0650.html) in builds where Axum enables that feature.
- The lockfile updates the proxy and ML networking dependencies, including Tokio 1.54.2, rustls 0.23.49, rustls-webpki 0.103.17, URL 2.5.9, root certificates and QUIC dependencies. It also refreshes rustix and pin-project-lite.
- Recognizer configuration uses `yaml_serde` and `libyaml-rs`, replacing `serde_yaml` and its [unmaintained parser](https://rustsec.org/advisories/RUSTSEC-2024-0449.html).
- XLSX detection only checks the extension and ZIP signature. Removing the unused workbook parser removes its ZIP dependency. The PDF build keeps the existing jiff, rayon and time features without the unused chrono integration.

## Remaining warnings

- `paste 1.0.15` remains as an informational unmaintained warning, RUSTSEC-2024-0436, through optional ML NER's `tokenizers 0.23.1` and `macro_rules_attribute 0.2.2`. It is a build-time macro dependency, is not enabled in the default core or release archive features, and has no reported vulnerability in the audit snapshot. Keep this warning under review when updating `tokenizers`.

- `cargo deny check` still reports duplicate `getrandom` versions. The duplicate comes from legacy transitive support dependencies alongside the direct `getrandom 0.4` dependency. This is acceptable for launch while it remains a warning and has no active advisory.

## Verification Snapshot

On 2026-12-13, local `cargo audit --json` reported zero vulnerabilities and
one informational warning for paste. `cargo deny --locked check` passed
advisory, license, source and ban checks with the duplicate warning above.
The RustSec database held 1,641 advisories at revision
`9af89d8dc6de67777f9d58b78106c8add835ea2b` (2026-12-11).
No advisory is ignored.

The [dependency workflow](../.github/workflows/dependencies.yml) runs daily,
on demand, on pull requests, on main and before archive builds. Check the
latest run before tagging a release.
