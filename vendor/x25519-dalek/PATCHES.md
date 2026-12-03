# X25519 2.x compatibility with patched Curve25519

Source: crates.io x25519-dalek 2.0.1, upstream revision
`4ac84dd0668b1d2e51654fcdffe4ae6a687bef00`. The upstream archive SHA-256 is
`c7e468321c81fb07fa7f4c636c3972b9100f0346e5b6a9f2bd0603a52f7ed277`.

BoringTun 0.7.1 still uses the 2.x API and its rand_core 0.6 types. Keep that
API and resolve the underlying curve implementation to curve25519-dalek 5.1
or later, which contains the fix for RUSTSEC-2026-0620. No locally implemented
curve arithmetic. An unused nightly benchmark cfg was removed. Remove this compatibility copy once all consumers move to
upstream X25519 3.x.
