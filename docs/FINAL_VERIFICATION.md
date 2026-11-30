# Verify before execution

The signed final01 SDK is public. Follow the [installation and authentication walkthrough](../README.md#install-wbl-and-run-your-first-program). The documents embedded in the frozen archive describe its earlier packaging checkpoint.

For public acquisition, provision independently trusted Ubuntu GnuPG first. Establish the full genuine primary fingerprint through independent owner channels, verify the detached signature on sdk-manager-next.py using OS GnuPG before executing downloaded Python, then use its verify-release command on canonical RELEASE.json, its detached signature, the public certificate and authenticated key policy. The root README contains the complete bootstrap sequence. Do not execute an unverified downloaded bootstrap script as a trust substitute. A package, signature and replacement key from one compromised site do not independently establish publisher identity.

After authentication, sdk-manager.py install rechecks the authenticated archive digest, validates bounded members and publishes a new installation without overwrite. Offline verification uses the supplied trusted certificate/policy and trusted clock; it cannot discover an unknown later revocation or newer release. A historical signature does not prove currentness or safety.
