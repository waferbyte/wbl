# Verify before execution

This final01 package is unsigned private staging until the owner supplies genuine production certificates/signatures and completes release gates. Checksums alone are integrity observations. The intended release uses OpenPGP Ed25519/SHA-256, owner-only signing, a three-year certification primary, one-year signing subkey and 90-day manifest validity. There is no built-in production fingerprint or active trust root.

For public acquisition, provision independently trusted Ubuntu GnuPG first. Establish the full genuine primary fingerprint through independent owner channels, verify the detached signature on sdk-manager-next.py using OS GnuPG before executing downloaded Python, then use its verify-release command on canonical RELEASE.json, its detached signature, the public certificate and authenticated key policy. The separately delivered owner/website instructions contain the complete bootstrap sequence. Do not execute an unverified downloaded bootstrap script as a trust substitute. A package, signature and replacement key from one compromised site do not independently establish publisher identity.

After authentication, sdk-manager.py install rechecks the authenticated archive digest, validates bounded members and publishes a new installation without overwrite. Offline verification uses the supplied trusted certificate/policy and trusted clock; it cannot discover an unknown later revocation or newer release. A historical signature does not prove currentness or safety.

For private development, an explicitly owner-authenticated local artifact/hash handover can establish local development authority before production signing. This is not public publisher authentication. Keep private staging files off public download pages.
