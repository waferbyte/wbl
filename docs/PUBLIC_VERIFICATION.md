# Authenticate the signed SDK before installation

Compare the full primary fingerprint `337EE58859C68FF3BBAA871F1AF448D251524E3F` on the [Waferbyte website](https://waferbyte.com/docs/wbl-1.2/installation/#publisher-verification) and the [official Waferbyte GitHub record](https://gist.github.com/waferbyte/83d4c4b0ea0dfe0cd2df9d6c353b3cdd). Both provide the public certificate.

From a new course folder, place the release assets together in `delivery/`. Follow the [complete Ubuntu GnuPG bootstrap and install sequence](https://waferbyte.com/docs/wbl-1.2/installation/#publisher-verification). Use independently trusted OS GnuPG and a separate, empty keyring for each check of the manager, policy and SDK archive. Authenticate the helper and policy before executing downloaded Python. Its `verify-release` operation checks the canonical manifest signature, signer, validity, sequence and all five listed payloads. Require `AUTHENTICATED_RELEASE` before installation.

The expected release is `WBL-SDK-2.0.0-stable-1`. Manifest SHA-256 is `30a2153432d4829f468ab622a068c0626283a7c7cc77714a9d8e982e4d284756`. The manifest is valid from 2026-11-28T18:53:57Z through 2027-02-26T18:53:57Z. Retain the highest verified sequence floor and obtain current revocation information from trusted channels. Offline verification only checks the available snapshot.

Install the archive using the digest in the authenticated manifest. The earlier packaging-checkpoint example on the qualified host verified the installed manifest, passed the minimal prerequisite profile and printed `Hi` followed by a newline, with exit status 0 and empty standard error.
