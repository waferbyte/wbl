# Dependency license, authenticity and maintenance boundary

Assessment date: 2026-11-26. This is a bounded technical review of selected inputs,
official maintenance policies and vendor updates, not a vulnerability-free guarantee,
legal opinion or commercial distribution approval. Recheck before public delivery.

Ubuntu22.04 LTS has standard security maintenance through May2027:
https://ubuntu.com/about/release-cycle. Ubuntu supplies vendor backports; compare
package revisions and Ubuntu notices, not only the apparent upstream version.
Upstream Python3.10 reached end of support on2026-10-01
(https://peps.python.org/pep-0619/). The selected Ubuntu python3.10
3.10.12-1~22.04.18 is obtained through Canonical's authenticated update repositories;
unpatched upstream3.10 is not an equivalent supported delivery route. The same
vendor-revision distinction applies to libc2.35, GDB12.1 and the other Ubuntu tools.
Do not claim unrestricted support for every Linux distribution or mirror snapshot.

Go1.27.4 is the official security/bug-fix release dated2026-11-10, with Go's two-major
maintenance policy: https://go.dev/doc/devel/release. Node26.13.1 is the selected LTS
line: https://nodejs.org/en/about/previous-releases. These are source-build-only
prerequisites. npm's exact locked131-package graph was freshly acquired with integrity
checks and scripts disabled; a fresh registry audit reported zero advisories on the
assessment date. That point-in-time result cannot establish future absence of flaws.

QEMU11.1.3 is the official stable source plus one identified upstream TCG fix.
Official GPG authentication and byte-identical independent reconstruction preserve
source provenance; they do not establish a security warranty for a modified emulator.
https://www.qemu.org/docs/master/system/security.html explicitly limits TCG guest
isolation. Trusted development workloads only. Keep optional custom-emulator
maintenance and requalification explicit; no silent replacement by a different QEMU.

Electron supports its latest three stable majors and the latest minor of each:
https://www.electronjs.org/docs/latest/tutorial/electron-timelines.
The historical VSCodium editor was superseded. Current VSCodium1.143.17232 passed
compatibility but embeds Electron43.7.7, outside the selected maintained43.8 minor.
Current Microsoft Code1.148.0 uses43.8.10, vendor build16052126, while upstream
43.8.13 exists. The selected profile follows current Microsoft stable on maintained
43.8; newer upstream patches are a recorded limitation, not silently claimed present.
Electron43 support is scheduled to end2027-01-05. Revisit the editor at that boundary.
https://code.visualstudio.com/updates/v1_148 is the vendor release authority.

No external editor/emulator/Go/Node/OS binary is bundled in the SDK. Selected delivery
uses authenticated OS packages, official upstream archives or end-user reconstruction.
Typical licenses: Python PSF and bundled notices; glibc LGPL-2.1-or-later; glib LGPL;
zlib Zlib; GCC GPL-3.0-or-later with applicable runtime exceptions; binutils/GDB/GRUB
GPL-3.0-or-later; NASM BSD-2-Clause; OVMF BSD-2-Clause-Patent and per-file notices;
QEMU GPL-2.0 with per-file/ROM exceptions; Go BSD-3-Clause/PATENTS; Node MIT and
bundled third-party notices. Microsoft Code has proprietary Microsoft terms, even
though upstream editor source is MIT. Preserve exact supplied copyright files,
licenses, notices and applicable corresponding-source availability. This summary
is not a substitute for per-package/per-file review or permission to redistribute.

A later dependency pack must account for all package/ROM licenses, source and notice
obligations, encryption/export issues where applicable, support maintenance and owner
approval. No binary third-party pack is authorized here. Offline sparse APT mirrors
retain original signed metadata and exact package bytes; copying remains subject to
those licenses. The selected current source and protected original custom-QEMU
provenance remain preserved for later review and defensive-publication assessment.

Integrity (matching bytes), upstream publisher authentication, Waferbyte publisher
authentication and licensing are separate. This SDK candidate and handover remain
unsigned local artifacts. No private keys, signing identity or public publication was
created. Legal/commercial approval, Waferbyte signing and defensive-disclosure scope
remain separate owner decisions; do not present technical qualification as approval.
