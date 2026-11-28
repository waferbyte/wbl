# Accepted first-release policies

Component licensing: ../LICENSING.md. Product resource planning allowances and best-effort technical support without SLA have owner approval. No response deadline, 24/7 coverage, bounty, universal performance or long-term-backport guarantee is offered. Separately paid support requires separately agreed terms; statutory rights and upstream licences remain unaffected.

Current correspondence supplied by owner: siliconlegis@gmail.com. Use the support/security routing confirmed by the owner in the release accompaniment. A correspondence address or signing UID alone does not prove a monitored security-reporting role. Reports should include SDK/archive identity, versions, host, target/profile, doctor JSON, exact command and a minimal reproduction. Omit credentials, private signing material and unnecessary personal/proprietary data. Security reports belong in a confirmed private channel; no public exploit or third-party testing authorization is implied.

Qualified host remains Ubuntu 22.04.5 Linux x86-64. Targets are hosted Linux, UEFI and freestanding x86-64; firmware/object files are not hosted executables. Editor profile, GDB and firmware/native prerequisites are optional and separately acquired. No new platform, single-context concurrency or automatic hash update on Save is supported. Wheel-and-Spoke remains experimental and excluded.

| Workflow | Accepted RAM / free working-storage planning allowance | Recommended RAM / storage |
| --- | --- | --- |
| Minimal hosted | 2 GiB / 1 GiB beyond OS | 4 GiB / 4 GiB |
| Editor | 4 GiB / 2 GiB beyond CLI and OS | 8 GiB / 6 GiB |
| Hosted debugging | 2 GiB / 1 GiB beyond CLI | 4 GiB / 4 GiB |
| UEFI execution/debug | 4 GiB / 4 GiB | 8 GiB / 8 GiB |
| Freestanding development | 2 GiB / 2 GiB | 4 GiB / 6 GiB |
| Native embedding | 2 GiB / 2 GiB | 4 GiB / 6 GiB |

These are planning allowances, not validated universal minima or performance guarantees. Optional source builds and application workloads require additional resources. The measured runtime limits remain in RESOURCE_LIMITS.md. Program-specific context size/alignment must be queried; no historical hardcoded size may be reused. Prior VM performance observations, including approximately 8.1% live-view scalar and 5.2% large-copy regressions, remain disclosed observations rather than erased results or an SLA.
