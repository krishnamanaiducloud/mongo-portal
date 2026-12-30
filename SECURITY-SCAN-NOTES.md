# Security review for mongo-portal-helm 0.0.15

Automated release evidence review on December 30, 2026. Recheck by January 28, 2027. No human attestation or suppression is implied. Original reports and CycloneDX inventories are retained in local release evidence.

## production2

Manifest `sha256:02f47d67189216f09248b8b12bcf1f0b21f9fab67c4e829966cf5492143f525b`. Trivy 0.77.0 at 2026-12-30T12:41:33.296240804-06:00 with database 2026-12-29T19:07:49.010187878Z found [0, 0, 0] (vulnerability, misconfiguration, secret). Grype 0.124.0 at 2026-12-30T12:41:38.661052079-06:00 with database 2026-12-30T06:20:26Z reported [0, 0, 0] (image, SBOM, all layers). CycloneDX has 1266 components.

## debug2

Manifest `sha256:032df428c846d684ad306578e271628c9bbec0e7110db25d735dc8c675940da4`. Trivy 0.77.0 at 2026-12-30T12:41:55.55324889-06:00 with database 2026-12-29T19:07:49.010187878Z found [0, 0, 0] (vulnerability, misconfiguration, secret). Grype 0.124.0 at 2026-12-30T12:42:05.3865246-06:00 with database 2026-12-30T06:20:26Z reported [7, 7, 7] (image, SBOM, all layers). CycloneDX has 2380 components.

| Advisory | Package/version | Severity | Fixed version | Applicable? | Evidence | Action | Status |
|---|---|---|---|---|---|---|---|
| [CVE-2026-152923](https://github.com/sqlite/sqlite/commit/3504ed01978e059f6cdc1610d91e6ce77b59cd2b) | sqlite-libs 3.55.0-r0 | Medium | upstream commit | no | Prevent an fts5 cursor that is already at EOF from being  passed to an auxiliary function.  Upstream patch SHA256 4830e2ce627094be922e9f6ecb76eebd2bfa0cd7b380bb9082512959c3e95cce. Debug library, identical to the ABI and regression tested build, SHA256 3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b. | Retest library after any base or patch change | NOT AFFECTED |
| [CVE-2026-154739](https://github.com/sqlite/sqlite/commit/2f98790dd224128726c92a5771334d50fbab5f3a) | sqlite-libs 3.55.0-r0 | High | upstream commit | no | Address another heap buffer overflow in fts5.  Upstream patch SHA256 0a0e696633ed80f934a94b218636d4f70d02eb590c64a2601f0621007e4aa126. Debug library, identical to the ABI and regression tested build, SHA256 3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b. | Retest library after any base or patch change | NOT AFFECTED |
| [CVE-2026-154740](https://github.com/sqlite/sqlite/commit/2e21a28e8d6f579abceae3e995797a866e83356e) | sqlite-libs 3.55.0-r0 | High | upstream commit | no | Fix a buffer overflow in fts5 when merging prefix indexes.   Upstream patch SHA256 104d79ae121b5c9736413ecf684a8fbcd7ac81f7969617983434aeb9f69cc1c0. Debug library, identical to the ABI and regression tested build, SHA256 3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b. | Retest library after any base or patch change | NOT AFFECTED |
| [CVE-2026-154741](https://github.com/sqlite/sqlite/commit/028c36f0c9d947aae67fe00aa37b7464c6596d7a) | sqlite-libs 3.55.0-r0 | Medium | upstream commit | no | Use sqlite3_result_pointer() and sqlite3_value_pointer() to  pass cursor pointers to fts5 auxiliary  Upstream patch SHA256 e3b32a94be1f904b073bf45bd0dbac19dab23658bd010dc464d67e19dced9efb. Debug library, identical to the ABI and regression tested build, SHA256 3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b. | Retest library after any base or patch change | NOT AFFECTED |
| [CVE-2026-154742](https://github.com/sqlite/sqlite/commit/2e21a28e8d6f579abceae3e995797a866e83356e) | sqlite-libs 3.55.0-r0 | Medium | upstream commit | no | Fix a buffer overflow in fts5 when merging prefix indexes.   Upstream patch SHA256 104d79ae121b5c9736413ecf684a8fbcd7ac81f7969617983434aeb9f69cc1c0. Debug library, identical to the ABI and regression tested build, SHA256 3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b. | Retest library after any base or patch change | NOT AFFECTED |
| [CVE-2026-157324](https://cveawg.mitre.org/api/cve/CVE-2026-157324) | busybox 1.38.0-r4 | High | no version listed by scanner | no | The CNA identifies httpd. The BusyBox binary lists 219 applets. httpd is absent from the compiled applet list. Binary SHA256 1659f900713a72080aa40d8ecf29cb9428f292b8762c4521dab2481506236964. | Recheck busybox --list on any package change | NOT AFFECTED |
| [CVE-2026-157325](https://cveawg.mitre.org/api/cve/CVE-2026-157325) | busybox 1.38.0-r4 | Medium | no version listed by scanner | no | The CNA identifies wget. The BusyBox binary lists 219 applets. wget is absent from the compiled applet list. Binary SHA256 1659f900713a72080aa40d8ecf29cb9428f292b8762c4521dab2481506236964. | Recheck busybox --list on any package change | NOT AFFECTED |

## Chart and source checks

Unfiltered Trivy chart findings include KSV-0020, KSV-0021, KSV-0110, KSV-0125. KSV-0125 flags the publisher’s Docker Hub repository. The release procedure requires checking the manifest against the published Cosign key. No trust list or scanner defaults were changed.

KSV-0020 and KSV-0021 flag unspecified numeric IDs. The charts allow a platform-assigned identity. The live test uses non-root processes. Restrict admitted UIDs and GIDs through the namespace policy where required.

KSV-0110 reflects rendering into the default namespace. Live tests install in a named namespace.

The old local-uncommitted label could not identify a reproducible revision. Both candidates were built from clean source commit 77ecbdbb43fd7951a8dd18d2b9e7ec7793964d33. The production and debug images use Go 1.27.5 and updated OpenTelemetry, compression, x/crypto and x/net dependencies. The npm audit and govulncheck are clean.
