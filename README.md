# NemesIIS / DSH / TD / Weaxor — Static IOC Release

This repository contains sanitized indicators derived from a **static-only** analysis of a 36-container malware research set. No sample was executed, no C2 was contacted, and no malware binaries are included here.

## Contents

| File | Description |
|---|---|
| `iocs.csv` | 188 indicators: hashes, URLs, domains, IPs, host paths, registry keys, mutexes, services, exports, and protocol markers |
| `samples.csv` | 39 file records: 36 primary artifacts plus 3 nested files from one bundle archive |

## What is included

- **File hashes (SHA-256)** for the analyzed artifacts, encrypted outer archives, extracted payloads, and drivers.
- **Network indicators** observed as literals in the samples: C2 URLs, bootstrap URLs, ransomware portal/email, downloader URLs.
- **Host indicators**: file paths, registry keys, mutexes, service names, task names, device names, and export names.
- **Cluster and role labels** mapping each sample to one of the analyzed families.

## What is not included

- No malware, archives, documents, or executable content.
- No decrypted payloads, credentials, victim files, packet captures, or memory dumps.
- No analyst usernames, local filesystem paths, hostnames, or internal evidence IDs.
- No claim of actor attribution or victim identity.

## Status meanings

| Status | Meaning |
|---|---|
| `CONFIRMED_STATIC` | The value is a literal file hash, host artifact, export, mutex, service, or protocol marker recovered directly from the file. It has not been validated by execution. |
| `CANDIDATE` | The value is infrastructure or a path/name observed in the file but not contacted or dynamically confirmed. |

`confidence` is `high` or `medium` and reflects how directly the value was recovered and how specific it is.

## Handling notes

- Infrastructure indicators are **candidate** values from static strings. Do not treat them as proof of live infrastructure.
- `dns.aizhan.com` and `www.torproject.org` are legitimate services that appear in the samples; they are not C2.
- Windows paths are malware artifacts, not local analyst paths.
- `RECOVERY INFORMATION.txt`, `dllhostx.exe`, `PhotoFrame.scr`, `WINMM.dll`, `HWAudioOs2Ec.sys`, and `biontdrv.sys` are names abused or referenced by the samples; the names alone are not proof of compromise.
- Hashes are SHA-256 unless the `type` column says otherwise.


## Known static gaps

- **DSH C2 endpoint:** not recovered as a plaintext literal. DSH's C2 is likely supplied by `agent_win.dll` or the encrypted overlays, whose plaintext was not recovered statically. `dns.aizhan.com` is a connectivity/decoy check, not confirmed C2.
- **TD gate:** the host/bootstrap/path/token indicators are present. The local ports and TLS behavior are described in the companion case analysis, not all as separate IOC rows.
- **Rust AV-killer / WINMM:** the driver names, devices, IOCTLs, and status logs are present. The contents of `config_oegzvp.tmp` and the final delivered payload mapping are unresolved.
- **Weaxor:** the note filename, portal, email, C2, and hashes are present. No plaintext file extension was recovered.
- **Attribution:** none. The indicators describe capability and infrastructure observed in the files, not actor identity.

## Method summary

- Static PE/.NET metadata, imports/exports, sections, resources, overlays, strings, and code decompilation.
- YARA validation against the source corpus.
- No dynamic execution.

Use these indicators for defensive hunting and detection engineering. They are provided as-is, without warranty.
