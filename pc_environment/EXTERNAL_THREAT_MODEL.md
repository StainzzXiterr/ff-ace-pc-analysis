# External Threat Model — Separate-Process Observation vs the Four Proven Causes

Scope: analysis of which detection surfaces a stock-guest + external-observer architecture interacts with, on the PC emulator. This document is a threat-model chapter, not a guide to building such a tool. It contains no instructions for reading another process' memory, injecting input, or modifying the game.

## 1. The four proven causes (from Lixense)

| # | Cause | Where the detector lives | What it reads |
|---|---|---|---|
| 1 | Modified `base.apk` file hash | `libanogs` `FUN_00241b44` via dispatcher `FUN_0024267c`; `libanort` file-checksum routines (Lixense `sub_5B87C`, not mapped in this build) | The on-disk APK / mapped module segments |
| 2 | Re-signed certificate | `libanogs` `AnoSDKOnRecvSignature` → `FUN_000f0d0c` with `CertMD5`/`TSS_SDK_SIGDATA`; `libanort` native v2 signing-block parse (Lixense `sub_851D8`, not mapped in this build) | The APK file on disk and game-supplied signature bytes |
| 3 | Inline `.text` changes | `libanogs` reason vocabulary + mapped-segment checksum dispatch; `libanort` ELF section walker (Lixense `sub_F368E`, not mapped in this build) | Live mapped code pages vs on-disk bytes / section hashes |
| 4 | `libanort` self-modification | `libanort` guard layer: 64-region initialiser `FUN_000e237c`, raw SVC bank (109 SVCs), `kill(getpid(), 9)` wrappers `FUN_0011a7c4` / `FUN_0011a870` | `libanort`'s own `.text` and guard state |

For sources and excerpts see `../analysis/libanogs/notes/04_detection_targets.md`, `../analysis/libanogs/notes/06_self_protection.md`, `../analysis/libanort/notes/05_kill_chain.md`, and `../analysis/libanort/notes/06_self_protection.md`.

## 2. The common property: all four are in-guest, in-process checks

Each detector compares something the **game process itself can reach** against an expected value:

- cause 1 opens or maps the APK from the guest filesystem and computes a checksum;
- cause 2 parses the APK's v2 signing block and/or consumes the signature the game passes in;
- cause 3 compares live code pages with the on-disk file or hashes ELF sections;
- cause 4 checksums `libanort`'s own text and terminates the process on mismatch.

None of the four reads a host-side state. None of them enumerates "processes outside me". On the emulator they see the guest Linux process tree, guest `/proc`, guest memory, guest files — the world reflected in `EMULATOR_TRANSLATION.md`.

## 3. The external architecture

Two variants appear in the public discussion, both keeping the game installation and process **stock**:

**A. Android separate process (Lixense's mobile case).** The observer is another Android app/process observing pixels (MediaProjection) and injecting input through an accessibility service or elevated input device. It never touches Free Fire's APK, certificate, or memory. Nothing inside Free Fire's process changes.

**B. PC emulator host-side observer.** Free Fire runs stock inside the guest. A host-side process on Windows can observe the guest's memory through the hypervisor boundary. The guest's ACE libraries inspect guest state; they have no static path to host process state.

## 4. Surface-by-surface analysis

| Proven cause | Input it reads | Stock guest + external observer | Why |
|---|---|---|---|
| 1. APK hash | On-disk APK / mapped module bytes | No difference to report | The APK installed in the guest is untouched. |
| 2. Certificate | APK v2 signing block / signature bytes | No difference to report | The certificate is untouched. |
| 3. Inline `.text` modification | Live code pages vs on-disk bytes, ELF section checksums | No difference to report | No code page in the guest is modified by an external observer. |
| 4. `libanort` self-protection | `libanort` own `.text`, guard state | No difference to report | `libanort` is byte-identical to its disk form; nothing in its guard layer is altered. |

The four proven causes are **cleared** in the precise sense that the four detectors have no observable difference: the observed process is stock. This is the conclusion Lixense reaches on the mobile side ("that is the only shape that clears all four proven ban causes at once"), applied to the PC-side boundary.

## 5. What the external architecture does NOT clear

This is where the analysis must stay honest. Lixense's other static findings and the rest of ACE's surface are not limited to those four causes:

- **Other scanners in `libanogs`/`libanort`.** The reason vocabulary in `FUN_0025bc4c` includes scan states, emulator, root, and debugger telemetry (`|emulator_name=`, `mt2_no_root`, `name=%s|rate=%.2f|is_root=%d`, `debugger=%s`, `debugger:%s`). Whether a host-side observer leaves any guest-visible trace (for example through emulator configuration or guest properties) is outside the four causes and was not evaluated here.
- **Server-side correlation.** Reports leave through the game callback (`tss_sdk_send_data_to_svr`) and through `libanort`'s own network primitives. A stock client still sends its normal reports; the question of whether an external observer changes any reported value is a runtime question this static pass did not test.
- **Host/emulator telemetry.** BlueStacks itself and any Windows-side monitoring were not analysed. The threat model covers the two ACE libraries only.
- **Behavioural / game-state detection.** Any anti-cheat that compares gameplay statistics or replay data on the server is outside the static surface of these two libraries.

## 6. The external architecture's own trade-off

Lixense already states the mobile trade-off: pixel vision plus gesture injection is not memory ESP or memory aim. On the PC emulator the host boundary lets an observer see guest memory that a phone-side accessibility tool cannot, which is why the PC variant is a distinct threat model. Neither variant is shipped, described, or endorsed by this repository.

For this repo the takeaway is narrower: **because the four proven causes are in-guest checks against guest state, any architecture that leaves the guest untouched presents no input to them.** That is an architectural property of the detectors, not a claim that no other detection exists.

## 7. Open questions

- Which of the other telemetry fields (`emulator_name`, `is_root`, `debugger`) are actually populated on the emulator build and whether they differ between a mobile and PC client.
- Whether the server expects a specific report cadence and how absent or anomalous reports are treated.
- Whether the PC emulator's guest exposes anything host-specific in `/proc` or properties that `libanort`'s indexed scanners key on.
- Whether the PC build's `libanort` (newer, 35 exports) adds guest-visible checks that the four-cause taxonomy does not cover — the `xx*` trampolines, the 64-region initialiser, and the indexed string tables are the areas with the least static coverage in this pass.
