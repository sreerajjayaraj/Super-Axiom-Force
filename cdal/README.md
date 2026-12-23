# Super Axiom Force CDAL r48

**The core and targeting checks fail on Steam 1.0.0.4090.** The Release build reproduces the r48 preview for Steam 2.07.01 (1.0.0.4014). Use the mapped results below when evaluating the updated game.

| Check | Result on 1.0.0.4090 |
| --- | --- |
| Published CDAL requirements | 119 of 119 distinct IDs available across seven features |
| Offline CTest suite | Patch writer and public core contract tests passed |
| Mapped hooks | All 22 registered together. Removal preserved the original instruction spans. |
| Core initialization | Refused during the range, limit and pull constructor check. The limit initializer no longer matches the expected argument layout before the store. |
| Targeting | The independent identity test refused role 113, `HitArrayGrow`, and returned a zero filter. |
| Straight Pull, targeting and tether gameplay | Unverified. The integrated test stopped before enabling these paths. |

The hook test checks whether CDAL can place and remove callbacks. The [core plan](source/src/SuperAxiomForce/CorePlan.h) and [targeting roles](source/targeting/src/TargetingRoles.h) also check how the game uses those sites. Both need new evidence before enabling the affected features. After those checks pass, add independent 4090 expectations to the integrated test. The historical assertions cover 3850, 3999 and 4014.

## Source history

The r48 preview verifies the range relay and its destination. This publication adds portable SDK selection, CTest registration, a public ID check and independent targeting diagnostics when the core refuses. See [the feature list](features.json) and [the test sources](verification/).

Original Super Axiom Force by Bambozu. CDAL preview maintained by sreerajjay.

## Build and check

This folder contains source and tests. The original standalone trees remain separate. Use Windows x64, Visual Studio 2026 with the C++ workload, and the [official CDAL SDK 0.9.0](https://github.com/cdal-dev/CDAL/releases/tag/v0.9.0). The reference build used MSVC 19.52.37032, Windows SDK 10.0.26100.0 and CMake 4.3.1. See [SDK input hashes](sdk-inputs.sha512) and [source checksums](checksums.sha512).

Run these commands in PowerShell from this `cdal` directory. Set `CDAL_SDK` to the extracted SDK, `GAME_BIN` to the game's bin64 folder, and `CATALOG` to the full path of the matching official .cdal file. Use a new build directory. Keep catalog snapshots separate when comparing releases.

```powershell
cmake -S source -B build -G "Visual Studio 18 2026" -A x64 -DSAF_CDAL_VERIFY=ON
cmake --build build --config Release --parallel 5
Get-FileHash .\build\Release\SuperAxiomForce-cdal.asi
Copy-Item -LiteralPath "$env:GAME_BIN\cdal.dll" -Destination .\build\Release
ctest --test-dir build -C Release --output-on-failure
```

The reproduced `SuperAxiomForce-cdal.asi` has SHA-256 `b6f57d689f0751ac0a5f0141825eb70b5f9bdc6d1607df37f2a3bf5331717b3f`. The test executables use the installed official runtime copied into the build directory. For the optional ID check, use Python with `pefile` and the SDK's `cdal_tools`. Run only against a trusted local game executable.

```powershell
$env:PYTHONPATH = "$env:CDAL_SDK\python"
$image = Join-Path $env:GAME_BIN 'CrimsonDesert.exe'
$data = (New-Item -ItemType Directory -Path .\build\CDAL).FullName
$db = (Copy-Item -LiteralPath $env:CATALOG -Destination $data -PassThru).FullName
python -B .\verification\check_ids.py $image $db .\features.json
.\build\Release\saf-cdal-mapped-image.exe $image $data
.\build\Release\saf-cdal-integrated.exe $image $data
```

The integrated test returns a failure when either native group refuses. It creates temporary configuration files under the working directory. Run it from a development checkout.

## Verification inputs on 23 December 2026

The installed catalog and the [December 22 data release](https://github.com/cdal-dev/CDAL/releases/tag/data-1.0.0.4090) gave the same results for this source. Both catalogs match the executable timestamp and image size. Tests ran in isolated processes with private data directories. No game session was launched.

| Input | SHA-256 |
| --- | --- |
| Steam CrimsonDesert.exe 1.0.0.4090 | `0b51531ccd56e3699c6aee3101171ca3379a506ed5857308c35d35fb7859fe1e` |
| CDAL runtime 0.10.0 | `b9feb3c899110b9e6b9fbd7b2c0d1a3711bc24849c5b6f33aec740742440a127` |
| Installed 4090 catalog | `760d0df85d68f3e8206fce1ad16ccd80fc87d4a146b8a1d1c1cddfc053a75764` |
| December 22 catalog | `7f0710d3a6a3675a4828a9e3c23abc8796681dea4d5d175b2074652ba156209c` |

[Enrollment reference](https://github.com/cdal-dev/CDAL/tree/f488533e8ac6485386403a5ba81ead80e391cd68/db/mods). The ID check reads the published feature names and symbols. The mapped tests also check the game's instructions and the relationships between them.

## Dependencies

CDAL supplies the shared runtime and hook API. See the [license](CDAL-LICENSE.txt) and [third-party notices](CDAL-THIRD-PARTY-NOTICES.md). The optional [Crimson Mod Menu](https://github.com/dofo7777/Crimson-Mod-Menu) integration uses the included 1.2.0 API headers and their [MIT license](source/src/cmm/CRIMSON-MOD-MENU-LICENSE.txt).
