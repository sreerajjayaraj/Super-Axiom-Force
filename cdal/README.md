# Super Axiom Force CDAL r49

**2.07.03-r49-cdal-preview** passed offline checks against Steam 2.07.03 (1.0.0.4090) with CDAL 0.10.0. Live startup and gameplay remain unverified.

| Check | Result on 1.0.0.4090 |
| --- | --- |
| Published CDAL requirements | 119 of 119 distinct IDs available across seven features on both catalogs |
| Offline CTest suite | Patch writer and public core contract tests passed |
| Mapped hooks | All 22 registered together. Removal preserved the original instruction spans. |
| Core initialization | The three scalar constructors, 14 native owner profiles and 361 retry witnesses passed. |
| Targeting | One complete profile matched, including the shared grow relay, capacity and release paths, 11 member offsets and both query-filter stores (0x71). |
| Straight Pull | In synthetic callback contexts only the ordinary pull suppressed rotation. The obstacle correction and unrelated caller retained their angular inputs. |
| Integration | The mapped core, targeting, obstacle and tether groups activated. Disable restored all 12 patch spans byte for byte. |

The [core plan](source/src/SuperAxiomForce/CorePlan.h) checks the limit key computed by the new subtraction instruction and retains the direct-key layout. The range profile verifies both jump destinations. The [targeting checks](source/targeting/src/TargetingRoles.h) require the range and resize calls to share the relay to the published grow function on the new layout. Runtime selection uses the native contracts. Only the integrated test uses stock PE fingerprints to select independent expectations.

## Source history

[The r48 preview](https://github.com/sreerajjayaraj/Super-Axiom-Force/blob/cbae95b8db4a21183995203affe1691feb4a9efe/cdal/README.md) for 1.0.0.4014 refused the changed limit initializer and grow owner on 1.0.0.4090. The r49 tests retain expectations for 3850, 3999 and 4014. The archived 3850 image also passed the mapped and refusal tests. See [the feature list](features.json) and [the test sources](verification/).

The 119 public requirements are unchanged. Updated data can relocate those symbols. The mod still checks constructor instructions, owner profiles and the targeting call graph. Changed behavior may require new code. The 3999 and 4014 profiles were retained without a fresh run on those game images.

For a live check, acquire and release a target, pull normally with Straight Pull enabled, test a blocked pull and check tether and range behavior. Use only one edition at a time. Existing settings remain applicable.

Original Super Axiom Force by Bambozu. CDAL preview maintained by sreerajjay.

## Build and check

This folder contains source and tests. The original standalone trees remain separate. Use Windows x64, Visual Studio 2026 with the C++ workload, and the [official CDAL SDK 0.9.0](https://github.com/cdal-dev/CDAL/releases/tag/v0.9.0). The reference build used MSVC 19.52.37032, Windows SDK 10.0.26100.0 and CMake 4.3.1. See [SDK input hashes](sdk-inputs.sha512) and [source checksums](checksums.sha512).

Run these commands in PowerShell from this `cdal` directory. Set `CDAL_SDK` to the extracted SDK, `GAME_BIN` to the game's bin64 folder, and `CATALOG` to the full path of the matching official .cdal file. Use a new build directory. Keep catalog snapshots separate when comparing releases.

```powershell
cmake -S source -B build -G "Visual Studio 18 2026" -A x64 "-DCDAL_SDK_DIR=$env:CDAL_SDK" -DSAF_CDAL_VERIFY=ON
cmake --build build --config Release --parallel 5
Get-FileHash .\build\Release\SuperAxiomForce-cdal.asi
Copy-Item -LiteralPath "$env:GAME_BIN\cdal.dll" -Destination .\build\Release
ctest --test-dir build -C Release --output-on-failure
```

The reproduced `SuperAxiomForce-cdal.asi` has SHA-256 `1bf777acc69ae3eba0b6d8678c8a8f749fc1aa2c9af3edfd4ed23de06f89c1f7`. The test executables use the installed official runtime copied into the build directory. For the optional ID check, use Python with `pefile` and the SDK's `cdal_tools`. Run only against a trusted local game executable.

```powershell
$env:PYTHONPATH = "$env:CDAL_SDK\python"
$image = (Copy-Item -LiteralPath "$env:GAME_BIN\CrimsonDesert.exe" -Destination .\build -PassThru).FullName
$data = (New-Item -ItemType Directory -Path .\build\CDAL).FullName
$db = (Copy-Item -LiteralPath $env:CATALOG -Destination $data -PassThru).FullName
python -B .\verification\check_ids.py $image $db .\features.json
.\build\Release\saf-cdal-mapped-image.exe $image $data
Push-Location .\build
try {
    .\Release\saf-cdal-integrated.exe $image $data
    if ($LASTEXITCODE) { throw "Integration failed" }
    .\Release\saf-cdal-integrated.exe $image $data --native-refusal
    if ($LASTEXITCODE) { throw "Native refusal checks failed" }
} finally {
    Pop-Location
}
```

The integrated test returns a failure when either native group refuses. It creates temporary configuration files under the working directory. Run it from a private build directory. The refusal run changes only the test process’s private mapping and checks for recovery after restoration.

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
