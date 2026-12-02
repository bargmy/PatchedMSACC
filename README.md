# PatchedMSACC adapters

- src/adapter contains the FireFive sign-in adapter and the avatar worker launcher.
- src/worker contains the avatar worker. src/common contains the protocol shared by the adapter and worker.
- src/onlineid contains the Windows OnlineId compatibility bridge source.
- payloads/x86 and payloads/x64 contain the six DLLs pinned by the 0.4.0 installer. Their hashes are in payloads/SHA256SUMS.txt.

Run the following command from this directory with x64 llvm-mingw on PATH.

```powershell
.\build.ps1
```

The script compiles the x64 adapter and worker into build/. The checked-in payloads are the installer-pinned release binaries. The source build does not regenerate the patched Windows DLLs.

## License

The original source code of PatchedMSACC is distributed under the GNU General Public License v3.0 (GPL-3.0), to the extent that applicable copyright rights exist.

PatchedMSACC was developed using AI-assisted programming.

Microsoft-owned binaries and their underlying proprietary code are not covered by this license. All applicable third-party rights are reserved by their respective owners.

Please preserve attribution to the original PatchedMSACC project and its contributors.
