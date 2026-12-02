Installer source code for Patched MS Acc.

## License

The original source code of PatchedMSACC is distributed under the GNU General Public License v3.0 (GPL-3.0), to the extent that applicable copyright rights exist.

PatchedMSACC was developed using AI-assisted programming.

Microsoft-owned binaries and their underlying proprietary code are not covered by this license. All applicable third-party rights are reserved by their respective owners.

Please preserve attribution to the original PatchedMSACC project and its contributors.

## Adapter provenance

The installer checks the packaged adapters against release SHA-256 digests. To package locally rebuilt `fiv_adapter.dll` files, pass `--adapter-hashes` with an independently reviewed JSON object mapping `x86` and/or `x64` to the SHA-256 digests of the approved rebuilds. Place the binaries under `payloads/x86` or `payloads/x64` in the tree supplied to `--adapters`. The approval file must come from the trusted rebuild or review, independently of the payload directory. The flag only overrides the adapter digests. The original Windows binaries, patched service and OnlineId images, signed PPCRL configuration, and avatar worker still use the installer's pinned digests.
