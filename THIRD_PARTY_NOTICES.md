# Third-party components and provenance

| Component | Relationship | License/source |
| --- | --- | --- |
| Xposed API 82 | Compile-only JAR, not packaged implementation | [XposedBridge](https://github.com/rovo89/XposedBridge), Apache-2.0; build script pins commit and SHA256. |
| LSPosed | Required separately on the test phone; not redistributed here | [LSPosed](https://github.com/LSPosed/LSPosed), its upstream license applies. |
| Haku chestnut artwork | Reused from the Haku family | Haku project artwork, included with this MIT source distribution. |
| Frida Core / Gum / haku-server | Optional separately built daemon | Preserve upstream COPYING and dependency notices; see [server distribution details](docs/SERVER.md). Not relicensed by Haku Android's MIT license. |
| BlackDex | Separate maintained fork; no native backend linked into this APK | [CodingGay/BlackDex](https://github.com/CodingGay/BlackDex), Apache-2.0, with its original bundled component notices. |

The owned fixture source and its encoded DEX build outputs are test inputs created for this repository. Runtime exports and signing keys are not source dependencies and must stay out of commits.
