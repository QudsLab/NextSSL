# Release channels: what exists and what could follow

Published packages (13 channels, how each is published): [REGISTRY_SETUP.md](REGISTRY_SETUP.md); install commands: [README](../README.md).

Not published yet (the name `nextssl` was free on 2026-12-10):

| Language / platform | Registry | Package form |
|---|---|---|
| Swift / iOS / macOS | Swift Package Manager (GitHub) | XCFramework binary target |
| Objective-C / iOS | CocoaPods | XCFramework |
| Android | Maven Central (AAR) | native libraries per ABI |
| R | CRAN | C package (manual review) |
| Julia | General registry | JLL binary package (pull request) |
| C / C++ | vcpkg, Conan Center | port / recipe (pull request) |
| macOS / Linux command line | Homebrew | own tap first |
| Linux | GitHub container registry | image with a command-line tool |

Not checked yet: Nimble (Nim), opam (OCaml), Hackage (Haskell), CPAN (Perl), dub (D), conda-forge, Zig packages.
