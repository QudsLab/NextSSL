# Release channels (package registries)

State of this plan: 2026-12-10; what is published and how: REGISTRY_SETUP.md. "Name" = whether `nextssl` is free on the registry (HTTP check of the registry API).
Every channel is fed from the GitHub Actions release (no local publish). Registries marked "OIDC" support
trusted publishing from GitHub Actions, so no password or token is stored in the repo.

| Language / platform | Registry | Install command | Name `nextssl` | Package form | OIDC |
|---|---|---|---|---|---|
| Rust | crates.io | `cargo add nextssl` | free | source crates | yes |
| Python | PyPI | `pip install nextssl` | **held by QudsLab** (0.0.0.dev1) | wheels (cffi/ctypes over the C ABI) | yes |
| JavaScript / TypeScript, Node, Next.js, React, Vue, browser | npm | `npm i nextssl` | free | wasm + JS/TS wrapper (works in Next.js server and client) | yes |
| Deno / Bun / JS | JSR | `deno add jsr:@qudslab/nextssl` | scope free | same wasm package | yes |
| PHP (Laravel, Symfony, WordPress) | Packagist (Composer) | `composer require qudslab/nextssl` | free | PHP FFI over the shared library | GitHub webhook |
| C# / .NET / Unity | NuGet | `dotnet add package NextSSL` | free | P/Invoke + native runtimes | yes |
| Java / Kotlin / Android | Maven Central | `io.github.qudslab:nextssl` | free | JNI/Panama jar + native libs, Android AAR | token |
| Go | Go modules (GitHub) | `go get github.com/QudsLab/NextSSL/go` | n/a | cgo package | none needed |
| Swift / iOS / macOS | Swift Package Manager (GitHub) | `.package(url: "https://github.com/QudsLab/NextSSL")` | n/a | XCFramework binary target | none needed |
| Objective-C / iOS | CocoaPods | `pod 'NextSSL'` | free | XCFramework | token |
| Ruby | RubyGems | `gem install nextssl` | free | ffi gem | yes |
| Dart / Flutter | pub.dev | `dart pub add nextssl` | free | dart:ffi + Flutter plugin | yes |
| Elixir / Erlang | Hex | `mix: {:nextssl, ...}` | free | NIF | token |
| Lua | LuaRocks | `luarocks install nextssl` | free | C module | token |
| R | CRAN | `install.packages("nextssl")` | free | C package (manual review) | none (manual) |
| Julia | General registry | `] add NextSSL` | free | JLL binary package | via GitHub PR |
| C / C++ | vcpkg | `vcpkg install nextssl` | free | port (PR to microsoft/vcpkg) | via PR |
| C / C++ | Conan Center | `conan install nextssl` | free | recipe (PR) | via PR |
| macOS / Linux CLI | Homebrew | `brew install qudslab/tap/nextssl` | free | own tap first | none needed |
| Linux | Docker / GHCR | `docker pull ghcr.io/qudslab/nextssl` | ours | CLI image | yes |
| Any (WASI) | wasm per algorithm | GitHub release `wasm-algos` | ours | 3395 `.wasm` files | n/a |

Not checked yet: Nimble (Nim), opam (OCaml), Hackage (Haskell), CPAN (Perl), dub (D), conda-forge, Zig packages.
