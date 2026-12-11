# Compare unsigned macOS builds

Run the comparison from a Hushporter checkout with Xcode selected.

```sh
scripts/reprocheck HEAD
```

Replace `HEAD` with a commit or tag to check a specific revision. The script records the commit, Swift version and macOS SDK. It extracts that commit twice under different directory names, gives each copy its own SwiftPM cache and build tree, and builds the four executables that `install.sh` packages. It checks that every Mach-O image is unsigned, compares the two copies byte for byte, and prints a SHA-256 digest for each match. A build error, unexpected signature or difference returns a failure status. The temporary build trees are removed at exit.

The comparison uses release optimization. The Swift and C compiler flags map the checkout path to `/hushporter`. The linker omits the debug map with `-S` and suppresses its automatic ad hoc signature with `-no_adhoc_codesign`. Default linker debug maps include absolute object paths, which change the executable's bytes and UUID between directories. Keep normal debug artifacts for crash symbolication.

The script makes a private temporary directory with a fixed-length name under `/private/tmp` and builds in `build-a` and `build-b`. Apple Swift 6.4.2 embeds the original source filename length in some runtime closure checks even after path remapping. In unequal-length checkout paths on this toolchain, the app and gate differed while the import helper and MCP server matched.

The result covers the unsigned executable images produced by this recipe for one architecture, Xcode and SDK. The installer builds with its own flags and signs the resulting images. An installed binary, notarized package, bundled resources or build from another toolchain needs its own comparison.
