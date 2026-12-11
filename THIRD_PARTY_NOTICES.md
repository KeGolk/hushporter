# Third-party notices

Hushporter is licensed under [FSL-1.1-ALv2](LICENSE) (each release becomes Apache-2.0 two years after it is published); `protocol/` is Apache-2.0. This file credits the work it builds on and carries the licence
text each one asks for.

## zxcvbn (bundled)

Password strength scores come from zxcvbn by Dan Wheeler and Dropbox, Inc., shipped as `native/Resources/zxcvbn.js`
and installed next to the helper. MIT licence, full text in
[native/Resources/zxcvbn-LICENSE.txt](native/Resources/zxcvbn-LICENSE.txt).

## cc-askpass (credit, no code used)

Hushporter began on 2026-10-24 as a rewrite of the idea in [GoneTone/cc-askpass](https://github.com/GoneTone/cc-askpass)
0.2.0, after reading it for the design. No cc-askpass code is in this repository. Two ideas were kept: the environment
recipe (`SUDO_ASKPASS` with `DISPLAY`, which sudo needs before it uses an askpass helper, and
`SSH_ASKPASS_REQUIRE=force`) and the session note telling Claude to run plain `sudo`. Its licence is kept here as
thanks:

```
MIT License

Copyright (c) 2026 GoneTone

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Data and fonts that are not bundled

- The password health check downloads public lists into a cache on your Mac and refreshes them weekly:
  [2fa.directory](https://2fa.directory), [JustDeleteMe](https://github.com/jdm-contrib/jdm) and Apple's
  [password-manager-resources](https://github.com/apple/password-manager-resources), each MIT licensed, and the
  breach list from [Have I Been Pwned](https://haveibeenpwned.com) by Troy Hunt, published under CC BY 4.0.
- The banners and social images in `assets/` are drawn with Geist and Geist Mono (SIL Open Font License 1.1). The
  fonts themselves are not in this repository.

## BLAKE3 portable C

Cloudflare Pages uses BLAKE3 content keys. Hushporter includes the portable C implementation from BLAKE3 1.8.2, commit `df610ddc3b93841ffc59a87e3da659a15910eb46`, under the upstream CC0 option. The copied source files contain no local modifications. [Upstream source](https://github.com/BLAKE3-team/BLAKE3/tree/df610ddc3b93841ffc59a87e3da659a15910eb46/c) · [License](docs/licenses/BLAKE3-CC0.txt).
