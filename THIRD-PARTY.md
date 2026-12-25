# Third-party components

AetherVault's own files are MIT (see [LICENSE](LICENSE)). The
components below keep their own licenses.

## Fonts (compiled into the exe, `assets/`)

- **Plus Jakarta Sans** (variable) — Copyright 2020 The Plus
  Jakarta Sans Project Authors
  (https://github.com/tokotype/PlusJakartaSans) — SIL Open Font
  License 1.1 (text below).
- **JetBrains Mono** (variable) — Copyright 2020 The JetBrains
  Mono Project Authors (https://github.com/JetBrains/JetBrainsMono)
  — SIL Open Font License 1.1 (text below).

## Icons

- **Lucide** icon geometry (`src/ui/icons/data.rs`, from
  lucide-static 0.546.0) — ISC License (text below).
- Telegram and GitHub marks are used only on the credit buttons
  that link to the author's own pages.

## Datasets (compiled into the exe)

- **EFF Large Wordlist** (`src/vault/eff_wordlist.txt`) —
  Electronic Frontier Foundation, CC BY 3.0 (attribution below).
- **2FA Directory dataset** (`src/logic/twofa_domains.rs`) — the
  2FA Directory project, MIT License (text below).

## Rust crates

Listed in `Cargo.toml`, pinned in `Cargo.lock`, each under its own
MIT / Apache-2.0 / BSD-style license. Why each one is there:

| Crate | Why |
|---|---|
| argon2, chacha20poly1305, hmac, sha2, hkdf, rand, zeroize, secrecy, subtle, totp-rs, base64, serde, serde_json | the vault engine: key derivation, encryption, TOTP, serialization |
| aes, cbc, pbkdf2 | decrypting password-protected Bitwarden exports |
| arboard | clipboard access for the protected copy |
| eframe (egui + glow) | the native window and the immediate-mode UI the neumorphic surfaces are painted with |
| zxcvbn | the password strength meter |
| unicode-normalization | NFKD folding so search matches accented text |
| png | decoding the bundled icon for the window, logo and tray |
| windows-sys (Windows) | the hand-written notification-area tray and its menu, clipboard sequence checks, native file dialogs, single instance, opening links, regional date format, Caps Lock state, the WinHTTP update check and download |
| embed-resource (build only) | embedding the icon, manifest and version info in the exe |

## License texts and attributions

### EFF Large Wordlist — CC BY 3.0

The passphrase word list (`src/vault/eff_wordlist.txt`) is the EFF
Large Wordlist by the Electronic Frontier Foundation
(https://www.eff.org/dice), used under the Creative Commons
Attribution 3.0 Unported license
(https://creativecommons.org/licenses/by/3.0/). The list is
reproduced unchanged. CC BY 3.0 lets you copy and redistribute the
material in any medium or format, and remix, transform, and build
upon it for any purpose, even commercially, as long as you give
appropriate credit, provide a link to the license, and indicate if
changes were made. The full legal code is at the link above.

### 2FA Directory dataset — MIT

Copyright (c) the 2FA Directory project contributors.

Permission is hereby granted, free of charge, to any person
obtaining a copy of this software and associated documentation
files (the "Software"), to deal in the Software without
restriction, including without limitation the rights to use, copy,
modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

### Lucide icons — ISC

Copyright (c) for portions of Lucide are held by Cole Bemis
2013-2022 as part of Feather (MIT). All other copyright (c) for
Lucide are held by Lucide Contributors 2022.

Permission to use, copy, modify, and/or distribute this software
for any purpose with or without fee is hereby granted, provided
that the above copyright notice and this permission notice appear
in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE
AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR
CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS
OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

### Fonts — SIL Open Font License 1.1

Applies to Plus Jakarta Sans and JetBrains Mono (copyright notices
above).

This Font Software is licensed under the SIL Open Font License,
Version 1.1. This license is copied below, and is also available
with a FAQ at: https://openfontlicense.org

SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007

PREAMBLE

The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font
creation efforts of academic and linguistic communities, and to
provide a free and open framework in which fonts may be shared and
improved in partnership with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves.
The fonts, including any derivative works, can be bundled,
embedded, redistributed and/or sold with any software provided that
any reserved names are not used by derivative works. The fonts and
derivatives, however, cannot be released under any other type of
license. The requirement for fonts to remain under this license
does not apply to any document created using the fonts or their
derivatives.

DEFINITIONS

"Font Software" refers to the set of files released by the
Copyright Holder(s) under this license and clearly marked as such.
This may include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after
the copyright statement(s).

"Original Version" refers to the collection of Font Software
components as distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to,
deleting, or substituting — in part or in whole — any of the
components of the Original Version, by changing formats or by
porting the Font Software to a new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION & CONDITIONS

Permission is hereby granted, free of charge, to any person
obtaining a copy of the Font Software, to use, study, copy, merge,
embed, modify, redistribute, and sell modified and unmodified copies
of the Font Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be
bundled, redistributed and/or sold with any software, provided that
each copy contains the above copyright notice and this license.
These can be included either as stand-alone text files, human-
readable headers or in the appropriate machine-readable metadata
fields within text or binary files as long as those fields can be
easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved
Font Name(s) unless explicit written permission is granted by the
corresponding Copyright Holder. This restriction only applies to
the primary font name as presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the
Font Software shall not be used to promote, endorse or advertise
any Modified Version, except to acknowledge the contribution(s) of
the Copyright Holder(s) and the Author(s) or with their explicit
written permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION

This license becomes null and void if any of the above conditions
are not met.

DISCLAIMER

THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN
NO EVENT SHALL THE COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT
OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE USE OR
PERFORMANCE OF THE FONT SOFTWARE.
