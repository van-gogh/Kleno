# Kleno 第三方声明 / Third-party notices

Kleno · GPL-3.0-or-later

## 前端生产依赖 / npm production packages

- @tauri-apps/api@2.13.0 — Apache-2.0 OR MIT
- d3-hierarchy@3.1.3 — ISC
- echarts@6.1.0 — Apache-2.0
- lucide-react@0.545.0 — ISC
- react@19.3.1 — MIT
- react-dom@19.3.1 — MIT
- scheduler@0.28.0 — MIT
- tslib@2.3.0 — 0BSD
- zrender@6.1.0 — BSD-3-Clause

Lucide 含 Feather 的 MIT 授权部分。ECharts 含 d3.js 的 BSD-3-Clause 授权部分。
Tauri API 采用 MIT 选项。上游版权、授权条款及 Apache NOTICE 附后。

## Rust 依赖 / crates.io packages

Cargo.lock 共 413 项，含本项目 7 项。以下按授权表达式列出所有平台、构建和测试依赖。
包名与版本可在 https://crates.io/crates/<name>/<version> 查阅源码、版权和许可文件。
旧式斜线按 OR 处理。r-efi 的 MIT OR Apache-2.0 OR LGPL-2.1-or-later 采用 MIT 选项。
MPL-2.0 组件沿用上游授权，原始源代码可按下列版本从 crates.io 获取。

### (MIT OR Apache-2.0) AND Unicode-3.0

- unicode-ident@1.0.27

### 0BSD OR MIT OR Apache-2.0

- adler2@2.0.1

### Apache-2.0

- sync_wrapper@1.0.3, tao@0.38.1

### Apache-2.0 AND MIT

- dpi@0.1.2

### Apache-2.0 OR MIT

- async-channel@2.5.0, atomic-waker@1.1.2, autocfg@1.5.2, bit-set@0.11.1, bit-vec@0.10.2, cargo_toml@1.0.1
- cesu8@1.1.0, concurrent-queue@2.5.0, const-oid@0.10.3, ctor@1.0.15, dbus@0.9.12, equivalent@1.0.3
- event-listener-strategy@0.5.4, event-listener@5.4.2, fastrand@2.5.0, fnv@1.0.7, idna_adapter@1.2.2, indexmap@2.15.0
- libappindicator-sys@0.10.0, libappindicator@0.10.0, libdbus-sys@0.2.7, link-section@0.19.5, muda@0.22.3, ntapi@0.4.3
- parking@2.2.1, pin-project-lite@0.2.19, rustc-hash@2.1.5, tauri-build@2.8.1, tauri-codegen@2.8.1, tauri-macros@2.8.1
- tauri-runtime-wry@2.14.0, tauri-runtime@2.13.1, tauri-utils@2.11.1, tauri@2.13.1, utf8_iter@1.1.0, utf_types@1.0.0
- uuid@1.30.1, window-vibrancy@0.8.1, wry@0.58.3

### Apache-2.0 WITH LLVM-exception

- target-lexicon@0.13.5

### Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT

- wasi@0.11.1+wasi-snapshot-preview1, wasip2@1.0.4+wasi-0.2.12, wit-bindgen@0.57.1

### BSD-3-Clause

- alloc-no-stdlib@3.0.0, alloc-stdlib@0.3.0

### BSD-3-Clause AND MIT

- brotli@9.1.6

### BSD-3-Clause OR MIT

- brotli-decompressor@6.4.2

### BSD-3-Clause OR MIT OR Apache-2.0

- num_enum@0.7.7, num_enum_derive@0.7.7

### CC0-1.0 OR MIT-0 OR Apache-2.0

- dunce@1.0.5

### ISC

- libloading@0.9.1

### MIT

- atk-sys@0.19.0, atk@0.19.0, block2@0.6.2, bytes@1.12.2, cairo-rs@0.22.11, cairo-sys-rs@0.22.9
- cargo_metadata@0.23.1, cfb@0.14.0, combine@4.6.10, darling@0.24.1, darling_core@0.24.1, darling_macro@0.24.1
- derive_more-impl@2.1.1, derive_more@2.1.1, dlopen2@0.8.2, dlopen2_derive@0.4.3, dom_query@0.30.1, embed-resource@3.0.12
- gdk-pixbuf-sys@0.22.9, gdk-pixbuf@0.22.11, gdk-sys@0.19.0, gdk@0.19.0, gdkwayland-sys@0.19.0, gdkx11-sys@0.19.0
- gdkx11@0.19.0, gio-sys@0.22.11, gio@0.22.11, glib-macros@0.22.11, glib-sys@0.22.11, glib@0.22.11
- gobject-sys@0.22.9, gtk-sys@0.19.0, gtk3-macros@0.19.0, gtk@0.19.0, http-body-util@0.1.5, http-body@1.1.0
- hyper-util@0.1.23, hyper@1.13.1, ico@0.6.0, infer@0.22.0, javascriptcore-rs-sys@2.1.0, javascriptcore-rs@2.1.0
- jwalk@0.8.1, libredox@0.1.25, memoffset@0.9.1, mio@1.2.6, new_debug_unreachable@1.0.6, objc2-encode@4.1.0
- objc2-foundation@0.3.2, objc2@0.6.5, pango-sys@0.22.11, pango@0.22.9, phf@0.14.0, phf_codegen@0.14.0
- phf_generator@0.14.0, phf_macros@0.14.0, phf_shared@0.14.0, plist@1.11.1, precomputed-hash@0.1.1, quick-xml@0.43.0
- r-efi@5.3.0, r-efi@7.2.0, redox_syscall@0.5.18, redox_users@0.5.3, schemars@0.8.22, schemars_derive@0.8.22
- simd-adler32@0.3.10, slab@0.4.12, soup3-sys@0.9.0, soup3@0.9.0, strsim@0.11.1, synstructure@0.14.0
- sysinfo@0.33.1, tauri-winres@0.3.7, tokio-util@0.7.20, tokio@1.55.1, tower-http@0.7.1, tower-layer@0.3.3
- tower-service@0.3.3, tower@0.5.3, tracing-core@0.1.37, tracing@0.1.45, try-lock@0.2.5, urlpattern@0.6.0
- version-compare@0.2.2, vswhom-sys@0.1.3, vswhom@0.1.0, want@0.3.2, webkit2gtk-sys@3.1.0, webkit2gtk@3.1.0
- webview2-com-macros@0.8.1, webview2-com-sys@0.39.1, webview2-com@0.39.1, winnow@1.0.5, winreg@0.55.0, winreg@0.56.0
- x11-dl@2.21.0, x11@2.21.0, zmij@1.0.23

### MIT OR Apache-2.0

- adler32furious@0.1.3, anyhow@1.0.106, base64@0.21.7, base64@0.23.1, bitflags@2.13.4, block-buffer@0.12.3
- bumpalo@3.20.4, camino@1.2.6, cargo-platform@0.3.5, cc@1.16.0, cfg-expr@0.20.11, cfg-if@1.0.5
- cookie@0.18.4, core-foundation-sys@0.8.7, cpufeatures@0.3.2, crc32fast@1.5.6, crossbeam-channel@0.5.17, crossbeam-deque@0.8.8
- crossbeam-epoch@0.9.21, crossbeam-queue@0.3.14, crossbeam-utils@0.8.23, crossbeam@0.8.5, crypto-common@0.2.2, deranged@0.5.9
- digest@0.11.3, dirs-sys@0.5.0, dirs@7.0.0, displaydoc@0.2.7, dtoa@1.0.11, dyn-clone@1.0.20
- either@1.19.0, embed_plist@1.2.2, erased-serde@0.4.12, fdeflate@0.3.7, field-offset@0.3.8, find-msvc-tools@0.1.18
- flate2@1.2.0, form_urlencoded@1.2.3, futures-channel@0.3.34, futures-core@0.3.34, futures-executor@0.3.34, futures-io@0.3.34
- futures-macro@0.3.34, futures-sink@0.3.34, futures-task@0.3.34, futures-util@0.3.34, getrandom@0.3.4, getrandom@0.4.4
- glob@0.3.4, hashbrown@0.17.2, heck@0.5.0, html5ever@0.40.1, http@1.6.0, httparse@1.10.1
- hybrid-array@0.4.16, ident_case@1.0.1, idna@1.1.0, ipnet@2.12.3, itoa@1.0.19, jni-sys-macros@0.4.1
- jni-sys@0.3.1, jni-sys@0.4.1, jni@0.21.1, js-sys@0.3.109, json-patch@5.0.0, jsonptr@0.8.2
- keyboard-types@0.8.3, libc@0.2.192, lock_api@0.4.14, log@0.4.35, markup5ever@0.40.0, mime@0.3.18
- ndk-context@0.1.1, ndk-sys@0.6.0+11769913, ndk@0.9.0, num-conv@0.2.2, once_cell@1.21.4, parking_lot@0.12.5
- parking_lot_core@0.9.12, percent-encoding@2.3.2, pkg-config@0.3.34, png@0.18.1, powerfmt@0.2.1, proc-macro-crate@3.5.0
- proc-macro2@1.0.113, quote@1.0.47, rayon-core@1.13.0, rayon@1.12.0, regex-automata@0.4.19, regex-syntax@0.8.12
- regex@1.13.2, reqwest@0.13.6, rustc_version@0.4.1, rustversion@1.0.23, scopeguard@1.2.0, semver@1.0.28
- serde-untagged@0.1.9, serde@1.0.230, serde_core@1.0.230, serde_derive@1.0.230, serde_derive_internals@0.29.1, serde_json@1.0.158
- serde_repr@0.1.21, serde_spanned@1.1.3, serde_with@3.25.0, serde_with_macros@3.25.0, serialize-to-javascript-impl@0.1.2, serialize-to-javascript@0.1.2
- servo_arc@0.5.0, sha2@0.11.3, shlex@2.0.1, siphasher@1.0.6, sirocco@0.4.3, smallvec@1.16.8
- socket2@0.6.7, stable_deref_trait@1.2.1, string_cache@0.11.0, string_cache_codegen@0.11.2, swift-rs@1.0.9, syn@2.0.119
- syn@3.0.15, system-deps@7.0.8, system-deps@9.0.1, tao-macros@0.1.4, tendril@0.5.1, thiserror-impl@1.0.69
- thiserror-impl@2.0.30, thiserror@1.0.69, thiserror@2.0.30, time-core@0.1.9, time-macros@0.2.32, time@0.3.55
- toml@1.2.3+spec-1.1.0, toml_datetime@1.1.3+spec-1.1.0, toml_edit@0.25.22+spec-1.1.0, toml_parser@1.1.7+spec-1.1.0, toml_writer@1.2.0+spec-1.1.0, tray-icon@0.27.0
- typeid@1.0.3, typenum@1.20.1, unicode-segmentation@1.14.0, url@2.5.9, version_check@0.9.5, wasm-bindgen-futures@0.4.82
- wasm-bindgen-macro-support@0.2.132, wasm-bindgen-macro@0.2.132, wasm-bindgen-shared@0.2.132, wasm-bindgen@0.2.132, wasm-streams@0.5.0, web-sys@0.3.109
- web-time@1.1.0, web_atoms@0.3.0, winapi-i686-pc-windows-gnu@0.4.0, winapi-x86_64-pc-windows-gnu@0.4.0, winapi@0.3.9, windows-collections@0.3.2
- windows-core@0.57.0, windows-core@0.58.0, windows-core@0.62.2, windows-future@0.3.2, windows-implement@0.57.0, windows-implement@0.58.0
- windows-implement@0.60.2, windows-interface@0.57.0, windows-interface@0.58.0, windows-interface@0.59.3, windows-link@0.101.0, windows-link@0.2.1
- windows-numerics@0.3.1, windows-result@0.1.2, windows-result@0.2.0, windows-result@0.4.1, windows-strings@0.1.0, windows-strings@0.5.1
- windows-sys@0.101.0, windows-sys@0.45.0, windows-sys@0.59.0, windows-sys@0.61.2, windows-targets@0.42.2, windows-targets@0.52.6
- windows-threading@0.2.1, windows-version@0.1.7, windows@0.57.0, windows@0.58.0, windows@0.62.2, windows_aarch64_gnullvm@0.42.2
- windows_aarch64_gnullvm@0.52.6, windows_aarch64_msvc@0.42.2, windows_aarch64_msvc@0.52.6, windows_i686_gnu@0.42.2, windows_i686_gnu@0.52.6, windows_i686_gnullvm@0.52.6
- windows_i686_msvc@0.42.2, windows_i686_msvc@0.52.6, windows_x86_64_gnu@0.42.2, windows_x86_64_gnu@0.52.6, windows_x86_64_gnullvm@0.42.2, windows_x86_64_gnullvm@0.52.6
- windows_x86_64_msvc@0.42.2, windows_x86_64_msvc@0.52.6

### MIT OR Apache-2.0 OR Zlib

- raw-window-handle@0.6.2, static_vcruntime@3.0.0

### MIT OR Zlib OR Apache-2.0

- miniz_oxide@0.8.9, miniz_oxide@0.9.1

### MPL-2.0

- cssparser-macros@0.7.1, cssparser@0.38.0, dtoa-short@0.3.5, option-ext@0.2.0, selectors@0.41.0

### Unicode-3.0

- icu_collections@2.4.0, icu_locale_core@2.4.0, icu_normalizer@2.4.0, icu_normalizer_data@2.4.0, icu_properties@2.4.0, icu_properties_data@2.4.0
- icu_provider@2.4.0, litemap@0.8.3, potential_utf@0.1.6, tinystr@0.8.5, writeable@0.6.4, yoke-derive@0.8.4
- yoke@0.8.4, zerofrom-derive@0.1.8, zerofrom@0.1.8, zerotrie@0.2.5, zerovec-derive@0.11.7, zerovec@0.11.9

### Unlicense OR MIT

- aho-corasick@1.1.5, byteorder@1.5.1, memchr@2.8.4, same-file@1.0.6, walkdir@2.5.1, winapi-util@0.1.11

### Zlib

- foldhash@0.2.0, zlib-rs@0.6.10

### Zlib OR Apache-2.0 OR MIT

- dispatch2@0.3.1, objc2-app-kit@0.3.2, objc2-cloud-kit@0.3.2, objc2-core-data@0.3.2, objc2-core-foundation@0.3.2, objc2-core-graphics@0.3.2
- objc2-core-image@0.3.2, objc2-core-location@0.3.2, objc2-core-text@0.3.2, objc2-core-video@0.3.2, objc2-exception-helper@0.1.1, objc2-io-surface@0.3.2
- objc2-quartz-core@0.3.2, objc2-ui-kit@0.3.2, objc2-user-notifications@0.3.2, objc2-web-kit@0.3.2

## 思路致谢 / Design acknowledgments

BleachBit (GPL-3.0-or-later) 清理规则与预览思路。
BCUninstaller (Apache-2.0) 卸载及残留检查思路。两者均非锁定依赖。

## Frontend copyright and license texts

### @tauri-apps/api@2.13.0
MIT License
Copyright (c) 2017 - Present Tauri Apps Contributors
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

### d3-hierarchy@3.1.3
Copyright 2010-2026 Mike Bostock
Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.
THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

### echarts@6.1.0
Apache ECharts Copyright 2017-2026 The Apache Software Foundation
This product includes software developed at The Apache Software Foundation (https://www.apache.org/).
Apache License Version 2.0, January 2004 http://www.apache.org/licenses/
TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION
1. Definitions.
"License" shall mean the terms and conditions for use, reproduction, and distribution as defined by Sections 1 through 9 of this document.
"Licensor" shall mean the copyright owner or entity authorized by the copyright owner that is granting the License.
"Legal Entity" shall mean the union of the acting entity and all other entities that control, are controlled by, or are under common control with that entity. For the purposes of this definition, "control" means (i) the power, direct or indirect, to cause the direction or management of such entity, whether by contract or otherwise, or (ii) ownership of fifty percent (50%) or more of the outstanding shares, or (iii) beneficial ownership of such entity.
"You" (or "Your") shall mean an individual or Legal Entity exercising permissions granted by this License.
"Source" form shall mean the preferred form for making modifications, including but not limited to software source code, documentation source, and configuration files.
"Object" form shall mean any form resulting from mechanical transformation or translation of a Source form, including but not limited to compiled object code, generated documentation, and conversions to other media types.
"Work" shall mean the work of authorship, whether in Source or Object form, made available under the License, as indicated by a copyright notice that is included in or attached to the work (an example is provided in the Appendix below).
"Derivative Works" shall mean any work, whether in Source or Object form, that is based on (or derived from) the Work and for which the editorial revisions, annotations, elaborations, or other modifications represent, as a whole, an original work of authorship. For the purposes of this License, Derivative Works shall not include works that remain separable from, or merely link (or bind by name) to the interfaces of, the Work and Derivative Works thereof.
"Contribution" shall mean any work of authorship, including the original version of the Work and any modifications or additions to that Work or Derivative Works thereof, that is intentionally submitted to Licensor for inclusion in the Work by the copyright owner or by an individual or Legal Entity authorized to submit on behalf of the copyright owner. For the purposes of this definition, "submitted" means any form of electronic, verbal, or written communication sent to the Licensor or its representatives, including but not limited to communication on electronic mailing lists, source code control systems, and issue tracking systems that are managed by, or on behalf of, the Licensor for the purpose of discussing and improving the Work, but excluding communication that is conspicuously marked or otherwise designated in writing by the copyright owner as "Not a Contribution."
"Contributor" shall mean Licensor and any individual or Legal Entity on behalf of whom a Contribution has been received by Licensor and subsequently incorporated within the Work.
2. Grant of Copyright License. Subject to the terms and conditions of this License, each Contributor hereby grants to You a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare Derivative Works of, publicly display, publicly perform, sublicense, and distribute the Work and such Derivative Works in Source or Object form.
3. Grant of Patent License. Subject to the terms and conditions of this License, each Contributor hereby grants to You a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable (except as stated in this section) patent license to make, have made, use, offer to sell, sell, import, and otherwise transfer the Work, where such license applies only to those patent claims licensable by such Contributor that are necessarily infringed by their Contribution(s) alone or by combination of their Contribution(s) with the Work to which such Contribution(s) was submitted. If You institute patent litigation against any entity (including a cross-claim or counterclaim in a lawsuit) alleging that the Work or a Contribution incorporated within the Work constitutes direct or contributory patent infringement, then any patent licenses granted to You under this License for that Work shall terminate as of the date such litigation is filed.
4. Redistribution. You may reproduce and distribute copies of the Work or Derivative Works thereof in any medium, with or without modifications, and in Source or Object form, provided that You meet the following conditions:
(a) You must give any other recipients of the Work or Derivative Works a copy of this License; and
(b) You must cause any modified files to carry prominent notices stating that You changed the files; and
(c) You must retain, in the Source form of any Derivative Works that You distribute, all copyright, patent, trademark, and attribution notices from the Source form of the Work, excluding those notices that do not pertain to any part of the Derivative Works; and
(d) If the Work includes a "NOTICE" text file as part of its distribution, then any Derivative Works that You distribute must include a readable copy of the attribution notices contained within such NOTICE file, excluding those notices that do not pertain to any part of the Derivative Works, in at least one of the following places: within a NOTICE text file distributed as part of the Derivative Works; within the Source form or documentation, if provided along with the Derivative Works; or, within a display generated by the Derivative Works, if and wherever such third-party notices normally appear. The contents of the NOTICE file are for informational purposes only and do not modify the License. You may add Your own attribution notices within Derivative Works that You distribute, alongside or as an addendum to the NOTICE text from the Work, provided that such additional attribution notices cannot be construed as modifying the License.
You may add Your own copyright statement to Your modifications and may provide additional or different license terms and conditions for use, reproduction, or distribution of Your modifications, or for any such Derivative Works as a whole, provided Your use, reproduction, and distribution of the Work otherwise complies with the conditions stated in this License.
5. Submission of Contributions. Unless You explicitly state otherwise, any Contribution intentionally submitted for inclusion in the Work by You to the Licensor shall be under the terms and conditions of this License, without any additional terms or conditions. Notwithstanding the above, nothing herein shall supersede or modify the terms of any separate license agreement you may have executed with Licensor regarding such Contributions.
6. Trademarks. This License does not grant permission to use the trade names, trademarks, service marks, or product names of the Licensor, except as required for reasonable and customary use in describing the origin of the Work and reproducing the content of the NOTICE file.
7. Disclaimer of Warranty. Unless required by applicable law or agreed to in writing, Licensor provides the Work (and each Contributor provides its Contributions) on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied, including, without limitation, any warranties or conditions of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A PARTICULAR PURPOSE. You are solely responsible for determining the appropriateness of using or redistributing the Work and assume any risks associated with Your exercise of permissions under this License.
8. Limitation of Liability. In no event and under no legal theory, whether in tort (including negligence), contract, or otherwise, unless required by applicable law (such as deliberate and grossly negligent acts) or agreed to in writing, shall any Contributor be liable to You for damages, including any direct, indirect, special, incidental, or consequential damages of any character arising as a result of this License or out of the use or inability to use the Work (including but not limited to damages for loss of goodwill, work stoppage, computer failure or malfunction, or any and all other commercial damages or losses), even if such Contributor has been advised of the possibility of such damages.
9. Accepting Warranty or Additional Liability. While redistributing the Work or Derivative Works thereof, You may choose to offer, and charge a fee for, acceptance of support, warranty, indemnity, or other liability obligations and/or rights consistent with this License. However, in accepting such obligations, You may act only on Your own behalf and on Your sole responsibility, not on behalf of any other Contributor, and only if You agree to indemnify, defend, and hold each Contributor harmless for any liability incurred by, or claims asserted against, such Contributor by reason of your accepting any such warranty or additional liability.
END OF TERMS AND CONDITIONS
APPENDIX: How to apply the Apache License to your work.
To apply the Apache License to your work, attach the following boilerplate notice, with the fields enclosed by brackets "[]" replaced with your own identifying information. (Don't include the brackets!) The text should be enclosed in the appropriate comment syntax for the file format. We also recommend that a file or class name and description of purpose be included on the same "printed page" as the copyright notice for easier identification within third-party archives.
Copyright [yyyy] [name of copyright owner]
Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at
http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.
======================================================================== Apache ECharts Subcomponents:
The Apache ECharts project contains subcomponents with separate copyright notices and license terms. Your use of the source code for these subcomponents is also subject to the terms and conditions of the following licenses.
BSD 3-Clause (d3.js): The following files embed [d3.js](https://github.com/d3/d3) BSD 3-Clause: `/src/chart/treemap/treemapLayout.ts`, `/src/chart/tree/layoutHelper.ts`, `/src/chart/graph/forceHelper.ts`, `/src/util/number.ts` See `/licenses/LICENSE-d3` for details of the license.
Copyright 2010-2016 Mike Bostock All rights reserved.
Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
* Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
* Neither the name of the author nor the names of contributors may be used to endorse or promote products derived from this software without specific prior written permission.
THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### lucide-react@0.545.0
ISC License
Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2023 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2025.
Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.
THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
---
The MIT License (MIT) (for portions derived from Feather)
Copyright (c) 2013-2023 Cole Bemis
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

### react@19.3.1
MIT License
Copyright (c) Meta Platforms, Inc. and affiliates.
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

### react-dom@19.3.1
MIT License
Copyright (c) Meta Platforms, Inc. and affiliates.
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

### scheduler@0.28.0
MIT License
Copyright (c) Meta Platforms, Inc. and affiliates.
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

### tslib@2.3.0
Copyright (c) Microsoft Corporation.
Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted.
THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

### zrender@6.1.0
BSD 3-Clause License
Copyright (c) 2017, Baidu Inc. All rights reserved.
Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
* Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
* Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.
THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
