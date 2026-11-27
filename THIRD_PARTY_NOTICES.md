# Third-Party Software Notices and Information

Rustrict incorporates, links to, and redistributes certain third-party software components under their respective open-source and proprietary licenses. This document contains required attribution, licensing terms, and notices for these components.

---

## 1. WinDivert (Windows Packet Divert)

- **Component:** WinDivert User-Mode Library (`WinDivert.dll`) and Kernel Mode Driver (`WinDivert64.sys`, `WinDivert32.sys`)
- **Author:** Basil F. (https://github.com/basil00/Divert)
- **License:** GNU Lesser General Public License version 3.0 (LGPL-3.0) or GNU General Public License version 2.0 (GPL-2.0)
- **Source Code Availability:** The corresponding source code for the exact versions of WinDivert utilized by Rustrict is available at https://github.com/basil00/Divert.

### LGPL-3.0 Relinking and Replacement Rights
Under the terms of the GNU Lesser General Public License v3.0:
1. Rustrict dynamically links to `WinDivert.dll` via dynamic Windows API calls (`LoadLibrary` / `GetProcAddress`).
2. Users and recipients have the right to modify `WinDivert.dll` or replace it with a customized, updated, or recompiled version of the library.
3. To replace the WinDivert library, substitute `WinDivert.dll` and its matching driver `WinDivert64.sys` in the installation directory (`%LOCALAPPDATA%\Programs\rustrict\bin` or the working directory of `rustrict.exe`). Rustrict does not enforce cryptographic anti-tampering restrictions against user-substituted WinDivert binaries.

---

## 2. Npcap Packet Capture Library

- **Component:** Npcap OEM / Free Edition Runtime Library (`wpcap.dll`, `Packet.dll`)
- **Author:** Insecure.Com LLC ("The Nmap Project", https://npcap.com)
- **License:** Npcap Public Source License (NPSL) or Npcap OEM Commercial License
- **Notice:** Npcap is a proprietary packet capture and transmission architecture for Windows developed by the Nmap Project. Rustrict dynamically probes and interfaces with `wpcap.dll` at runtime if installed on the host system. Rustrict does not bundle or redistribute Npcap installer binaries. Users must obtain and install Npcap directly from https://npcap.com in accordance with Npcap licensing terms.

---

## 3. Rust Dependencies (Crates)

The following open-source Rust crates are statically compiled into the Rustrict binary:

| Crate | Version | License | Copyright / Source |
| :--- | :--- | :--- | :--- |
| `axum` | 0.8 | MIT | Tokio Contributors |
| `colored` | 2.1 | MPL-2.0 | Thomas Wickham |
| `comfy-table` | 7.1 | MIT | Arne Beer |
| `fs2` | 0.4 | MIT / Apache-2.0 | Dan Burkert |
| `hmac` | 0.12 | MIT / Apache-2.0 | RustCrypto Project |
| `parking_lot` | 0.12 | MIT / Apache-2.0 | Amanieu d'Antras |
| `rayon` | 1.10 | MIT / Apache-2.0 | Rayon Project Developers |
| `serde` | 1.0 | MIT / Apache-2.0 | David Tolnay |
| `serde_json` | 1.0 | MIT / Apache-2.0 | David Tolnay |
| `sha2` | 0.10 | MIT / Apache-2.0 | RustCrypto Project |
| `socket2` | 0.5 | MIT / Apache-2.0 | Alex Crichton & Tokio Contributors |
| `tokio` | 1.0 | MIT | Tokio Contributors |
| `tower-http` | 0.6 | MIT | Tower Contributors |
| `windows-sys` | 0.59 | MIT / Apache-2.0 | Microsoft Corporation |
| `zeroize` | 1.8 | MIT / Apache-2.0 | RustCrypto Project |

### Common License Texts

#### MIT License
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

#### Apache License 2.0
Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at:
http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.
