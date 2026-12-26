# Third-party notices for the vendored test vectors

The vectors under `vendor/nist/` that others published keep the terms of their publishers. This file
prints the terms that came with them, and says so where a publication holds none. The licences of
this repository do not replace them. `MANIFEST.toml` beside this file pins
each file by its SHA-256 and names its source.

Two kinds of file here are not third-party works: the files under `independent/` and
`PBKDF-1.0/kat-slice.json`, which scripts of this repository compute, and the files that the
programs `acvp-harness/tests/gen_*.rs` write, which hold this module's own answers. Some of the
second kind use a key or an input of a NIST sample.

## NIST

The National Institute of Standards and Technology (NIST) is the source of these vectors:

| Files | NIST publication | Changes |
|---|---|---|
| `acvp-server/` | `gen-val/json-files` of <https://github.com/usnistgov/ACVP-Server>, at the commits `MANIFEST.toml` names | Groups and cases selected from the sample files and written again as JSON, between 2026-04-10 and 2026-12-26. |
| `cavp-shs/`, `cavp-ccm/`, `cavp-drbg/`, `cavp-xts/` | Test vector archives of the Cryptographic Algorithm Validation Program | None. The archives and response files are as published. |
| `cavp-gcm/` | `gcmtestvectors.zip` of the same program | One case cut from each of three response files, with LF line ends, on 2026-12-25. |
| Two files of `acvp-server/gen-val/json-files/RSA-sigVer-FIPS186-5/`: `pkcs1-2048-sha512-slice.json` and `pss-2048-sha512-slice.json` | `186-3rsatestvectors.zip` of the same program | Five cases selected for each and written in the format of an ACVP sample, on 2026-12-26. |
| `fips202-examples/` | Example values for FIPS 202 | Values copied from the PDF files into JSON, on 2026-12-22. |
| `acvp-ml-dsa-spec/` | `draft-celi-acvp-ml-dsa-01`, at <https://pages.nist.gov/ACVP/draft-celi-acvp-ml-dsa.html> | None to the document, which is the page dated 2 October 2026. Two rows of a table of it were copied into JSON, on 2026-10-17. |

The archives of the Cryptographic Algorithm Validation Program and the two PDF files of FIPS 202
examples hold no licence, copyright notice or other terms of use.

The draft in `acvp-ml-dsa-spec/` is an Internet-Draft, a document of the IETF, and carries this notice:

```text
Copyright (c) 2026 IETF Trust and the persons identified as the
document authors. All rights reserved.

This document is subject to BCP 78 and the IETF Trust's Legal
Provisions Relating to IETF Documents
(https://trustee.ietf.org/license-info) in effect on the date of
publication of this document. Please review these documents
carefully, as they describe your rights and restrictions with
respect to this document.
```

ACVP-Server prints this notice, in the section "License" of its `README.md`, for what that
repository holds:

```text
NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.

NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.

You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
```

## geomys/acvp-testdata

Origin: <https://github.com/geomys/acvp-testdata> at commit
`cb992ec340dda68e6c8e0d40071c40ea1d3af72c`, the files `RSA.bz2` and `RSA.v1.28.bz2` of `vectors/`
and `expected/`. They hold vector sets that NIST's ACVP demo server issued and their validated
results, which that repository trimmed and compressed. NIST is the source of the vectors.

Its `LICENSE` file holds the NIST notice printed above, word for word, and nothing else. Its
`README.md` says:

```text
All data obtained from the NIST Automated Cryptographic Validation Testing
System (ACVTS) demo server is reproduced here under the same license as the
[ACVP-Server].
```

Files, in `acvp-server/gen-val/json-files/RSA-sigVer-FIPS186-5/`: `pkcs1-2048-sha384-slice.json`,
`pkcs1-3072-sha384-slice.json`, `pkcs1-3072-sha512-slice.json`, `pkcs1-4096-sha384-slice.json`,
`pss-2048-sha256-slice.json`, `pss-2048-sha384-slice.json`, `pss-3072-sha384-slice.json`,
`pss-3072-sha512-slice.json` and `pss-4096-sha256-slice.json`.

Changes, on 2026-12-26: groups selected, each case joined with its result, and the set written again
as JSON with `vsId` 0. Five of the files also hold cases of Wycheproof, listed below.

## Wycheproof

Origin: <https://github.com/C2SP/wycheproof> at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d`, files of `testvectors_v1/`. Its `README.md` says
"Copyright 2016-2026 The Wycheproof Authors, offered under the Apache License 2.0", and that
repository has no `NOTICE` file at that commit. These cases are under the Apache License 2.0 alone.

Files, in `acvp-server/gen-val/json-files/RSA-sigVer-FIPS186-5/`:

- all cases of `pkcs1-4096-sha512-slice.json`, `pss-3072-sha256-slice.json`,
  `pss-4096-sha384-slice.json` and `pss-4096-sha512-slice.json`;
- the group with `tgId` 1 of `pkcs1-3072-sha384-slice.json`, `pkcs1-3072-sha512-slice.json`,
  `pkcs1-4096-sha384-slice.json`, `pss-2048-sha256-slice.json` and `pss-4096-sha256-slice.json`.

Changes, on 2026-12-26: cases selected and written in the format of an ACVP sample, with hex in upper
case, `result` as `testPassed` and `comment` as `reason`. Each of these files says in `_notice` that
it was changed.

The text of its `LICENSE` file:

```text
                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS

   APPENDIX: How to apply the Apache License to your work.

      To apply the Apache License to your work, attach the following
      boilerplate notice, with the fields enclosed by brackets "[]"
      replaced with your own identifying information. (Don't include
      the brackets!)  The text should be enclosed in the appropriate
      comment syntax for the file format. We also recommend that a
      file or class name and description of purpose be included on the
      same "printed page" as the copyright notice for easier
      identification within third-party archives.

   Copyright [yyyy] [name of copyright owner]

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
```
