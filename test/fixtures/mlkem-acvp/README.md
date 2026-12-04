# NIST ACVP ML-KEM decapsulation examples

Source: the US National Institute of Standards and Technology (NIST), [ACVP-Server FIPS 203 example set](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203).

On 2026-12-04, node-pg-defense extracted six cases from the upstream prompt and expected results. For each parameter set, the upstream internal projection identifies one valid decapsulation and one modified ciphertext with its expected implicit-rejection secret. The JSON files retain the upstream metadata and original case contents. Only the group/case selection and JSON formatting changed. These public example keys are test data.

| Parameter set | tgId | Valid decapsulation tcId | Implicit rejection tcId |
| --- | --- | --- | --- |
| ML-KEM-512 | 4 | 77 | 76 |
| ML-KEM-768 | 5 | 86 | 87 |
| ML-KEM-1024 | 6 | 96 | 97 |

SHA-256 of the complete, unmodified upstream files at the commit linked above:

| File | SHA-256 |
| --- | --- |
| prompt.json | ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d |
| expectedResults.json | 47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122 |
| internalProjection.json | 42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055 |

The following notice is reproduced from the [upstream README](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/README.md#license).

## License

NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.

NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.

You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
