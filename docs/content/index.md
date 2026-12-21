# assessment-automation-demo

A proof of concept for AI-assisted CVE triage on Yocto-based images. It verifies the verdicts Yocto's `sbom-cve-check` produced, supplies the inputs it lacks, and records every step so a verdict can be re-derived.

Yocto のイメージに対する、AI が支援する CVE トリアージの PoC である。`sbom-cve-check` が出した判定を検証したうえで、その判定に足りなかった入力を供給して、後から同じ判定を再導出できるように記録する。

- [日本語の文書](ja/index.md)
- [English documentation](en/index.md)

The figures on these pages come from one reference build and carry that build's id and manifest digest. 測定値はすべて分母とともに記録してある。
