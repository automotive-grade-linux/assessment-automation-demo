# 一次評価が残したもの

*English version: [English](../../en/findings/primary/)*

upstream の `sbom-cve-check` が基準ビルドについて判定した件数と、その判定が残した部分をこのページが示す。数値は upstream の出力を集約したものであるため、このリポジトリの追加の処理を含まない。基盤と分母については、[基盤と分母](index.md#baseline) が定めたものをそのまま使う。

## upstream が判定した件数 {#upstream-counts}

upstream は 20,741 件の CVE issue 行を出力したが、そこに現れる異なる CVE は 20,556 種類にとどまる。

| upstream の status | 件数 | 20,741 件に対する割合 |
|---|---:|---:|
| Patched | 19,178 | 92.47% |
| Ignored | 1,006 | 4.85% |
| Unpatched | 557 | 2.69% |

Unpatched 557 件のうち 459 件（82.4%）が `linux-yocto` に属するため、カーネル以外の異なる CVE は 96 種類にとどまる。557 件の `statusNotes` は、532 件が `version-in-range`、25 件が `no-version-ranges` である。

20,741 件の候補のうち、upstream が判断を保留したのは 557 件である。参照イメージを `core-image-minimal` とした場合は、17,513 件に対して 145 件であった。その時点で「145 件は自動化を裏付ける根拠にならない」という正当な異議が提起されたため、参照イメージを変更した。

## entry-state の分類 {#entry-states}

`tools/yocto/partition.py` は、登録が提供する軽量な `yocto.json` から entry-state を分類する。

```
asserted  20,184    residual  557    unassessed  0
```

`unassessed` が 0 であることは、テストが実行された結果である。その実行を `unassessed_check: ran` がログへ残すため、出荷 component 435 のいずれも未照合のまま残らなかったことが読み取れる。

テストを実行しない場合は、件数の代わりに `null` をログへ出力する。0 と「評価の対象ではない」を同じ 0 で表記すると、両者を識別できなくなるためである。

## 分類の数値と出力元の成果物 {#which-artefact}

同じ分類が読み込む成果物によって異なる値になるため、`core-image-minimal` の基盤では、大きい SPDX の成果物が `asserted 17,444` と `unassessed 309` を出力し、軽量な `yocto.json` が `asserted 17,368` と `unassessed 302` を出力した。

residual は両者ともに 145 件で一致した一方、他の2項目は読み込む成果物へ連動する。分母はこの作業の内部で四度変動しているので、分類の数値を引用するときは、どちらの成果物から読んだ値かを同じ文に記載する。

同じ `core-image-minimal` の基盤で、2つの成果物が持つ `(component, CVE, status)` の3項を1件として照合した。差は 216 件であり、そのうち 146 件は大きい SPDX の成果物だけに出現し、70 件は軽量な `yocto.json` だけに出現する。したがってどちらも他方の部分集合ではない。

SPDX の側の余剰は少数の component へ集中する。146 件のうち `glib-2_0-initial` が 35 件、`unzip-native` が 15 件、`grub-native` が 11 件であるのに対し、逆方向の 70 件には説明が付いていない。この基盤では SPDX の成果物が 1 ギガバイトを超え、軽量な `yocto.json` は 25 MB である。

ゲートの結果も成果物で変わるため、この基盤でゲートが失敗を出した component は、SPDX の成果物では 3 件、軽量な `yocto.json` では 1 件になる。差の 2 件は `perl-native` と `qemu-native` であり、軽量な形式はこの2つを記載しない。この差の明細は [ゲートが拒否した件数](gate.md#minimal-basis) が持つ。

2つの成果物が等価でないことは既知の欠落であるため、この欠落を含む一覧を [実装の状況](../status.md#known-gaps) が持つ。

## 人の判断へ到達したレコード {#reaching-a-human}

全 23,310 レコードのうち、人の判断へ到達したのは 20 件である。

| 到達の形 | 件数 |
|---|---:|
| `routed_to_L4` | 17 |
| `under_investigation` | 2 |
| `toward_not_affected` | 1 |

重複を含むこの3行のうち、17 件は upstream が `Ignored` と判定したものの見直しである。その内訳は `disputed` 9 件、`upstream-wontfix` 3 件、`cpe-incorrect` 3 件、`ignored` 2 件である。語彙に存在しない判定は推論では表現できないため、人の処理を要する。

この 17 件は、[justification の写像](#justification-mapping)が挙げる justification を持たない 17 statement と同一のレコードである。2つの 17 は偶然に一致した別の集合ではない。人へ回る理由と justification を持たない理由が同じ1つであるためである。

残存する 557 件は、人の判断へ到達した 20 件のいずれにも当たらない。バージョンの範囲で `affected` と確定する判定には、人の判断の余地が存在しないためである。

## `sbom-cve-check` の内部 {#inside-sbom-cve-check}

upstream の除外の解析は、影響ファイルの一覧を入力として要求する。`affected_sources` は CVE List V5 の `containers[].affected[].programFiles` に由来する一方、NVD 側はこの欄を持たない（`database/db_cvelist.py`）。

`programFiles` が空であれば、除外の解析は早期に返却して実行されない。このビルドでは、カーネルで 955 回動作し、それ以外では `curl` と `libpam` で各 1 件のみ動作した。カーネルの CNA がその項目を記入しているためである。

機構は upstream に存在して決定論的に動作するが、入力が供給されていない。その入力を供給することがエージェントの正しい位置である。影響ファイルをどこまで供給できたかは [証拠の出所](evidence.md#affected-files-coverage) が示す。

v1.3.1 から v1.3.3 へのあいだにロジックが移ったとき、フィルタが2つ追加された。

- `_filter_affected_files` は `Makefile` と `Kconfig` を影響ファイルから除外する。v1.3.1 では早期返却により unpatched が残っていたため、このフィルタは `not-applicable-config` の判定数を増加させる。
- `_filter_compiled_files` はソース一覧の妥当性を確認する。確認の対象は Linux カーネルのみであり、それ以外は無確認で受理する。この無確認の処理を通って、[compiled sources の設定](compiled-sources.md#filter-excluded-compiled-files) が記述する欠陥が成立する。

upstream の status は SPDX の関係として出力されるが、2つの成果物で件数が一致しない。

| upstream の status | SPDX の関係 | SPDX 成果物 | 軽量 `yocto.json` |
|---|---|---:|---:|
| Patched | `security_VexFixedVulnAssessmentRelationship` | 19,278 | 19,178 |
| Ignored | `security_VexNotAffectedVulnAssessmentRelationship` | 1,027 | 1,006 |
| Unpatched | `security_VexAffectedVulnAssessmentRelationship` | 557 | 557 |

Patched で 100 件、Ignored で 21 件の差がある一方、Unpatched は一致する。このうちパイプラインが読むのは軽量な `yocto.json` の側である。

`Unpatched` は `affected` として出力されるが、justification は持たない。関係の種別は `relationshipType: affects` であり、`statusNotes` が `version-in-range` または `no-version-ranges` のいずれかを持つ。この判定の根拠はバージョンの範囲の一致だけであるため、到達可能性の解析を含まない。

## justification の写像 {#justification-mapping}

upstream は `statusNotes` を OpenVEX の justification へ写像する。

| `statusNotes` | `justificationType` | 件数 |
|---|---|---:|
| `not-applicable-config` | `vulnerableCodeNotPresent` | 963 |
| `not-applicable-platform` | `vulnerableCodeNotPresent` | 26 |
| `disputed` | 不存在 | 9 |
| `cpe-incorrect` | 不存在 | 3 |
| `upstream-wontfix` | 不存在 | 3 |
| `ignored` | 不存在 | 2 |

`CVE_CHECK_VEX_JUSTIFICATION` は2つのクラスについてのみ定義されるため、1,006 件の `not_affected` statement のうち 17 件が justification を持たない。原因は、標準の語彙がこれらのクラスに対応する項を持たないことである。つまり、この 17 件は VEX の制限から生じている。

この 17 statement は、[人の判断へ到達したレコード](#reaching-a-human)が挙げる `routed_to_L4` の 17 件と同一のレコードである。表の下4行の 9 件、3 件、3 件、2 件がその 17 件である。

963 件の `not-applicable-config` の内訳と、ゲートがそれをどう扱ったかは [ゲートが拒否した件数](gate.md#reference-build-outcomes) が持つ。

`not-applicable-platform` から `vulnerableCodeNotPresent` への写像は、クラスとしては成立するが、個々のインスタンスでは疑問が残る。1つのクラスが2つの意味を持つためである。

- `base-files` の `CVE-2018-6557` は "Ubuntu specific motd update code" であり、コードを保持しない。
- `qemu` の `CVE-2023-0664` は "Issue only applies on Windows" であり、コードは存在する。

クラスを単位とする写像では、どちらを選択しても片方が誤る。

## 最も強い例となる `no-version-ranges` {#no-version-ranges}

25 件の `no-version-ranges` は、upstream の判定が適用可能性の証拠を持たない最も強い例である。advisory がバージョンの範囲を全く保持しないにもかかわらず、判定は `affected` になる。内訳は `linux-yocto` が 12 件、`libevent` が 10 件、`glibc` と `util-linux` と `util-linux-libuuid` がそれぞれ 1 件である。たとえば `glibc` の `CVE-2010-4756` と、`libevent` の `CVE-2026-63379` から `CVE-2026-63495` までがこれに当たる。

`cve-check-map.conf` が既に定義する `CVE_CHECK_STATUSMAP[unknown] = "Unknown"` には、「脆弱性の存否を結論できないときに使用する」というコメントが付いている。状態は存在するにもかかわらず、自動の処理はこれを使用していない。要望は [upstream へ報告すべき欠陥](upstream.md#defect-01-no-version-ranges) が記述する。
