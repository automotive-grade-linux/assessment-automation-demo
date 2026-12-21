# ゲートが拒否した件数

*English version: [English](../../en/findings/gate/)*

完全性ゲートが拒否した件数と、信用で受理した件数をこのページが示す。ゲートの条件そのものは [完全性ゲート](../design/gate.md#conditions) が定める。基盤と分母については、[基盤と分母](index.md#baseline) が定めたものをそのまま使う。

## 全 recipe で有効にした設定 {#enabled}

基準ビルドは、すべての recipe で `SPDX_INCLUDE_COMPILED_SOURCES` を有効にした。有効であるという値はビルドから読み取ったうえで、`enabled.json` へログとして残す。bbappend と distro の設定が上書きできるため、インクルードファイルの側を読まない。

compiled-sources index が持つ 231 component は、すべて有効の側に存在する。

## 基準ビルドのゲートの結果 {#reference-build-outcomes}

拒否の件数が 0 である基準ビルドのゲートの結果は、次のとおりである。

| 結果 | 件数 | 内訳 |
|---|---:|---|
| `pass` | 957 | 再比較を実施 942 件、`trusted` 15 件 |
| `fail` | 0 | — |
| `not_applicable` | 6 | `linux-yocto` 3 件、`openssh` 2 件、`perl` 1 件 |

ゲートが扱った対象は、upstream が `not-applicable-config` と判定した 963 件である。そのうち 957 件は tool が計算したものであるのに対し、残る 6 件は recipe の宣言である。判定の写像そのものは [一次評価が残したもの](primary.md#justification-mapping) が持つ。

## 修正前の同じイメージ {#before-the-fix}

compiled sources の欠陥を修正する前の同じイメージでは、結果が異なっていた。

| 結果 | 件数 | 内訳 |
|---|---:|---|
| `fail` | 8 | `cpio` 3 件、`perl` 3 件、`curl` 1 件、`libpam` 1 件 |
| 判定できなかったもの | 955 | — |
| `pass` | 0 | — |

インデックスが実際にコンパイルされたものの部分集合になったことで、拒否が判定へ変化した。この変化の前後の実測を `build-config/README.md` が持つのに対し、欠陥の内容は [compiled sources の設定](compiled-sources.md#filter-excluded-compiled-files) が記述する。

## `index_sanity` の分布 {#sanity-distribution}

`index_sanity` がソースの一覧をコンパイル済みの部分集合であるかどうかで測定した結果として、基準ビルドの 231 component についての分布は次のとおりである。

```
max_depth   0: 8   1: 13   2: 22   3: 25   4: 22   5: 18   6: 95   7: 13   8: 4   9: 6   10: 1   12: 4
compiled 拡張子の比   中央値 0.1367   最小 0.0   最大 0.8441
```

generic のテストは、パスが 50 以上、深さが 2 以上、compiled 拡張子が 1 以上、比が 0.10 以上の4条件を要求する。231 component のうち 129 件がこれを充足する。

| 不合格の理由 | 件数 |
|---|---:|
| 比のみ | 65 |
| compiled の件数と比 | 12 |
| 4条件すべて | 11 |
| 深さのみ | 4 |

残る 102 件は `not_affected` へ到達できないままであるため、そこへ到達したレコードが `under_investigation` になる。閾値の値は [語彙](../reference/vocabulary.md) が、校正の根拠は [compiled sources の設定](compiled-sources.md#sanity-ratio-calibration) が持つ。

## 方向ごとの条件と信用 {#verify-direction-trust}

検証の方向は、比較する影響ファイルの集合を要求するため、その導出をゲートより前に実行する。verify が参照するのは upstream が判定したレコードである。residual の集合は、定義として upstream が判定しなかったものである。したがって、2つの集合は重複せず、residual の集合だけでは比較が成立しない。

`scripts/derive-advisories.py` は `unpatched.json` の隣へ `verifiable.json` と、その和である `derivable.json` をログとして残す。ビルド `d39ec743a79d8f27` を `2026-08-27` のスナップショットで測定すると次のようになる。

```
verify の範囲、未決定         963 CVE
導出済み（推論なし）          469 CVE
重なり                          0
CVE のログを持つ verify の範囲   0
```

スナップショットは残存するもののログだけを持つ。したがって両方向を必須にすると、963 件の判定が拒否される。拒否されるもののうち 955 件は `linux-yocto` である。取得できない証拠を理由に判定を拒否すると人のレビューが 963 件増加するため、その運用は慎重でない。

このスナップショットが2つの方向をどこまで覆ったかは、基準ビルドについて測定してある。`derivable.json` は `(component, CVE)` の対を 1,514 件保持する。そこに現れる異なる CVE は 1,512 件である。スナップショットはその 1,512 件のすべてについて CVE List V5 のレコードを保持する。

同じスナップショットのパッチの側は、参照の全件に到達していない。`cve-records/` が `patch` タグで名指す参照は、34 件の CVE にまたがる 122 件の異なる URL である。そのうち 100 件を取得できた一方、残りのうち 2 件は HTTP 404 であり、20 件は GitHub のコミットの URL ではなかった。この 22 件は、証拠へ到達する経路を持たない参照である。証拠そのものを持たない CVE には当たらない。成果物の側の記述は [データの流れ（ループ）](../reference/dataflow-loop.md#advisory-snapshot) が持つ。

`comparison_redone` は、どのレコードが信用を使用したかを計上できる形にする。

| 基盤 | 結果と `comparison_redone` | 件数 | 意味 |
|---|---|---:|---|
| 基準ビルド | `pass`、`true` | 942 | 当方の比較が upstream と一致 |
| 基準ビルド | `pass`、`false` | 14 | 導出したパスが upstream に不存在 |
| 基準ビルド | `pass`、`false` | 1 | この CVE で影響ファイルの集合を未導出 |
| 基準ビルド | `fail` | 0 | — |
| 基準ビルド | `not_applicable` | 6 | recipe が宣言 |
| `d39ec743a79d8f27` | `pass`、`false` | 955 | 比較を再実行できない |
| `d39ec743a79d8f27` | `fail`、`true` | 6 | 当方の比較が upstream と不一致 |
| `d39ec743a79d8f27` | `fail`、`false` | 2 | ソースリストがソースリストでない |
| `d39ec743a79d8f27` | `not_applicable` | 6 | recipe が宣言 |

旧基盤の 955 件が再実行できない理由は1つである。955 件はすべて `linux-yocto` であり、その recipe が取得する `git2_*.tar.gz` はファイルツリーを持たない bare repository である。比較の相手になるファイルの一覧をその場で作れないため、`comparison_redone` が `false` になる。展開済みのクローンから一覧を得る手順は [証拠の出所](evidence.md#git-listings) が持つ。

基準ビルドで信用により受理したのは 957 件のうち 15 件である。15 件のうち 14 件は互いに同じ形をとるものであり、その影響パス（`drivers/hv/mshv_regions.c` と `kernel/sched/ext/ext.c`）が、その revision のカーネルツリーへ存在しない。この 14 件はカバレッジの空白に当たらない。

upstream がテストしない最初の2つの必須条件（`gate.compiled_sources_enabled` と `gate.index_sanity`）を、不変条件4が記述する。コンパイル済みソースの一覧に対する upstream の比較は信用により受理する。したがってレコードごとに、その信用を使用したかを記載する。レビュアがそれを確認できる形にするためである。

実データから提案された `not_affected` は 1 件である。`linux-yocto` の `CVE-2026-74729` であり、5つの条件すべてを確認済みであるが `requires_human` を保持する。この run の全体での `under_investigation` は 2 件である。

この 2 件の件数は、基盤が変わると3桁動く。同じ run 全体の数え方で、旧基盤 `d39ec743a79d8f27` では 976 件、前のビルド `254dd66f04c7e6e7` では 20 件であった。基準ビルドで 2 件に収まる理由は、ゲートが upstream の比較を 942 件について再実行できたことである。再実行できない基盤では、同じ条件が同じレコードを `under_investigation` へ送る。

旧基盤での 6 件の不一致は、upstream が影響なしと判定したレコードである。当方の比較は、そのうち影響パスの1つをコンパイル済みの集合へ検出した。パイプラインの他のどこもこれを捕捉しない。

## 再比較が使う upstream の照合規則 {#upstream-matching-rule}

`tools/aaa/gate.py` の `is_compiled` は upstream の照合規則をそのまま使うため、当方の独自の規則を持たない。basename で照会したうえで、両側へ先頭のスラッシュを付与した後の後方一致で判定する。判定を検証することは、その判定を生成した問いを立て直すことである。独自の規則を使用すると、判定について何も説明しない不一致を作成するだけになる。

規則の出所をファイルとバージョンで引用したうえで、テストは upstream の4行を転記したものと、次に挙げる判別が必要な例を照合する。

- 候補 `net/tun.c` に対する `et/tun.c` は、先頭のスラッシュを除外したときのみ一致する。
- 候補 `drivers/net/tun.c` に対する `net/tun.c` は等価ではなく、後方一致のときのみ一致する。

意図した相違として、`IGNORED_AFFECTED_NAMES` は比較の前に `Makefile` と `Kconfig` を除外するが、upstream はこの2つを除外しない。

この相違は一方向にのみ働くため、upstream はソースの一覧に `Makefile` を検出した場合、判定を出力しない。このとき当方は `no_affected_files` を報告して、レコードを人へ残す。upstream が到達しない `not_affected` へ当方が到達することはない。

## `core-image-minimal` での別の finding {#minimal-basis}

`core-image-minimal` の基盤では別の finding が出た。compiled sources が有効だったのは `linux-yocto` だけであるにもかかわらず、`libpam`、`perl-native`、`qemu-native` の3 component について、upstream が compiled-sources の解析から `not_affected` を導出していた。

この基盤で tool が出した `not-applicable-config` は recipe ごとに次のとおりである。

| component | 件数 | `SPDX_INCLUDE_COMPILED_SOURCES` |
|---|---:|---|
| `linux-yocto` | 152 | 有効 |
| `libpam` | 1 | 無効 |
| `perl-native` | 1 | 無効 |
| `qemu-native` | 1 | 無効 |

設定が無効な3 component から判定が出たことが finding であるのに対し、設定が有効な `linux-yocto` の 152 件はこの finding に当たらない。

同じ事実が分母で 1 件にも 3 件にもなる。出荷 component だけを数えれば 1 件であり、ビルドの時点の component も含めれば 3 件である。軽量な `yocto.json` から再現できるのは `libpam` だけであり、出荷 recipe のみを記載する成果物に `-native` の2つは出現しない。製品へ実際に影響するのも `libpam` だけである。`-native` の2つはイメージへ入らないため `componentNotPresent` で処理され、機構の例として残る。

| component | パス数 | `max_depth` |
|---|---:|---:|
| `linux-yocto` | 35,579 | 9 |
| それ以外のすべて | 36 以下 | 0 |

`libpam` が判定へ到達したのはその 9 パスであり、明細は tarball とパッチの名前である。本物のソースツリーは平坦にならないため、最も鋭い識別を与えるのは `max_depth` である。この基盤で使った閾値は `policy/triage-policy.yaml` に存在する。
