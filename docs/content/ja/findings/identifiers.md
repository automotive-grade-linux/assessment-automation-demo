# 識別子の到達

*English version: [English](../../en/findings/identifiers/)*

識別子を機械的に直せるかを測定した結果である。出荷 component の識別子がどこまで advisory のデータベースへ到達するか、purl の書き換えで到達が増えるか、識別子を持たない component へ CPE を合成すると何が出るかを、分母とともに示す。分母の定義は [基盤と分母](index.md#populations)が正本であり、設計の理由は [識別子と同一性](../design/identity.md)が述べる。

## すべての出荷 component にある識別子 {#reach}

基準ビルドの出荷 component について、識別子の候補と到達の件数は次のとおりである。

| 測定した内容 | 件数 | 分母 |
|---|---|---|
| 識別子の候補を1つ以上持つ | 435 | 435 |
| advisory のデータベースへ到達し得る識別子を持つ | 31 | 435 |
| 識別子の候補を複数持つ | 419 | 435 |
| purl をまったく持たない | 0 | 435 |
| CPE の `vendor` が `*` である（出荷分の CPE 文字列） | 400 | 451 |

存在と到達は別の事象である。出荷の対象の 435 component のすべてが CISA 2026 Minimum Elements の Component Identifiers を充足するのに対し、そのうち advisory のデータベースへ到達できる識別子を持つのは 31 件である。

候補が複数あっても到達は増えない。Yocto は 419 の出荷 component について複数の候補を出力しているが、到達を決めるのは消費する側の制約である。フォーマットの側がこれを決めるのではないことは、[識別子と同一性](../design/identity.md#consumer-limit)が述べる。

`curl` の recipe 要素は候補を7つ持つ。`pkg:yocto/core/curl@8.19.0` と6つの CPE であり、CPE の vendor は `curl`、`libcurl`、`haxx`、`daniel_stenberg` である。

## purl 文字列を分母にした場合の数値 {#by-string}

component を分母とするか文字列を分母とするかで数値が動くため、引用する前に、どちらの種別を使ったかを明記する。

全 771 component の purl 文字列 625 本のうち、602 本が `pkg:yocto` である（96.3%、分母 625）。CPE 文字列 643 本のうち、551 本は vendor が `*` である（分母 643）。

同じ事実が、component を分母とすれば 400（分母 451）になり、文字列を分母とすれば 551（分母 643）になる。数値だけを引き写すと比較できない。

## purl の書き換えによる到達 {#purl-rewriting}

3つの調査はすべて Grype 0.117.0 に対して実施した。データベースは v6.1.9、built `2026-08-27T09:17:14Z` である。

どの形がそもそも一致するかを、適用される CVE が多い `curl 7.61.0` で測定した。複数の形式を1つの SPDX 2.3 の文書へ記載して、同じスキャナへ与えている。

| 記載した識別子 | 一致した件数 |
|---|---|
| `pkg:yocto/core/curl@7.61.0` | 0（エコシステムが無く matcher が無い） |
| `pkg:generic/curl@7.61.0` | 0（`--add-cpes-if-none` でも 0） |
| `pkg:conan`、`pkg:github`、`pkg:npm`、`pkg:cargo` | 0 |
| `cpe:2.3:a:*:curl:7.61.0` | 60（`cpe-match`、ワイルドカードの vendor） |
| `cpe:2.3:a:haxx:curl:7.61.0` | 59（`cpe-match`） |
| `pkg:deb/*`、`pkg:rpm/*`、`pkg:apk/*` | 0（distro を主張しない限り） |

purl を変換しても到達しない。追加の主張をせずに advisory へ到達できる形式は CPE だけであるため、「変換」の具体化は vendor の判定になる。文字列の整形では閉じない。

## 他者の製品についての主張となる distro の purl {#distro-claim}

`--distro` を指定すると、すべての OS パッケージの purl が一致するうえ、purl 自身の namespace は無視される。

| 記載した識別子 | `--distro rhel:8` | `--distro debian:10` |
|---|---|---|
| `pkg:deb/debian/curl@7.61.0` | 61（namespace `redhat:distro:redhat:8`） | 50（namespace `debian:distro:debian:10`） |
| `pkg:rpm/redhat/curl@7.61.0` | 61（namespace `redhat:distro:redhat:8`） | 50（namespace `debian:distro:debian:10`） |
| `pkg:deb/debian/curl@7.64.0-4` | 23 | 40 |

3つが帰結する。purl へ記載したエコシステムは何も決定せず、`pkg:rpm/redhat/...` が Debian のトラッカーから結果を取得する場合がある。件数は主張する distro へ依存する。

返却されるバージョンは Debian の `7.61.0-1` である。upstream のリリースのバージョンの番号はこれと異なる。distro の revision の文字列が判定へ影響するため、Yocto のバージョンが、外部のバージョンの体系と比較されることになる。

Yocto のイメージについて `debian:10` を主張すると、製品に関して虚偽の statement を出力することになる。影響も不利な方向へ偏る。別の distro の「7.61.0-1 で修正済み」は、このビルドが持つ CVE を隠蔽し得る。

upstream への指摘が1件ある。Grype が purl の namespace を `--distro` に従って無視する動作は、そのプロジェクトのトラッカーへ属する。`pkg:rpm/redhat` を指定して Debian のデータを取得する呼び出し側は、`vulnerability.namespace` を読むこと以外に確認の手段を持たない。

出荷の後の再照合は、同じ写像を別の問いへ当てるものであり、その測定は [出荷の後の再照合](recall.md#post-ship-recall)にある。

## 識別子の無い component へ CPE を合成した結果 {#synthesised-cpe}

識別子を持たない 404 件の出荷 component に対して、`cpe:2.3:a:*:<recipe>:<version>` と `cpe:2.3:a:<recipe>:<recipe>:<version>` の2形式を提示した。合計 808 エントリであり、結果を component の単位で再集計した。

```
578 件の一致（重複を含む。560 件はワイルドカード vendor、18 件は vendor = product）
404 件のうち 176 component が何かに一致した
560 の (component, CVE) 対
    459  一次評価が既に報告している
     98  同じ CVE が既に同じ recipe の兄弟のサブパッケージへ付与されている
      0  別の recipe へ帰属
      3  一次評価がまったく含まない CVE
```

残る3件のうち2件は、有用性よりも教訓として意味を持つ。

- `CVE-2022-21227` は `cpe:2.3:a:ghost:sqlite3:*:*:*:*:*:node.js:*` である。npm のパッケージ `sqlite3` で vendor がワイルドカードの指定だったため一致した。純粋な名前の衝突である。
- `CVE-2013-4577` は `cpe:2.3:a:gnu:grub:-:*` である。Debian のパッケージングのパッチであり、CPE の version は `-` である。product は正確だが、finding はこのビルドへ適用されない。

実用になる finding は追加されなかったが、証拠に支持される経路と比較すると差が出る。`openssh` は凍結された bundle の `SRC_URI` の host から vendor `openbsd` へ解決され、19 件が一致する。この経路には衝突が無く、vendor の推測と確立が、雑音と証拠を分離する。

404 件のうち 228 件は何にも一致しなかったため、スキャナがその名前を認識していないことを意味する。これを「脆弱性が無い」と解釈すると、識別子の欠落が未検出の脆弱性を隠蔽する。したがって不変条件4を、最も破りやすい地点で破ることになる。

## 信頼度ごとの件数 {#three-tiers}

すべての一致の信頼度をスキャナ自身の説明から導出すると、基準ビルドの照合は次のようになる。導出の元にしたのは、スキャナが自分の照合について記録した内容である。配布するファイルからは導出していない。

| 信頼度 | 件数 | 何で一致したか |
|---|---|---|
| `identity` | 122 | 実在の vendor を持つ CPE |
| `weak` | 2,566 | 名前が一致し、それ以外は何も一致しなかった |
| `lookup` | 0 | 他の distro のパッケージであると主張する経路 |

一致 2,688 件のうち 2,566 件、すなわち二次意見の 95% は名前だけの一致である。件数では `weak` が `identity` を上回るが、その原因は Yocto 自身の識別子にある。Grype の照合の仕組みがそれを決めているのではない。SBOM が `cpe:2.3:*:*:<product>` を vendor 未指定で出力するため、ほぼすべての一致が製品名とバージョンで到達する。

この run に `lookup` の finding は無い。distro を名乗る写像を誰も承認していないためである。

名前だけの一致の大半は推論より前に解決する。`tools/aaa/reconcile.py` が 2,997 件の finding のうち 2,815 件を、Grype の `matchDetails` からワイルドカード CPE の衝突として解決するためである。内訳は[1世代の結果](generation.md#resolved-before-inference)にある。

証拠に支持された識別子で取得したのが、この 122 件の `identity` の一致である。レジストリを置く理由がここにあり、証拠とともに承認された写像は、finding を `weak` の行から `identity` の行へ移す。このビルドについて信用できる結論は `identity` の行だけである。

信頼度の値の定義は[語彙](../reference/vocabulary.md)が正本である。

## プログラムで強制する2つの帰結 {#enforced-consequences}

`lookup` の finding は `tools/aaa/gate.py` が `under_investigation` より下げない。component を別の distro のパッケージとして指定すると、残るのはその distro のパッチの状態である。

distro を名乗る写像が承認されていないため `--scan-lookup` を渡していないが、渡していない run でも上限の規則は残る。

前のビルドでは、この規則が 18 件の finding を移した。別の方法では `affected` と記録されたものである。スキャナの finding のうち、そのビルドが適用するパッチが示す CVE は、パッチとともに報告される。`affected` としては記録しない。基準の run では、既定の提案に反する証拠を持つ finding が 17 件である。

パッチが名指す CVE の件数は[出荷の後の再照合](recall.md#patch-named-cves)が正本である。

## component ごとに出力する1つの package {#package-per-component}

上の2つの表は、識別子の候補ごとに package を1つ出力していた時代の結果から導出している。以降は component ごとに package を1つ出力して、その component が持つすべての識別子をそこへ追加する。

変更の理由は、前のビルド `254dd66f04c7e6e7` について前後で測定されている。右の列は run `254dd66f04c7e6e7-gen2`、manifest `sha256:bc96bbef45a41e2be715f8cc384ae12d3ae6fbeff775945f556d1c6d8523ccec` である。

| 測定した内容 | 候補ごとに package 1つ | component ごとに package 1つ |
|---|---|---|
| SPDX 2.3 の出力の package 数 | 1,268 | 617 |
| スキャンの一致 | 2,976 | 2,891 |
| purl を持つ finding | 0 | 2,891 |
| 言語エコシステムの推測による一致（`github:language:*`） | 20 | 0 |
| `needs_reconciliation` | 154 | 107 |
| 提案の `under_investigation` | 38 | 37 |

左の列はこのリポジトリから再導出できない。出力を変更すれば再スキャンを要求するうえ、変更前のスキャンを含むスナップショットは後続のバージョンの作成の時点で削除した。日付付きのスナップショットは不変であるため、古い数値はここへ記録として残り、成果物には残らない。

基準ビルドで同じ3項目を測定すると、package 617、一致 2,922、`needs_reconciliation` 107 になる。package の数が一致するのは component の数が同じイメージであるためであり、一致の件数が動いたのは advisory が進行したためである。

候補ごとに package を分けると、VEX の文が finding へ到達しない。Grype は VEX の文の product を、finding が記載された package の purl と照合する。候補が別々の package へ記載されている場合、CPE のみの package へ記載された finding には purl が無い。したがって `tools/aaa/vex_consumer.py` が報告していた 0 は、消費する側に原因を持たない出力の問題であった。

候補ごとの展開は衝突も生成していた。言語エコシステムの推測により配布された 20 件はすべて誤検知であり、うち 17 件は、Grype が Yocto の recipe `tar` を同名の npm のパッケージと誤認したものである。package へ `pkg:yocto` の purl を明示すると推測は止まる。

CycloneDX ではこれを表現できない。component は `purl` 1つと `cpe` 1つしか持てないため、スキャナの境界では SPDX 2.3 を使う。
