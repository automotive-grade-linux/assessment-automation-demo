# 製品の範囲

*English version: [English](../../en/findings/scope/)*

ホスト側のツールをトリアージの対象から除外したときに何件が動くかをこのページが示す。除外の規則そのものは [設計の全体](../design/index.md#product-scope) が定める。基盤と分母については、[基盤と分母](index.md#baseline) が定めたものをそのまま使う。

## `qemu-native` の CVE と製品の範囲 {#why}

`qemu-native` の CVE は、ビルド機で実行されたプログラムに付属するものであり、イメージへは含まれない。したがって製品の脆弱性対応の run では、人の判定の余地が存在しない。

どの component がこれに該当するかは、OpenEmbedded の recipe 拡張が持つ `is-native` のフラグとして SBOM が記載する。このビルドでは 771 component のうち 100 件へ設定されている。

## 除外した件数 {#counts}

基準ビルドで除外の対象になった件数は次のとおりである。

| 対象 | 件数 |
|---|---|
| `is-native` が設定されている component | 771 件のうち 100 件 |
| トリアージから除外したレコード | 23,310 件のうち 169 件 |
| 除外したレコードへ付与された提案 | 0 件。statement も出力されない |
| native を指す OpenVEX の product id | 2,957 件のうち 0 件 |

## 除外した component の成果物への残存 {#not-deleted}

除外した component は、削除されずに正規化インデックスと compiled-sources index の両方へ残存する。

ビルド用のツールの CVE は、ビルドを実行する者にとって実在の問題であるため、レコードの削除は、それが当初から存在しなかったという主張になる。

## statement への除外の効果 {#statements}

status は判定であるため、`gate.py propose` は除外したレコードを省略する。overlay は提案ごとに statement を1つ記載するため、文書の statement の数にその差が現れる。

仕組みを測定したビルド `254dd66f04c7e6e7` では statement が 153 件少なく、基準ビルドでは 169 件少ない。この除外が存在しなければ、消費者へ配布する文書がビルド用のツールについて `affected` と記述することになる。

## 1回の run だけ範囲を変える {#triage-scope-all}

1回の run だけスコープを変更する場合は、ポリシーを修正せずに、`scripts/assess-run.sh` か `scripts/propose.sh`、またはスコープを参照する3つのツールへ `--triage-scope all` を渡す。

仕組みを測定したビルド `254dd66f04c7e6e7` では、153 件の提案が復活した。内訳は `affected` 136 件と `under_investigation` 17 件である。基準ビルドではこの run を実行していないため、未計測の項目として [まだ計測していないこと](open.md#not-yet-measured) が持つ。

適用したスコープは `metrics.json` へログとして残す。上書きは run への入力であるため、ログへ残さない run は自身の statement の数を説明できない。

## スコープの規則を置く地点 {#where-the-rule-goes}

一次評価は native の component へ接触しないため、20,741 行はすべて `in_product` である。除外の対象になるレコードは、すべて二次意見とともに到着する。

パイプラインが読む軽量な `cve-check` の成果物には、upstream が評価したものだけが含まれる。一方スキャナが読むのは、このリポジトリが出力したインデックスである。そこにはビルドが作成したものがすべて存在する。

したがってスコープの規則は、レコードの合流する地点へ配置する必要がある。`tools/sbom/crosscheck.py merge` が、自身で作成するレコードへマークを付与する。分割の地点へ配置した規則では何も除外できなかったためである。

## 正当に見えて誤る導出 {#wrong-derivations}

この節が列挙する導出は、正当に見えながら誤るうえ、いずれも一見動作するため失敗が検出されないままになる。

`install` purpose を使う導出が1つ目である。この purpose は同じ問い（この component はイメージへ含まれるか）を意図している。これを使用すると、製品へ含まれる 19,468 件のレコードが除外される。そのうち 18,242 件は `linux-yocto` に属する。ターゲットの recipe の recipe 要素は `purposes: ["specification"]` を持ち、compiled sources の証拠はその要素へ付与される。カーネルはこの解析の存在する理由そのものであるため、purpose による判定はそれを最初に除外する。

名前による判定が2つ目であるのは、`-native` の接尾辞が双方向に誤るためである。`libtool-cross` はマークされていないホスト側のツールである。`perl-cross-1.6.4.tar.gz` が対象へ該当しないのは、その名前が指すのが取得の結果であり、component には当たらないためである。

スコープの値は、文書が対象について記述している内容から取得するため、名前の外見による推測を実施しない。

読み取る順序が3つ目であるため、マークは `sanitize.repair` より前に読み取る。この修復は、正しいライセンス式への変換の途中で recipe 拡張を除外する。除外の元になるものを除去する修復の後で導出した値は、きれいな `false` として読めてしまう。ここでの `false` は「製品へ含まれる」と区別できない。

もう1つの条件は照合の鍵であるため、レコードと component を element id で照合する。評価 SBOM は recipe を `glib-2_0` と表記し、インデックスは `glib-2.0` と表記する。名前だけで照合すると、`-native` のレコードがスコープの外で残存する。`tools/yocto/paths.recipe_of` が使用する表記は両方の文書で一致する。
