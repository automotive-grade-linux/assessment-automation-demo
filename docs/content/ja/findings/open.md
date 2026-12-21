# まだ計測していないこと

この一覧は、計測していない項目と、それが重要である理由を並べる。測定の基盤と分母は[基盤と分母](index.md)にあり、この一覧はその基盤の上で空いている穴を示す。

*English version: [English](../../en/findings/open/)*

## まだ計測していないこと {#not-yet-measured}

| 項目 | 重要である理由 |
|---|---|
| 組み上がったイメージ側のファイルの一覧 | `init_unit_evidence` はイメージについての問いである。登録済みの成果物はどれもその回答を持たない。L3 の提案が人の判定を待つ理由の1つである（[1世代の結果](generation.md#what-the-model-returned)） |
| ツールの結果への引用の再読み取り | `reconcile.py verify` が `subject.` と `context.` と broker の呼び出しを解決できない。正しく推論できた照合まで検証で失敗する。どう直すかは未決である。引用をもう一度実行するか、run のアクセスログと照合するかの2つがある |
| `sbom-cve-check` v1.3.3 での再測定 | Makefile のフィルタが判定の件数を変える。基準ビルドは v1.3.1 系の動作で測定している（[一次評価が残したもの](primary.md#inside-sbom-cve-check)） |
| `PREMIRRORS` 経由のソースの取得 | `scripts/fetch-sources.sh` は recipe 自身の URL だけを試すため、`openssl` のアーカイブへ到達しない |
| 判定の反転と再承認を実データで実施すること | シナリオテストでしか行使していない。訂正のループの残り半分である |
| `--triage-scope all` での run | ビルドのツールの CVE はサプライチェーンについての問題である。製品についての問いとは別に計測する価値がある（[製品の範囲](scope.md#triage-scope-all)） |
| sstate と `do_create_spdx` の signature | 凍結に穴が残る可能性がある（[実装の状況](../status.md#known-gaps)の既知の欠落） |
| パッケージハッシュの upstream での実装 | CISA 2026 Minimum Elements の2項目がそこで充足される（[upstream へ報告すべき欠陥](upstream.md#defect-10-no-package-hash)） |

この一覧は[実装の状況](../status.md#next)が参照する。次に実装する項目は、この表の行のうち効果の大きいものから選ぶ。

## この一覧の読み方

項目は計測していないことだけを挙げている。動かないことは挙げていない。実装の欠落は[既知の欠落](../status.md#known-gaps)が持つ。範囲外の決定は[意図して対象外とした範囲](../status.md#out-of-scope)が持つ。

計測していない項目を計測した場合、数値は[基盤と分母](index.md#baseline)の基盤の上で報告する。別の基盤で計測した場合は、基盤の識別子を数値と同じ場所へ添える。
