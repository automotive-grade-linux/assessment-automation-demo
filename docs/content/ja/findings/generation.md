# 1世代の結果

*English version: [English](../../en/findings/generation/)*

1つの世代を端から端まで実行した結果をこのページが示す。実ビルドから実 advisory と実モデルを経由して overlay へ到達した run である。基盤と分母については [基盤と分母](index.md#baseline) が定めたものをそのまま使い、一次評価の明細は [一次評価が残したもの](primary.md) が持つ。

## run が固定した入力 {#pinned-inputs}

再現に要る一覧として、この run は次の入力を固定した。

| 入力 | 固定した値 |
|---|---|
| databases | cvelist `add4ed97`、nvd-fkie `63d26bd7`。どちらもビルドの時点で `AUTOREV` から解決 |
| EPSS | モデル `v2026.06.15`、scored `2026-08-31T12:00:22Z`、366,526 行 |
| KEV | カタログ `2026.09.02`、1,694 エントリ |
| scanner | Grype 0.117.0。db は provider ごとに `2026-09-03` 取得 |

## residual の件数と計上の段階 {#residual-moves}

residual の件数は、どの段階で計上するかによって変わるため、分割の段階では 557 件であるのに対し、スキャナの finding を照合した後では 3,126 件である。

この2つは異なる問いへ対応するうえ、どちらも「人が検討すべき件数」を直接には表さない。引用するときは、どちらの段階の値かを同じ文に記載する。

## 二次意見のラベル別の件数 {#labels}

Grype が 243 component について返却した 2,922 件の finding は、408 種類の CVE を指す。スキャナへ渡す SPDX 2.3 の形は [識別子の到達](identifiers.md#package-per-component) が記述する。

`tools/sbom/crosscheck.py merge` は、一次評価と二次意見の対をラベルへ分類する。

| ラベル | 件数 | 意味 |
|---|---:|---|
| `secondary_only` | 2,569 | Grype が検出し、一次は何も記述しなかった |
| `primary_only` | 438 | 一次が検出し、Grype は検出しなかった |
| `both` | 119 | 双方が検出した |
| `suppressed_by_primary_vex` | 234 | 一次が Patched か Ignored と記述し、ゲートがそれを受理した |
| `corroborated_against_a_refused_verdict` | 0 | 一次が影響なしと記述し、ゲートがそれを拒否し、Grype がそれを報告した |

最後の行が 0 であるのは、このビルドでゲートが1件も拒否しなかったためである。修正前の基盤に存在した 4 件が、この照合の存在する理由である。

ゲートが upstream の判定を拒否した場合、残存する証拠の源はスキャナのみである。したがってスキャナを抑制すると、拒否の判定を支持する根拠が消失する。

## 推論より前に機械が解いた分 {#resolved-before-inference}

スキャナの finding 2,997 件のうち 2,815 件は、Grype の `matchDetails` で既に説明されるワイルドカード CPE の衝突である。これらは推論を要さずに解決したため、照合を要求したのは 107 件である。

## 重大度のカバレッジ {#severity-coverage}

20,556 件の異なる CVE に対する重大度のカバレッジは次のとおりである。

| 情報源 | 20,556 件のうちの件数 |
|---|---:|
| CVSS | 18,715 |
| EPSS | 全件 |
| KEV | 37 |

EPSS へ含まれない CVE は unknown としてログへ残す。0 として順位付けすると、公開の日付が後の脆弱性がキューの末尾へ並ぶためである。KEV はこの扱いの例外であるため、一覧に無いことは「既知の悪用が無い」を意味する。

## 提案と overlay {#proposals}

この世代が出力した提案は次のとおりである。

| 提案 | 件数 |
|---|---:|
| `affected` | 2,954 |
| `under_investigation` | 2 |
| `not_affected` | 1 |

`not_affected` の 1 件である `linux-yocto` の `CVE-2026-74729` は、承認が存在しないためリリースを保留する。

overlay は 2,957 の statement を保持する。差分の表示では 1 statement を 1 ファイルで表すため、レビューはこの diff を基準とする。レビューの基準に報告の文面を使うことはない。

ゲートの結果は拒否 0 件、`pass` は 957 件であり、その内訳を [ゲートが拒否した件数](gate.md#reference-build-outcomes) が持つ。影響ファイルは 555 件の異なる CVE のうち 491 件で解決したため、その内訳を [証拠の出所](evidence.md#affected-files-coverage) が持つ。

## モデルが返した内容 {#what-the-model-returned}

`skill-output.*.json` として run へ残るモデルの出力のうち、L2 は Haiku 4.5、L3 は Opus 5 であり、どちらも Bedrock 経由である。

L2 は 83 件の主題について 83 件の回答を返却したうち、16 件で影響ファイルを取得した。取得は `derived:advisory_text` として、強度 `weak` でログへ残る。

L2 が結果を出力するのは、`CVE-2023-3640` の `arch/x86/mm/cpu_entry_area.c` のように、advisory の本文が逐語でパスを含む場合のみである。残りが返却した空の配列は、「本文にパスが存在しない」という結果であるため、失敗として扱わない。

L3 が 15 件の主題について返却した 15 件の回答の結果は、次のとおりである。

| 結果 | 件数 |
|---|---:|
| 提案として受理 | 14 |
| — 証拠を充足（`complete`） | 0 |
| — 部分的（人を待つ） | 13 |
| — 拒否（`refused`） | 1 |
| 語彙に存在しない justification として除去 | 1 |
| 提案を辞退（`declined`） | 0 |

overlay へ出た `not_affected` 1 件は、L1 の影響ファイルの比較に由来する。`CVE-2026-74729` は L3 の推論を経由していないため、この表には現れない。したがって L3 の `complete` が 0 件であることと、overlay が `not_affected` を 1 件持つことは両立する。提案の件数は [提案と overlay](#proposals) が持つ。

`complete` が 1 件も出ないのは設計どおりである。受理した 14 件の証拠の欠落は次のとおりである。

- 10 件は `vulnerableCodeCannotByControlledByAdversary` の提案である。証拠は 2 項目のうち 1 項目を充足する。欠落は `deployment_boundary_statement` である。
- 4 件は `vulnerableCodeNotInExecutePath` の提案である。証拠は 3 項目のうち 1 項目を充足する。欠落は `entry_point_evidence` と `init_unit_evidence` である。

欠落したどの項目も人の陳述でしか充足できない（`satisfied_by: human_statement`）ため、モデルはそれを `decision_needed_from` へログへ残して人へ回す。

拒否の 1 件は、証拠の要件の非対称性が機能した例である。`CVE-2026-15308` について、モデルは `init_unit_evidence` を `confirmed: true` と主張した。この証拠の id が `machine_may: contradict_only` であるため、機械は肯定の側へ立てない。`tools/aaa/justification_proposals.py` はその主張を justification への反証として扱ったため、提案そのものを `refused` とした。モデルが確信を保持したことで、判定は `not_affected` から遠ざかった。

除去の 1 件は造語であるため、標準の語彙に存在しない justification として理由を伴って除外する。テストは文字列の一致で判定するため、意図の推測を実施しない。

イメージ側のファイル一覧をまだ計測していないことが、L3 の提案 14 件が人を待つ理由の1つである。未計測の項目は [まだ計測していないこと](open.md#not-yet-measured) が持つ。
