# scripts とワークフロー

*English version: [English](../../en/reference/scripts/)*

`scripts/` の各ファイル、`.github/workflows/` のワークフロー、`scenarios/` と `tests/` と
`runs/` が何をするかを示すインデックスである。実行の経路を追うときに引く。`tools/` と
`skills/` は[tools と skills](files.md)にある。

## `scripts/` は1つの仕事を1つ担う {#one-job}

1つのスクリプトが1つの仕事を担当する。組み合わせはスクリプトの外で発生する。すなわち別の
スクリプトか justfile のレシピである。

外界はここが担う。ネットワーク、モデルの呼び出し、GitHub への操作はここにしか
無い。`tools/` は決定論的である。ネットワークへ出ない。

そのうち、手元で状態を見るものと整えるものを先に挙げる。

| ファイル | 仕事 |
|---|---|
| `init-env.sh` | `.env` を書く。この機械についての回答3つ（ビルドツリーの場所、評価するイメージ、バリデータの jar の配置先）を対話で照会する。イメージは推測できない。deploy ディレクトリには過去にビルドしたイメージがすべて積もるためである |
| `clean.sh` | run が残したものだけを削除する。`registry/` には触れない。追跡している状態の削除は判断であるため、`--registry` で明示させる。ツリーが clean かどうかは別の問いである。`preflight.sh` が持つ |
| `preflight.sh` | push より前に確認する。テスト、ツリーが clean であること、registry に個人や機械を名指しする情報が無いこと、巨大な blob が無いことである。registry はコミットするため、入ったものは後から取り除けない |
| `show-registry.py` | 何が登録されているか、そしてそれを持つ費用を出す。ビルドとデータベースのリビジョン、ディスクと git 上のサイズである。合成の登録には印を付ける |
| `show-coverage.py` | 登録済みの各ビルドの CISA 2026 Minimum Elements のカバレッジを出す。計算ではなく view である。`tools/sbom/normalize.py` が index へ記録した値を読み返す。各行が分母を伴う |

## パイプライン {#pipeline-scripts}

| ファイル | 仕事 |
|---|---|
| `in-build-env.sh` | bitbake のビルド環境の内部でコマンドを1つ実行する。`env(1)` と同じ形である。環境を整えて exec するだけである。`bitbake` 系を呼ぶものはすべてこれを通る。引数は source より前に配列へ退避する。bitbake-setup のラッパが `set --` で位置パラメータを消すためである |
| `resolve-build.sh` | ビルドへ照会し、回答を `KEY=VALUE` で出力する。読み取りだけを行い、何も記録しない。`eval` できるため他と組み合わせられる |
| `extract-local.sh` | ビルド機で手で実行する stage 0-4 である。登録で停止する。どこに何があるかを自身では調査せず、`resolve-build.sh` の出力を `eval` して工程を実行する。bitbake を要求する3工程だけが `in-build-env.sh` を通る。recipe 変数の中間ファイルは `mktemp` で run の外へ置く。register は run にあるものをすべて複製するため、run の内部へ置くと、bundle が component ごとに持つ値の2つ目になり、しかもダイジェストに含まれない出所を registry へ置くことになる |
| `check-extract-result.sh` | `extract` が何を作ったか、そして評価へ回せるかを一度に確認する。実行した CLI を1行ずつ出力する。報告と判定を混ぜない。判定は4つである。最後は `registration_digest` の再計算である |
| `fetch-sources.sh` | Skill へ source を出すための upstream のアーカイブを取得し、違うものを拒否する。URL と digest の両方が登録に由来する。digest が一致しないアーカイブは保持せず削除する |
| `fetch-validator.sh` | 固定した SPDX のバリデータを取得し、それ以外を拒否する。リポジトリでツールを取得する唯一の場所である。バージョン、URL、期待するダイジェストは引数で受ける |
| `derive-advisories.py` | advisory スナップショットのビルド由来の半分を、登録の内容とビルドが固定した CVE データベースから導出する。ネットワークは不要である。residual の定義は自前で書かず `tools.yocto.partition` を呼ぶ |
| `fetch-advisory-data.sh` | EPSS と KEV を取得する。保証のレベルが異なる2つを扱う。EPSS の出所は FIRST である。日付付きのファイルを公開して残すため、run は同じ日のファイルを再取得できる。KEV の出所は CISA である。公開するのはその時点のカタログ1つだけであるため、このリポジトリのコピーが唯一の記録になる。EPSS は `.gz` を展開して置く。`severity.py` が拡張子でリーダを選ぶためである |
| `prefetch-patches.py` | fix commit の `.patch` を1回だけ取得して固定する。ライブでの取得に依存する導出はレート制限で回答が変わるため、ここでネットワークを使う |
| `scan-image.sh` | Grype へ二次意見を要求する。`tools.sbom.crosscheck export` の SPDX 2.3 を入力とし、出力を run が引用するファイルとして固定する。`AAA_GRYPE` で実体を差し替えられる |
| `scan-lookup.sh` | 探索側のスキャンである。`use: lookup` の識別子を持つ component だけを対象として、distro を名乗って Grype へ照会する。主張が異なるため `scan-image.sh` と別のプログラムである。件数は[出荷の後の再照合](../findings/recall.md#post-ship-recall)にある |
| `build-advisory-snapshot.sh` | 上の4本を合成して、日付名の変更しないスナップショットを1つ作る。`snapshot.json` へ何をどこから取得したかと digest を記録し、`synthetic: false` を設定する |
| `resolve-identities.sh` | 名前の照合を意図して実行する。抽出へは置かない。ビルド機に資格情報が無く、抽出物は registration digest に覆われるためである。run ごとにも実行しない。キューが空であれば何もせず 0 で終了する。費用の形は[識別子は一度承認すれば以後の世代で再利用する](../findings/recall.md#identity-paid-once)にある |
| `fetch-pinned-inputs.sh` | 登録済みのビルドの入力を run へ解決し、`registration_digest` を再計算して検証する。部分的な実装である。digest だけで登録された巨大な成果物の取得は配線しない |
| `assess-run.sh` | 1世代分の評価の一式である。ローカルのシナリオテストと GitHub のワークフローが呼ぶ唯一の同一のスクリプトである。registry 解決から PR 本文までを順に実行する |
| `assess-local.sh` | 1世代を手で実行する。`assess-run.sh` が引数で受け取る3つ（使うスナップショット、世代の番号、前世代の overlay）をローカル向けに解決するだけである。推論の経路の選択は CI と同じ規則である |
| `run-skill.sh` | Skill を凍結済みの run に対して実行する。入力の entitlement の表を持ち、出力を受理する前に検査する。モデルの呼び出しは意図して未実装であり `AAA_SKILL_RUNNER` へ委譲する |
| `skill_loop.py` | Skill が実際に要る harness である。subject を1件ずつ、broker を通して読ませる。broker の呼び出しは run ディレクトリとともに行うため、アクセスログへ残る。subject ごとに会話を分け、履歴を持たない。ターンを使い切った subject は失敗として報告し、何も採らない |
| `assess-packages.sh` | `integrated-assessment` Skill へ、見る価値のあるパッケージについて照会する。`assess-run.sh` とは別である。subject がレコードではなくパッケージである。世代ごとに回すと読まれない回答へ費用を払うためである。subject の一覧は `tools/aaa/package_view.py` が出す |
| `propose.sh` | gate propose から finalize までを順に実行する。影響ファイルやエビデンスバンドルが無い場合は「提案できない」と表示して空で続行する。劣化ではなく正しい結果である |
| `openvex.sh` | run の OpenVEX 文書を作り、同じ流れで両方の検査へ掛ける。適合しない文書は run を失敗させる。3つの主張を混ぜずに出力する。自前の検査、vexctl、grype である。組み立てる3つの引数には出所がある。author は `AAA_VEX_AUTHOR` か、無ければこのチェックアウトの git の identity である。timestamp は manifest の `frozen_at` である。action statement は `policy/triage-policy.yaml` である。`propose.sh` と `just openvex` はどちらもこのスクリプトを呼ぶため、同じ組み立てを共有する |
| `fetch-vexctl.sh` | 固定した `openvex/vexctl` のバイナリを取得し、release の digest と一致しないものを拒否する。`fetch-validator.sh` へ2つ目の仕事を足すのではなく兄弟とした |
| `validate-registered.sh` | 登録済みの全文書を、もう一度 SPDX の実装へ掛ける。run が残したものではなく登録済みの成果物を対象とする。受領者が受け取るのはそちらであるため、registry を何かが編集していないかもここで見える |
| `skill-regression.sh` | `tools.aaa.regress check` の薄いラッパである。corpus が無い1世代目は 0 で終了する |
| `run-scenarios.sh` | シナリオテストである。ループの全体をローカルかつオフラインで1コマンドで実行し、ワークフローが呼ぶものと同じスクリプトの鎖を通る。3つのケースを扱い、自身が持つ状態を開始の時点で消去して冪等にする |

## 改善のループ {#improvement-scripts}

| ファイル | 仕事 |
|---|---|
| `classify-improvement.sh` | `improve: <target>: <detail>` を1つの成果物へ振り分ける。散文からの推測は拒否する。誤配は後に再出現として現れ、収束の測定を壊す。`upstream_cve_status` はこのリポジトリを離れる |
| `update-registry.sh` | 承認された識別子の写像を記録する。証拠 id が無ければ拒否する |
| `update-policy.sh` | しきい値を1つ書き換える。存在しない鍵は作らない。YAML の再出力でコメントが失われることを警告する |
| `update-skill.sh` | 未実装である。かつここでは実装できない。指示文の書き換えは置換ではなく推論である。証拠を伴う変更の要求を組み立てるところまでを実施する |
| `open-pr.sh` | 世代のレビューのプルリクエストを開く。本文の組み立ては `tools/aaa/pr_body.py` である。ブランチの命名と remote は規約であるため `AAA_BRANCH_PREFIX` と `AAA_BASE_BRANCH` を要求する |
| `open-skill-pr.sh` | 訂正のプルリクエストの本文である。マージの前のチェックリスト（回帰の再承認、しきい値の変更の理由の記録、upstream へ提出すべきかの判断）を伴う |
| `register-vex.sh` | run の承認済み OpenVEX 文書を registry へ記録する。マージの時点で `review-merge.yml` が実施するのと同じ行為を、remote の無い機械でも実行できる形としたものである。承認者は引数で渡す |
| `serve-review.sh` | この機械の registry と runs に対してレビューのアプリケーションを起動する。仕事は1つであるため、serve と別の仕事を切り替えるフラグは無い。読み取り先は `AAA_REGISTRY` と `AAA_RUNS` が決める |
| `walkthrough.sh` | パイプラインを人の前で一通り実演する。工程と、それが作った成果物を 18 の手順で順に提示し、実行するコマンドを毎回表示する。既にあるプログラムを呼ぶだけであり、工程のロジックを持たない。フラグは `--pause`、`--from N`、`--to N`、`--plain`、`--run-extract` である。ビルドの抽出は既定では表示だけとする。bitbake に 12 分から 20 分を要するためであり、実際に実行するのは `--run-extract` を渡したときだけである。記録するのは評価の工程だけである。正規化の出力は `mktemp -d` の下へ置く |
| `publish-pages.sh` | ビルド済みのサイトを、ツリーを全体で置き換える1コミットとしてブランチへ置く。ビルドは実施しない。Pages がワークフローの成果物ではなくブランチを配信できるようにするためである |

## モデルの呼び出し {#runners}

`AAA_SKILL_RUNNER` の契約の実装である。

| ファイル | 内容 |
|---|---|
| `anthropic_runner.py` | 第一党の API である。層ごとにモデルを固定する。呼び出す側が安いタスクを独自に高いモデルへ昇格できないようにするためである。会話ではなくバッチである。JSON として解析できない出力は拒否する |
| `bedrock_runner.py` | AWS Bedrock である。同一の契約、同一の層ごとの固定である。資格情報は環境の AWS チェーンから取る。モデルの id は既定値を持たず必須である |
| `stub_runner.py` | 決定論的なスタンドインである。推論のステップの周囲を動かすためのものである。判断のシミュレーションではない。全出力へ `_synthetic: true` を付ける |

## `.github/workflows/` {#workflows}

7ファイルである。抽出のワークフローは置いていない。抽出はビルドツリーのある機械を要求するため、
self-hosted runner が前提になる。代わりに `scripts/extract-local.sh` を手で実行して
`registry/` を push する。登録がトリガである。

| ファイル | 内容 |
|---|---|
| `tests.yml` | 不変条件のテストとオフラインのループを、プルリクエストと push で実行する。これが無いと、push した後は誰も検証していない状態になる。`just` を経由しない。レシピは1行である。タスクランナーを導入する手間に対して得るものが無いためである |
| `assess.yml` | 1世代分である。登録の push、dispatch、週次のスケジュール（advisory が動く2つ目の時計）で起動する。build、世代、前世代の overlay を解決し、トランスポートを選び、`scripts/assess-run.sh` を呼び、プルリクエストを開く |
| `register-scenario-build.yml` | GitHub 側の入口である。合成テストデータを registry へ登録してコミットし、assess を dispatch する。`GITHUB_TOKEN` の push は push トリガを起動しないためである |
| `review-merge.yml` | レビューの終わり方が2通りある。assessment のプルリクエストのマージは承認である。証拠のフィンガープリントとともに corpus へ記録する。improvement のプルリクエストのマージは、入力が変わったため次世代を dispatch する |
| `skill-update.yml` | `improve:` コメントの振り分けから、名指しされた成果物への適用、回帰の確認、訂正のプルリクエストを開くこと、元のプルリクエストへの報告までを行う。振り分けられないコメントは理由を返して失敗する |
| `pages.yml` | 固定したバージョンのサイトジェネレータで `docs/` をビルドし、`scripts/publish-pages.sh` を呼んでサイトを `gh-pages` へ置く。Pages はそのブランチを配信する。Enterprise Server に artifact v2 の API が無いためである |

## `scenarios/` {#scenarios}

合成テストデータである。すべて synthetic である。そのように明記する。

| ファイル | 内容 |
|---|---|
| `README.md` | GitHub 版（登録がトリガ、プルリクエストがレビューの対象）とローカル版の両方の手順、リポジトリの設定、3つのケースの説明、何がスタブであり、どう外すか |
| `make_fixture.py` | 決定論的な合成テストデータを生成する。アーカイブの mtime を固定する。component が1ケースずつに対応する |
| `register_fixture.py` | 合成テストデータを本物の手順で登録する。`tools/aaa/register.py` を通し、digest は下流で検証される。advisory スナップショットは別の時計で動くため、build の隣へ置く |
| `review.py` | シナリオ側のレビュアの操作である。`approve` だけであり、提案の無いレコードの承認は拒否する |

## `tests/` {#tests}

| ファイル | 内容 |
|---|---|
| `test_invariants.py` | `AGENTS.md` の不変条件を1件ずつ固定するテストである。カバレッジのためのテストではない。失敗は「ヘルパが壊れた」ではなく「設計がずれた」を意味する。文書側の監査も含む |
| `test_scenarios.py` | 合成テストデータが実際のパイプラインを通り、設計どおりの verdict へ着地することを確認する。各アサーションが1ケースに対応する |
| `audit.py` | 機械的な一巡である。全ツールと `webapp/` の全モジュールが import できること、`--help` が通ること、文書化されていること、テストがあること、Skill の frontmatter、スクリプトの shebang と `set -euo pipefail` と実行の権限、廃止した分母、存在しないファイルへの参照、YAML の解析を見る。`just audit` で実行する |

残りは領域ごとのテストである。`test_audit_advisory.py` のような `test_audit_*` は成果物の
一巡を確認する。`test_layers.py` は import の向きを、`test_openvex.py` や `test_schema.py` は
形式を固定する。

## `runs/` {#runs}

`README.md` が1行だけある。評価の run の出力先である。手で編集しない。訂正が入力として
入るためである（不変条件7）。
