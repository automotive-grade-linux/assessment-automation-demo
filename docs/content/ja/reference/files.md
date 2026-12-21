# tools と skills

*English version: [English](../../en/reference/files/)*

このページは、`tools/` と `skills/` の各ファイルが何をするかを1行から3行で示すインデックスである。正典は各モジュールの docstring であるのに対し、このページはその要約にとどまるため、両者が食い違う場合はコードを正とする。

## ディレクトリの役割 {#directories}

| ディレクトリ | 内容 |
|---|---|
| `tools/` | 決定論的な半分。モデルの呼び出し、ネットワーク、出力へ影響する時刻の読み取りはいずれも禁止する。3つのレイヤーへ分ける。`sbom/` はどのプロジェクトでも要求される SBOM の作業、`yocto/` は1つの生成元に固有の事情、`aaa/` はこの PoC である。import は常に下向きにしか向かない |
| `skills/` | 推論。procedural Skill は固定された入力から事実を取得し、reasoning Skill は入力を横断して提案する |
| `policy/` | 証拠要件としきい値。manifest へダイジェストとして取り込まれる |
| `schema/` | 各成果物の `schema` フィールドが何を指すか。JSON Schema 2020-12 を識別子ごとに1ファイル置き、まだ記述していない形式の一覧も持つ |
| `runs/` | 評価の run ごとに1つ。追跡せず、手で編集しない |
| `registry/` | 追跡の対象。監査が判定を再導出する対象であるため、LFS ポインタの背後ではなく diff を取れる状態で置く |
| `scripts/` | オーケストレーションと外界。ネットワーク、モデル、GitHub |
| `build-config/` | 参照ビルドの設定要素と、各行の理由 |
| `scenarios/` | 合成テストデータ。すべて synthetic である。そのように明記する |
| `tests/` | 不変条件を1本ずつ固定するテストと、機械的な監査 |
| `webapp/` | レビュー用のアプリケーション。GitHub のレビュー経路の**代替**である。リポジトリはどちらか一方だけを使う。標準ライブラリのみ、既定は loopback、書き込み経路はプログラム3本 |

ディレクトリの境界は、そのまま判断の境界としている。そのため `tools/` の内部へモデルの呼び出しを置く必要が生じた場合は、要件よりも設計がずれていると判断する。

import の向きは2つの禁止として定義される。`sbom/` が `yocto/` と `aaa/` のどちらにも依存しないことと、`yocto/` が `aaa/` に依存しないことである。各レイヤーを単独のプロジェクトとして分離できるのは、この import のグラフが持つ性質によるものである。この性質は、ディレクトリの名前に由来するものではない。

向きを誤った import は、それ自体が動作するため検出しにくい。したがって結合は、レイヤーを分離しようとする日まで残る。その時点では、誤った依存が構造を支えている状態になっている。

モジュールがどのレイヤーへ属するかは主題で決定するため、呼び出し元には依存しない。`paths.py` の `canonical_path` と `recipe_of` を `spdxio.py` へ置かずに `tools/yocto/` へ置いている理由は、Yocto の SPDX の文書 id の形を解析することにある。`score.py` も、同じ判別によって置き場所を決めた例である。一般的な順位付けに見えるが、重み付けの対象が1つの生成元の語彙であるため `tools/aaa/` に置いている。こうした配置のずれは、import のテストが捕捉しない。

`scripts/` とワークフローは[scripts とワークフロー](scripts.md)、`webapp/` は[レビューのアプリケーション](webapp.md)にある。

## 読む順序 {#reading-order}

読む順序に迷った場合は、`spdxio.py` → `partition.py` → `gate.py` → `overlay.py` の順に読む。この4本でこのプロジェクトの主張が一周するためである。

## `tools/sbom/` {#tools-sbom}

ここにある 11 モジュールの対象は、どのプロジェクトでも要求される SBOM の作業であるため、このレイヤーは Yocto を知らない。

ここへ置くかどうかは、bitbake を聞いたことのないプロジェクトに対してその説明がそのまま通じるかという1つの問いで決める。このレイヤーが依存してよい範囲は、標準ライブラリ、`ijson`、`sbom/` の他のモジュールまでである。

| ファイル | 役割 |
|---|---|
| `spdxio.py` | SPDX 3.0.1 JSON-LD を流し読みするヘルパ。`@graph` を1要素ずつ読み、文書を全体として読み込まない。評価用の SBOM が数 GB へ達するためである |
| `normalize.py` | image SBOM を、残すべきものとループが要るものへ縮約する。出力は2つで、`normalized.spdx.json` は SPDX 3.0.1 の部分集合、`normalized.index.json` は component スコープの view と導出したフィールドとカバレッジの報告である。要素 id は原文のまま流用する |
| `sanitize.py` | SPDX の検証が読めなくなる Yocto の SBOM の欠陥を機械的に修復する。ライセンス式の演算子の大文字化と、未知の extension の扱いである。推論は無く、適用した修復の件数を必ず報告する |
| `spdx_validate.py` | 正規化した文書を spdx/tools-java で検証する。自前の読みではなく独立した実装へ掛けることが目的である。肯定の行を要求し、jar が無いときは skip ではなく失敗する |
| `identifiers.py` | component の識別子のうち、どれが実際に advisory のデータベースへ到達し得るかを判定する。規則は1つの関数にあり、`normalize.py` と `tools/aaa/registry.py` の2箇所から呼ぶ。規則の複製はずれるためである |
| `severity.py` | 凍結した重大度のスナップショット（CVSS、EPSS、KEV）を作る。順位付け専用である。証拠の充足には影響しない。不在の意味が3者で異なることを出所ごとに記録する |
| `crosscheck.py` | 二次意見を取り、一次評価と結合する。`export` は component ごとに package 1つの SPDX 2.3 を書き、`merge` は積集合を取らずに union し、一致の向きをラベルとして残す |
| `affected_files.py` | advisory のパッチ参照から影響するソースファイルを導出する。取得は `scripts/prefetch-patches.py` が行い、ここは固定した corpus を読む。backport は和を取り、テストのパスは除外する |
| `affected_merge.py` | 導出した影響ファイルの集合を、ゲートが読む1つの文書へ統合する。衝突では決定論的な経路が常に勝つ。provenance と strength を CVE ごとに保つ |
| `openvex.py` | OpenVEX の形式を知る。文を受けて文書を組み立て、文書を受けて問題の一覧を返す。組み立てでは例外を投げ、検証では問題をすべて返す |
| `compare.py` | 2つの文書が同じ内容かを問う。ビルドごとに変わるフィールドを除いて比較する。無視したフィールドを毎回出力し、終了状態で3つの回答を区別する |

## `tools/yocto/` {#tools-yocto}

ここにある 12 モジュールは、1つの生成元に固有の事情を担う。

| ファイル | 役割 |
|---|---|
| `extract.py` | 評価が後で要るものを、ビルド環境の内部からすべて抽出する。ビルドディレクトリを要求する唯一のツールである。ここでしか取得できない事実はここで取得する。データベースのリビジョンも記録する |
| `partition.py` | CVE の候補を、upstream がどの種類の主張をしたかで分類する。`asserted`、`residual`、`unassessed` の3つである。`asserted` については、誰がその主張をしたかも判定する |
| `sbom_index.py` | 評価用 SBOM から compiled sources の index を抽出する。component ごとのソースパスの集合と、compiled sources が実際に有効であったかを記録する。後者は SBOM が表現できない |
| `select_recipes.py` | compiled sources を有効にする価値のある recipe を選び、その結果を記録する。`select` は1周目の結果から選び、`capture` は recipe ごとに設定が実際に効いていたかを記録する |
| `recipe_vars.py` | bundle が覆える component について、展開済みの recipe 変数を取得する。SBOM は未展開で記録するためである。component ごとに `bitbake -e` を1回実行する。定義の無い変数は空文字列ではなく `null` として記録する |
| `evidence_bundle.py` | 1つの評価の run のためのエビデンスバンドルを作る。鍵は component 名ではなく recipe である。git で取得する recipe は bare clone から `git ls-tree` で列挙する |
| `patch_cves.py` | このビルドが何へパッチを適用したかを、パッチ自身から CVE 単位で読む。upstream の2つの規則（ファイル名と `CVE:` の行）をそのまま実装する。判定はせず、証拠として記録する |
| `license_evidence.py` | image SBOM からファイル単位のライセンスの根拠を抜き、コンパクトな成果物へ移す。鍵は recipe と component の2つである。ライセンスを確定はしない |
| `installed_files.py` | 各 component がイメージへ入れたファイルの一覧を作る。`pkgdata` と image の manifest を併せて読む工程でしか作れない。実行の可否は記録しない。`FILES_INFO` が mode を持たないためである |
| `source_plan.py` | run のエビデンスバンドルのために何を取得すべきかを、component、成果物、ダイジェスト、URL の形で出す。決定論的かつオフラインである。URL の無い component は落とさず空の URL で報告する |
| `src_uri.py` | recipe の `SRC_URI` のどの URL がある成果物を取得するかを決める。解析だけであり、ネットワークへは出ない。basename が記録した成果物と一致するエントリだけを候補とする |
| `paths.py` | Yocto だけが生成するパスと名前空間の形。bitbake のビルドディレクトリの配置と、recipe ごとの文書の名前空間を解釈する2つの関数である |

## `tools/aaa/` {#tools-aaa}

ここにある 38 モジュールは、この PoC に固有のレイヤーとして、登録、ゲート、提案、レビューを担う。

| ファイル | 役割 |
|---|---|
| `register.py` | 正規化した SBOM を SBOM 管理のリポジトリへ登録する。登録がパイプラインを分ける。同じ内容の再登録は no-op である。同じ build id で別の内容は上書きせず失敗する。巨大な成果物は digest と取得場所で記録する |
| `registry.py` | identifier registry を正規化 index へ適用する。バージョンはビルドから毎回付与し直す。purl と CPE の両方を適用し、`use: lookup` は `lookup_identifiers` へ分離する。これが無いとレジストリは書き込み専用になる |
| `registry_accept.py` | 承認済みの写像を1件記録する。版は除去して `derived_for_version` へ落とす。CPE は版のフィールドを `*` とする |
| `registry_note.py` | 「照会したが候補が無かった」を記録する。component についての判定ではなく、照会したという記録である。証拠が変われば削除して再度照会できる |
| `identity_queue.py` | 同一性の解決がまだ要る component だけを挙げる。キューから外れる理由は3つである（識別済み、レジストリに写像あり、照会して未解決）。3つ目が費用の上限である |
| `identity_proposals.py` | identity-resolution Skill が返した内容を、誰かが読む前に検査する。照会の対象であったか、証拠 id が既知かの2点である。版を持つ候補は同一性だけを残す。レジストリへは書かない |
| `freeze.py` | 1つの評価の run の凍結済み入力 manifest を作る。凍結するのは run であってビルドではない。入力ごとに、どこまで固定できるかを `git_sha`、`checksum`、`self_archived` で明記する |
| `pinned_inputs.py` | `copy` は登録が搬送する成果物を run へ持ち込み、`verify` はディスク上の項目から登録のダイジェストを再計算して不一致を拒否する |
| `broker.py` | Skill が読めるものへの唯一の経路である。提供するのは upstream のアーカイブ、正規化で落ちた詳細、巨大な成果物の在り処である。スコープはバンドルの内部に限り、ダイジェストで一致した成果物だけを出し、すべての要求を run のアクセスログへ記録する |
| `gate.py` | **このリポジトリの核**である。`not_affected` が成立してよいかを2方向で検査する。`verify` は upstream の判定を3条件で検証し、`propose` は5条件で自前に作る。条件を確立できない場合は必ず `under_investigation` へ送る |
| `scope.py` | この run が評価する範囲へレコードが入るかを1箇所で決める。これに従うプログラムは `route.py`、`gate.py propose`、`report.py` の3つである |
| `route.py` | どの層が扱うかを決定論的に決める。モデルが自身の昇格を決めると、なぜ人へ到達したかを説明できなくなる。L2 と L3 は常に task を伴い、終端にならない |
| `score.py` | スコアは2つである。`applicability` はこのビルドについての主張の裏付け、`priority` は人が見る順である。設定した重みの合計で正規化し、信号のベクトルを保存する |
| `reconcile.py` | `interpret` はスキャナ自身が記録した照合の構造を読み、ワイルドカード CPE の衝突をモデルより前に解く。`verify` は Skill の主張が引用した全フィールドを読み直し、`tally` は原因の分布を計上して訂正先へ振り分ける |
| `human_findings.py` | 人が調査して確立した陳述を証拠の集合へ畳み込み、充足したものだけを提案する。否定は拒否になる。gate が書いた内容は `superseded_proposal` として残す |
| `record_finding.py` | 人が調査で確立したことを1件、入力として記録する。判定ではなく、`corpus/findings/<component>.yaml` への陳述である。著者の無い陳述、要求されていない証拠 id、`tools/` が決める justification、陳述で充足できない証拠 id の4つを拒否する |
| `justification_proposals.py` | justification の提案を `policy/evidence-requirements.yaml` に照らして検査する。スコアは信用せず再計算する |
| `record_approval.py` | 人が1世代を承認した行為を、下流が読む記録へ変える。status を決めず、判定を編集せず、承認者を捏造しない。`not_affected` へ向かう移動だけを記録する |
| `overlay.py` | 世代ごとの overlay VEX と、前世代との差分を記録する。非対称性を書き込みの時点で強制する。一次 VEX は書き換えない。差分は 1 statement に 1 ファイルである |
| `overlay_vex.py` | 1世代分の overlay を OpenVEX v0.2.0 の文書として言い直す。product は正規化 index に照合して解決し、識別子を取得できない component は除去して計上し、表に無い justification は文書ごと拒否する |
| `register_vex.py` | 承認済みの OpenVEX 文書を、世代ごとに1エントリとして registry へ記録する。登録のダイジェストとは別の鎖を持ち、ビルドとの結び付きは包含ではなく引用である。同じ世代へ別の内容は失敗する |
| `vex_consumer.py` | 消費する側がこの文書でどれだけ動けるかを問う。再導出できる半分は run が固定した `scan.json` から計算し、任意の半分は grype を実行する。0 を合格として読むことがこのプログラムが防ぐ失敗である |
| `report.py` | run の metrics と Markdown のサマリを書く。全数値に run id と manifest digest が付く |
| `finalize.py` | リリースの可否の形を報告する。`under_investigation` が残っていてもブロックしない。ブロックするのは承認の無い `not_affected` がある場合だけである |
| `regress.py` | 人が既に下した判断を覆したかを検査する。承認を証拠のフィンガープリントとともに corpus へ記録し、反転は再承認を要求する。証拠自体が変わった場合は別枠で報告する |
| `pr_body.py` | 世代1つ分のレビューの内容を組み立てる。報告ではなく判断の順で6つに並べる。不在は不在として記述する |
| `skill_context.py` | 1つの Skill が参照してよいものを、run の凍結済み manifest から組み立てる。entitlement の表はここにある。表に無い Skill は誤りである。既定値にはしない |
| `skill_request.py` | runner が stdin で読む要求を作る。instructions、context、subject の一覧である。subject は決定論的な出所に由来する |
| `skill_improvement.py` | レビュアの `improve:` コメントを、Skill の指示に対する要求へ変換する。Skill も苦情も名指していないコメントでは非ゼロで終了し、何も記録しない |
| `prose_check.py` | 散文の抽出の出力を、受理する前に検査する。内容より先に形を確認する。許容する provenance は `derived:advisory_text` だけである |
| `integrated_check.py` | `integrated-assessment` の出力を検査する。語彙の内部にあるか、全件に `requires_human` が付くかを見る。消費する側が回答として読むフィールドは拒否する |
| `package_view.py` | run を component の単位へ集約し、パターンを事実として名指しする。パッケージ単位の回答はレコードを決定するのではなく除去する |
| `policy_edit.py` | `policy/` のファイルについて、ドット記法の鍵1つを設定する。既に存在しない鍵は拒否する。しきい値はレビューできる入力であるため、訂正は policy の編集として実施する |
| `snapshot_record.py` | advisory スナップショットの `snapshot.json` を記録する。ファイルごとのダイジェスト、どのビルドから導出したか、出所ごとの保証である |
| `lookup_scan.py` | `export` は承認済みの lookup 識別子を持つ component を走査するための SPDX 2.3 を出し、`record` は主張した distro を走査の出力へ記録する。対象が無ければ終了状態は 3 である |
| `resolve.py` | そのビルド向けに導出された advisory スナップショットを選び、`advisory=<path>` を出力する。無ければ何も出力しない。同じ回答を2箇所で計算していたため1つのプログラムとした |
| `bundle.py` | 登録済みのビルドをバンドルとして記述する。各要素とその digest、持っていない要素とそれによって到達できない証拠、component ごとの source-list の種類である。導出である。著述ではない |
| `schema_check.py` | 成果物を `schema/` に照らして検査する。各成果物が自身のスキーマを名乗るため推測しない。終了状態は3つあり、1 は違反、3 はツリーが持たない形式か版、0 は適合である |

## `skills/` {#skills}

全 Skill に共通する規則は、引用すること、不在を結果として扱うこと、status を記録しないこと、そしてスナップショットを読んでネットワークを読まないことの4つである。

### `skills/procedural/`

ここにある 8 件の Skill は、いずれも凍結した入力1つを扱う。

| ディレクトリ | 内容 |
|---|---|
| `advisory-prose-extraction/` | `route.py` が振り分ける唯一の L2 task である。構造化されたフィールドが無い CVE について、advisory の散文からファイル名を取得する。逐語で出現したパスだけを採用し、関数名からファイルを推測しない。`strength: weak` を必ず付ける |
| `compiled-index-query/` | 「有効であったか、ソースツリーとして見えるか、そのパスが存在するか」へ順に回答する。1と2が通っていない限り、「index に無い」を「コンパイルされていない」と報告してはならない |
| `cve-record-lookup/` | 固定済みの CVE List V5 / NVD / OSV のスナップショットからの読み取り。スナップショットに無ければ「無い」が回答である |
| `evidence-bundle-query/` | 「upstream に存在するか」と、展開済みの recipe 変数（`PACKAGECONFIG` ほか）を読む。SBOM へは未展開で入るため、ここが唯一の信用できる出所である |
| `normalized-sbom-query/` | 正規化した index の読み取り。`identifier_candidates`（存在するか）と `has_usable_identifier`（データベースへ到達するか）の区別が要点である |
| `prior-generation-lookup/` | 前世代と decision corpus を先に確認する。承認済みで証拠が変わっていなければ再導出しない。再出現は訂正先を誤った兆候である |
| `scanner-output-reader/` | スキャナが自分自身について記録した内容を先に読む。畳み戻しは `aaa:component` プロパティで実施する。artifact 名で畳むと二重に計上する |
| `severity-lookup/` | priority 専用である。status の裏付けとして引用してはならない。欠損の意味が3者で異なる |

### `skills/reasoning/`

ここにある 4 件の Skill が行うのは、入力を横断する判断である。

| ディレクトリ | 内容 |
|---|---|
| `integrated-assessment/` | 各フィールドは tool が読めるが、組み合わせが何を意味するかは読めない。矛盾する5条件が、数が充足したという理由で通ることを防ぐ。`incoherent` と `insufficient` は良い結果である |
| `identity-resolution/` | 使える識別子が無い component に対する候補の提案である。証拠 id は固定した集合である。候補が 0 でも複数でも正当な回答である |
| `justification-proposal/` | `decidable_by: human` の justification へ限定する。決定論的なものは `tools/` の担当である。`confirmed/required` を報告し、自信を記述しない |
| `tool-output-reconciliation/` | 2つのツールが食い違う理由を固定した語彙から名指しし、フィールドを引用する。`genuine_coverage_gap` は残余のカテゴリであるため、最初の回答としてはならない |

### `skills/data/`

| ファイル | 内容 |
|---|---|
| `identifier-registry/README.md` | レイアウトと形式。識別子の写像は製品ではなくパッケージについての事実であるため、run の外へ置きプルリクエストで版を管理する |
| `identifier-registry/pkg/yocto/core/libxcrypt.yaml` | 承認済みのエントリ1件である。シナリオテストが generation 1 から使える状態としたリポジトリの状態である。`libyaml.yaml` は case 2 が作るため、ここには無い |

## `build-config/` {#build-config}

| ファイル | 内容 |
|---|---|
| `README.md` | 参照ターゲットと、その選択の理由である。distro は poky の `wrynose`（6.0 LTS）、machine は `genericx86-64`、image は `core-image-full-cmdline` である。AGL を選ばなかった理由も持つ。AGL の現行リリースは Yocto Scarthgap 5.0 系の上にあり、`sbom-cve-check`、SPDX 3.0.1 の出力、設定フラグメントの機構のいずれよりも前である。バックポートすると、測定の内部にバックポート自体が入る。2周の手順と、2つのビルドがそれぞれ何に回答するかもここにある |
| `aaa-assessment.inc` | `conf/local.conf` から `require` する設定の断片である。各行に理由のコメントを置く。`SPDX_INCLUDE_COMPILED_SOURCES = "1"` が評価の前提である。脆弱性データベースの `SRCREV` は明示して固定する。推奨のフラグメントが recipe の固定した `SRCREV` を `AUTOREV` で上書きするためである |
| `patches/` | upstream へ提出した、または提出すべきパッチである |

## `policy/` {#policy}

`policy/` の3ファイルは、証拠要件としきい値を持つ。しきい値の理由は、レビューできる入力であるため、値と同じファイルのコメントへ書く。

| ファイル | 内容 |
|---|---|
| `evidence-requirements.yaml` | justification ごとに要求する証拠 id の一式である。`decidable_by: deterministic` と `decidable_by: human` を区別する。`unmappable_reason_classes` は4値である。`cpe-incorrect`、`disputed`、`upstream-wontfix`、`ignored` である |
| `scoring.yaml` | 2つのスコアのウェイトである。severity 系の信号は `priority` の側だけに作用する。`llm_self_confidence` のウェイトは 0 である。`calibration_state: uncalibrated` を宣言しており、全値が未校正の出発点である |
| `triage-policy.yaml` | トリアージの範囲、`index_sanity` の閾値（`min_path_count: 50`、`min_max_depth: 2`、比の閾値）、持ち越しの再レビューのサンプリング率、レイヤーの定義、改善の対象、crosscheck の原因から訂正先へのルーティング、finalization の条件、保持の方針である |

## `schema/` {#schema}

`schema/` は、成果物の `schema` フィールドが指す形式の定義である。JSON Schema 2020-12 は、識別子ごとに1ファイル置く。各形式のバージョンは `$id` と成果物自身の `schema` の `const` で宣言するため、ツリーが持つバージョンは1つである。

`index.json` が形式のリストであるため、形式ごとに3つの判定のいずれかを与える。全 45 形式のうち、`defined` が 24、`internal` が 18、`not defined yet` が 3 である。`internal` の 18 形式は、パイプラインが自分のために書くものであるため、意図して仕様へ入れない。他の生成元が書く理由も、消費する側の判定が依拠する理由も無いためである。

| ファイル | 内容 |
|---|---|
| `aaa.bundle.json` | 入口の文書である。このバンドルが提供する要素とそのダイジェスト、および提供**しない**要素とそれによって回答できなくなる証拠を名指す |
| `aaa.extraction.json` | ビルドだけが知っていた事実である。設定、ソースのリビジョン、解決した advisory データベースのリビジョンである |
| `aaa.installed-files.json` | 各 component が製品へ置いたファイルと、そのうち init が読むものである |
| `aaa.common.json` | 複数の形式が共有する定義である |
| `internal/` | パイプラインが自分のために書く形式である。作業キュー、レビューの画面のための view、Skill 自身の主張の数え直し、適合の自己検査である |

`x-producer` は、そのフィールドが1つの生成元に固有の形であることの印である。その隣に置く `x-neutral-concept` が、他の生成元が代わりに供給するものを述べる。どちらも必須にしないため、他の生成元のバンドルもバンドルとして成立する。

適合を `just conformance-check [dir]` で確認したときの終了状態は3つあり、0 は適合、1 は違反、3 はツリーが持たない形式かバージョンである。

## 文書と図の在り処 {#docs}

| ページ | 役割 |
|---|---|
| `README.md` | リポジトリの入口。この PoC が何のために存在するか、何が動いているか、どこに何があるか |
| `AGENTS.md` | 不変条件7つと作業規則。コードを変更する前に読む前提の文書 |
| `index.md` | サイトの入口。何をするものと何をしないものを最初の段落で述べる |
| `design/` | 設計の全体、完全性ゲート、識別子と同一性、判定の境界、訂正のループの5ページ |
| `pipeline/` | 工程の一覧と、登録を境とする分割の2ページ |
| `sbom/` | 2つの成果物、CISA 2026 Minimum Elements、3層の検証の3ページ |
| `findings/` | 測定結果の12ページ。基盤と分母、一次評価、1世代の結果、訂正のループ、製品の範囲、ゲート、compiled sources、証拠の出所、識別子の到達、出荷の後の再照合、upstream へ報告すべき欠陥、まだ計測していないこと |
| `verify/` | 3つの経路、経路B、経路C、リポジトリ設定の4ページ |
| `reference/` | この索引を含む7ページ。何がどこにあるか、tools と skills、scripts とワークフロー、レビューのアプリケーション、データの流れ2ページ、語彙 |
| `status.md` | 実装の状況。動いているもの、範囲外のもの、未決の設計判断、既知の欠落 |

`docs/content/<lang>/diagrams/` にある6つの図は、各ページから相対で参照する。`process.svg` は検証と判定と判断の流れ、`pipeline.svg` は工程の並び、`gate.svg` は完全性ゲートの条件、`identity.svg` は識別子の信頼度、`split.svg` は登録での分割、`dataflow.svg` はデータの流れである。
