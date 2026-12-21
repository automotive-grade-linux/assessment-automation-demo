# データの流れ（ループ）

*English version: [English](../../en/reference/dataflow-loop/)*

このページは、アドバイザリのスナップショットからレビューまでの各工程が何を読み何を出すかを工程ごとに列挙した一覧である。抽出から登録までは[データの流れ（抽出から登録まで）](dataflow.md)にある。備考欄の2つの言葉と digest の一覧も、同じページにある。

## アドバイザリのスナップショット {#advisory-snapshot}

このスナップショットを作る工程を実行するのは `scripts/build-advisory-snapshot.sh <build-id> [<databases-dir>] [<epss-date>]` である。出力先は `registry/advisory/<epss-date>/<build-id>/` であるため、既に存在する場所へは出力しない。

スナップショットは日付を持つため、以後は変更しない。動き続ける側の入力が advisory データであるためである。したがって、各ビルドに対して複数のスナップショットが存在し、ビルドとスナップショットの組み合わせ1つが1世代になる。

パスへビルドの id が入るのは、スナップショットが1つのビルドのものであるためである。そのビルドのスキャナの出力と導出済みの CVE の集合を持っているため、他のビルドが借用できない。`scripts/assess-run.sh` は `derived_for_build` を読んで、他のビルド向けのスナップショットを拒否する。

### `derive-advisories.py`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `registry/builds/<id>/extraction.json`、唯一の `.sbom-cve-check.yocto.json`、唯一の `.rootfs.vex.json`、`normalized.index.json`、`<databases>/nvd-fkie`、`<databases>/cvelist/cves` | `<snapshot>/cves.txt` | 一次判定が検討した CVE を行の単位で出力する。重大度が順位を付ける母集団になる |
| | `<snapshot>/unpatched.json` | `[[component, cve]]`。residual の集合 |
| | `<snapshot>/verifiable.json` | `[[component, cve]]`。upstream が compiled sources の比較から `not_affected` を導出したレコード。`gate verify` が比較の対象とする |
| | `<snapshot>/derivable.json` | `[[component, cve]]`。`unpatched.json` と `verifiable.json` の和集合。影響ファイルを導出し得る CVE を求める2つの消費側、すなわち patch corpus と `tools/sbom/affected_files.py` のための1つの一覧である |
| | `<snapshot>/advisories.json` | `{cve: {base, vector, metric, source}}`。CVSS は nvd-fkie から取る。CVE List の記録には metrics が空のものが多い |
| | `<snapshot>/cve-records/<CVE>.json` | residual の CVE ごとの CVE List V5 のレコードを、id で平坦に配置する |

データベースは `extraction.json` が記録した revision の git チェックアウトであるため、この工程はネットワークを使わずに、一次判定が読んだものと同じものを読む。

residual の集合の定義を書き直さず `tools.yocto.partition` を呼ぶ。「residual」の定義がリポジトリへ1つしか存在しない状態を保つためである。

`verifiable.json` が無いと `gate verify` は比較の対象を持たず、該当するレコードはすべて `under_investigation` になる。これは安全ではあるが、誰も求めていない人のレビューを生む。信用の上に成立している件数は、[方向ごとの条件と信用](../findings/gate.md#verify-direction-trust)にある。

`cve-records/` は `snapshot.json` の `contents` へ名前が載るだけであるため、それ自体の digest を持たない。

### `fetch-advisory-data.sh`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `epss.empiricalsecurity.com/epss_scores-<date>.csv.gz`、CISA の KEV フィード | `<snapshot>/epss.csv` | 取得の途中で展開する。`severity.py` は拡張子でリーダを選ぶ |
| | `<snapshot>/kev.json` | |
| | 標準出力の `KEY=VALUE` | URL、EPSS 自身が記載しているモデルの日付、行数と件数、両方の sha256。呼ぶ側がこれを `snapshot.json` へ記録する |

ネットワークへ接続するのは `scripts/` が担当するため、`tools/` はネットワークへ接触しない。取得する日付は、既定で UTC の前日を使う。当日のファイルは日中に公開されるため、早く照会した場合に返るのは 404 である。その時点で古いスコアが返ることはない。

EPSS と KEV で保証の水準は異なり、FIRST は日付付きのファイルを持つ。一方、CISA はカタログの一部を公開するため、当方の複製がログそのものになる。

### `scan-image.sh`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `registry/builds/<id>/normalized.index.json`、`skills/data/identifier-registry/`、`grype` とそのデータベース | `<snapshot>/scan.gen1.json` | Grype の JSON。`descriptor.configuration` を削除して、データベースのキャッシュのパスを `<cache>/…` へ置き換える。スナップショットはコミットされ、そのパスは `$HOME` の下にある |

先に識別子レジストリを一時ファイルへ適用したうえで、`tools.sbom.crosscheck export --format spdx2` が一時的な SPDX 2.3 の文書を生成する。どちらの一時ファイルも、生成した工程の終了時に残さない。

export は component ごとに package を1つ生成して、その component が持つ識別子をすべてそこへ記載する。結果は `aaa:component` プロパティによって component 単位へ集約される。データベースは提供元が再公開するたびに更新されるため、固定するのは出力だけに限る。

### `scan-lookup.sh`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `registry/builds/<id>/normalized.index.json`、識別子レジストリ、`grype --distro <distro>` | `<snapshot>/scan.lookup.json` | 省略できる。終了状態 3 は、承認済みの `use: lookup` 識別子を持つ component が存在しないことを意味し、呼ぶ側は空の結果を残さずファイルを削除する |

対象とするのは、承認済みの lookup 識別子を持つ component だけである。出力へ記録する印は、この経路であることを示す `aaa.role = "lookup"` と、名乗った distro の `aaa.distro_claimed` である。その distro が結果を決めるため、これを非表示とするとどのトラッカーが答えたのかが見えなくなる。名乗る distro を指定する `AAA_LOOKUP_DISTRO` は、既定で `debian:12` を使う。

### `prefetch-patches.py`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `<snapshot>/derivable.json`、`<snapshot>/cve-records/`、`github.com/<o>/<r>/commit/<sha>.patch` | `<snapshot>/patch-corpus/<url の sha256>.patch` | 取得できた参照ごとに1ファイル。名前は URL の digest を切り詰めたものである |
| | `<snapshot>/patch-corpus/index.json` | `references`、`stored`、`fetch_status`、および自身の `content_digest` |

対象とするのは `patch` タグの付いた参照だけである。ハンドラは GitHub のコミットの URL にしか存在しないため、それ以外はハンドラの存在しない参照として報告される。この報告が要求しているのはハンドラの追加であり、モデルを足しても解決しない。corpus がほとんど空になることは正当に生じ得る。

基準ビルドのスナップショットでは、この2つの成果物のカバレッジが次のようになった。`cve-records/` は `derivable.json` が挙げる 1,512 件の異なる CVE のすべてについてレコードを持つ。`patch-corpus/` の `index.json` は、34 件の CVE にまたがる 122 件の異なる URL のうち 100 件を `stored` として記録し、残りを `fetch_status` の `http_404` 2 件と `not_a_github_commit_url` 20 件として記録する。判定の側の読み方は[ゲートが拒否した件数](../findings/gate.md#verify-direction-trust)にある。

### `snapshot.json`

この `snapshot.json` は、最後に `build-advisory-snapshot.sh` の内部のヒアドキュメントが出力する。

| 読み取り | 出力 | 備考 |
|---|---|---|
| 上の各工程が出力した `KEY=VALUE`、スナップショットの直下のファイルとディレクトリ | `<snapshot>/snapshot.json` | `contents`（ファイルとディレクトリ）、`digests`（ファイルのみ）、出所ごとの保証の水準を持つ `sources`、`queue` の件数、`synthetic: false` |

`synthetic` はシナリオの fixture では `true` になり、`assess.yml` がそれで絞り込む。実在のビルドを合成した EPSS と合成したスキャンで評価すると、測定として見えて測定ではない manifest が出るためである。値の定義は[advisory スナップショット](vocabulary.md#vocab-advisory-snapshot)にある。

## 評価 {#assess}

この評価を実行するコマンドは `scripts/assess-run.sh <build-id> <generation> <trigger> <run-dir> <advisory-dir> [<previous-overlay>]` である。ローカルのシナリオの実行と workflow は、同じこのスクリプトを呼ぶ。このスクリプトが読む対象はレジストリに限る。`AAA_SKILL_RUNNER` と `AAA_MODEL` は必須であり、stub の runner は run を完全にオフラインで保持して、出力を synthetic として記録する。

### `fetch-pinned-inputs.sh`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `registry/builds/<id>/` の `registration.json`、`extraction.json`、`artefacts.json`、`normalized.index.json`、`normalized.spdx.json`、`compiled-index.json`、`patched-cves.json`、`evidence-bundle/` | `$RUN/` 以下の同じ名前 | この一覧は、`tools.aaa.register.digest_for` が包含する範囲と、抽出が搬送すると記録した成果物にちょうど一致する。digest が包含していてこの一覧から漏れた名前は、向こう側の検証で失敗する |
| `extraction.json` の `artefacts` の表 | `$RUN/<元の名前>` と役割名の別名 | `.rootfs.sbom-cve-check.yocto.json` は `cve-yocto.json`、`.rootfs.vex.json` は `recipe.vex.json`、`.rootfs.spdx.json` は `image.spdx.json` になる |
| | 標準出力の `verified registration sha256:…` | `registration_digest` は `tools.aaa.register.digest_for` を import して再計算する。手順の書き直しはしない |

複製するのは `travels: true` の成果物だけであるため、実在の登録では `image.spdx.json` は出現しない。image SBOM は digest だけで登録するため、digest だけで記録された大きい成果物はこの工程では取得しない。どこへ置くかはデプロイ側の選択であり、`artefacts.json` が成果物ごとの場所を記録する。

役割名の別名を用意しているのは、レジストリが upstream のファイル名を保持するためである。報告がその名前を引用するのに対し、ループは役割名で参照する。

存在しないものは標準エラーへ報告して停止するため、この工程は安全側の動作になる。必要なツールはそれぞれパスを受け取り、digest が一致しない文書は拒否する。

### `tools.aaa.registry apply`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/normalized.index.json`、`skills/data/identifier-registry/*.yaml` | `$RUN/normalized.index.json` | その場で置き換える。`has_usable_identifier` を再計算し、`lookup_identifiers` は分離して置く。`identifier_registry` へどのファイルが何を与えたかを記録し、そのうえで `content_digest` を再計算する |

run にある index の複製は、登録された複製から意図して異なる。digest の検証は1つ前の工程であるため、この適用が実行される前に完了している。

`rejected` と記録された識別子も、ここで有効に機能する。訂正は入力であるため、レビュアが誤りと記述した識別子は、SBOM が持っていても除外する。

### アドバイザリの入力の複製

| 読み取り | 出力 | 備考 |
|---|---|---|
| `<advisory>/scan.gen<N>.json`。存在しない場合は `scan.gen*.json` のうちバージョンの順で上位のもの | `$RUN/scan.json` | アドバイザリは世代ごとに新規のファイルを際限なく増やさない |
| `<advisory>/patch-corpus/` | `$RUN/patch-corpus/` | |
| `<advisory>/scan.lookup.json` | `$RUN/scan.lookup.json` | 省略できる。存在しないことが空の結果として見えてはならないため、以降の段はすべて条件付きで受け取る |

### `tools.sbom.severity`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `<advisory>/cves.txt`、`<advisory>/epss.csv`、`<advisory>/kev.json`、`<advisory>/advisories.json` | `$RUN/severity.json` | `entries`、出所ごとの保証の水準を持つ `sources`、`coverage`、`content_digest` |

EPSS へ記載されていない CVE は unknown として記録したうえで、そのログへ `priority_incomplete` を設定する。0 点とすると、データベースへの追加の後の CVE がキューの最下位へ並ぶためである。

KEV はこの扱いの例外であり、記載されていないことは既知の悪用が存在しないことを意味する。これらの信号は人間のキューの順位付けに限って作用するため、ゲートへは到達しない。

### `tools.aaa.freeze`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/cve-yocto.json`、`$RUN/compiled-index.json`、`$RUN/normalized.index.json`、`$RUN/evidence-bundle/index.json`、`$RUN/patched-cves.json`、`$RUN/scan.json`、`$RUN/scan.lookup.json`、`$RUN/severity.json`、`policy/*.yaml`、`corpus/findings/*.yaml`、`$RUN/extraction.json`（CVE List の revision のため）、`skills/**`（呼ぶ側が digest を計算する）、直前の overlay の `content_digest` | `$RUN/manifest.json` | 入力ごとに1項目。各項目が保証の水準を持つ。値は[guarantee](vocabulary.md#vocab-guarantee)にある |

実在の run では `--assessment-sbom` へ `cve-yocto.json` が渡る。ギガバイトの評価 SBOM は搬送されないため、`assessment_sbom` という名前で manifest が固定するのは cve-check の軽量な出力になる。

CVE List の revision は、`extraction.json` の `vulnerability_databases` から `cvelist` を含む鍵を1つ探して取る。実在のビルドでは `cvelist`、fixture では `cvelistV5` を使う。一致が 0 個または複数個であれば hard failure になり、revision が記録されていない一致も同じ扱いである。

スキャナの名前とバージョンは `scan.json` 自身の `descriptor` から取る。`--previous-generation` と `--previous-sha256` は、直前の overlay が渡されたときにだけ付くため、第1世代では渡らない。

### `tools.yocto.partition`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/cve-yocto.json`（`--cve-yocto`）、`$RUN/recipe.vex.json`、`$RUN/normalized.index.json`（`--normalized-index`） | `$RUN/assessments.jsonl` | (component, CVE) ごとに1レコード。`entry_state` は `asserted`、`residual`、`unassessed` のいずれかであり、upstream の statement の `status`、`reason_class`、`derived_by` を持つ |

`--cve-sbom` と `--image-sbom` は、ギガバイトの成果物を受け取る別の入口であり、実在の経路では使わない。どちらも登録とともに搬送されないため、ここでそれを要求すると、実在の run では出荷済みの component の点検が毎回省略される。正規化した index は同じ名前、識別子、purposes を持つ。

### `tools.aaa.identity_queue`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/normalized.index.json`、`skills/data/identifier-registry`、`$RUN/assessments.jsonl` | `$RUN/identity-queue.json` | purposes へ `install` を持つ component だけを対象として、既に識別済みのもの、レジストリへ写像があるもの、照会して回答が出なかったものを除外する。残りを residual の CVE の数の降順に並べる |

キューが空であることも、正常な定常状態の1つである。写像は一度承認すれば、以後のビルドのバージョンで再利用される。除外の理由の値については、[SKIP_REASONS](vocabulary.md#vocab-skip-reasons)にある。

### `tools.aaa.gate verify`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/assessments.jsonl`、`$RUN/compiled-index.json`、`policy/triage-policy.yaml` | `$RUN/verified.jsonl` | 入力の全レコードを出力する。対象となったものへ `checks[]` と `gate` の判定を追加する |

`gate verify` の対象は、`status: Ignored`、`reason_class: not-applicable-config`、`derived_by: tool` のレコードに限る。recipe へ人間が記載した判定は `not_applicable` として記録する。人間が記載したものは人間が所有しているためである。

条件のどれか1つでも `fail` であれば、upstream の判定を `under_investigation` へ置き換える。`--affected-files` はこの方向でも受け取れるが、`assess-run.sh` はこの時点では渡さない。したがって `gate.affected_files_known` は `unknown` になるため、レコードは `pass` に達せず `incomplete` として出る。

### `tools.sbom.crosscheck export`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/normalized.index.json` | `$RUN/scan-input.spdx2.json` | SPDX 2.3。変換ではなく生成であり、component ごとに package 1件を生成して、その component が持つ識別子をすべてそこへ記載する。purl の無い package へ載った finding は、VEX の文が到達しない finding である。候補ごとに package を分離するとその状態になっていた。2.3 が出現する唯一の場所である |

この SPDX 2.3 の文書は、何をスキャンの入力としたかの証拠として run へ残す。スキャンそれ自体はアドバイザリのスナップショットへ固定済みであるため、この文書が `scan.json` を生成したわけではない。

### `tools.sbom.crosscheck merge`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/normalized.index.json`、`$RUN/verified.jsonl`、`$RUN/scan.json`、`$RUN/scan.lookup.json`（省略できる）、`$RUN/patched-cves.json`（省略できる） | `$RUN/gated.jsonl` | 積ではなく、標識を付けた和集合である。ラベルの値は[crosscheck のラベル](vocabulary.md#vocab-crosscheck-labels)にある。各 finding は `evidence_confidence` を持ち、これはスキャナ自身の照合の記述から導出する |

スキャナの沈黙は証拠にならないため、`primary_only` のレコードは残す。このビルドがパッチを適用している finding は、`patched-cves.json` を根拠として提示する。

### `tools.aaa.reconcile interpret`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/scan.json` | `$RUN/scan-interpretation.json` | 食い違いの機械的な原因を、モデルへ照会する前に決着させる。`tools/aaa/pr_body.py` が読む |

### `tools.sbom.affected_files`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `<advisory>/derivable.json`、`<advisory>/cve-records/`、`$RUN/patch-corpus/` | `$RUN/affected-files.tools.json` | 固定したパッチの corpus から CVE ごとの影響パスを抽出する。出所と、どのハンドラも到達しなかった分の `unresolved_needs` を付ける |

この工程がネットワークを使わないのは、取得が `prefetch-patches.py` で完了しているためである。テストのパスは、その形状によって除外する。修正が複数のブランチへ backport された場合は、ファイルの集合がいずれも同じであるため、1つを選択せずに和集合を取る。

### `run-skill.sh advisory-prose-extraction`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `skills/procedural/advisory-prose-extraction/SKILL.md`、`$RUN/manifest.json` | `$RUN/skill-context.advisory-prose-extraction.json` | context は `manifest.json` の `inputs` のうち、`run-skill.sh` の表が許可した部分だけである。表に無い Skill はエラーであり、run が凍結したもののすべて、という既定値にはならない |
| context を runner の標準入力へ渡す | `$RUN/skill-output.advisory-prose-extraction.json` | 受理する前にテストする。全項目に来歴を要求し、来歴は `derived:advisory_text` で始まらなければならない。構造化された経路は `affected_files.py` の領分である |

`AAA_SKILL_RUNNER` が無ければ、context を組み立ててから、何が不足しているかを出力して 3 で終了する。`AAA_MODEL` が無い場合は、context を組み立てずに失敗する。モデルの識別子は凍結された入力であるため、それが無い run は、何が出力したのかを追跡できない。

### `tools.sbom.affected_merge`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/affected-files.tools.json`、`$RUN/skill-output.advisory-prose-extraction.json` | `$RUN/affected-files.json` | ツールが導出した集合が優先される。散文だけの項目は追加したうえで `strength: weak` として記録する。強さが「ファイルは存在する」へ均されず score まで到達するためである |

## 提案 {#propose}

この提案を実行するコマンドは `scripts/propose.sh <run-dir> <generation> [<previous-overlay>]` である。要求する入力は `manifest.json`、`compiled-index.json`、`gated.jsonl` であるため、いずれかが欠落していればそれを挙げて失敗する。

### `tools.aaa.gate propose`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/gated.jsonl`、`$RUN/compiled-index.json`、`$RUN/affected-files.json`、`$RUN/evidence-bundle/`（省略できる）、`policy/triage-policy.yaml` | `$RUN/proposed.jsonl` | 条件は5つである。すべて成立すれば `vulnerableCodeNotPresent` と証拠の点数を付けて `not_affected` を提案する。それ未満は `under_investigation`、影響ファイルが実際にコンパイルされていた場合は `affected` を提案する |

`affected-files.json` が無い場合、`propose.sh` は空のものを出力したうえで、この世代では除外を提案できないと標準エラーへ出す。エビデンスバンドルが無い場合は、`not_affected` を提案しないと出す。どちらの出力も正しい結果であるため、これを機能の劣化として読んではならない。bundle が無ければ `gate.affected_files_exist_upstream` を確立できず、upstream に存在しないパスが示すのは、コードがコンパイルされなかった証拠よりも導出の誤りである。

### `tools.aaa.human_findings`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/proposed.jsonl`、`corpus/findings/*.yaml`、`policy/evidence-requirements.yaml`、`$RUN/justification-proposals.json`（任意）、`$RUN/installed-files.json`（任意） | `$RUN/proposed.jsonl`（その場で置き換える） | 人が確認したことを証拠の集合へ畳み込む。人間側は findings から、機械側は Skill のテストの再集計に由来する。どちらかが欠落する主張は何も動かさない。否定は拒否になり、gate が記述した内容は `superseded_proposal` として残る |

人が調査した結果が世代をまたいで持続するのは、manifest が `corpus/findings/` を固定するためである。したがって、記録してもこの世代の結果は変わらず、次の世代の manifest のダイジェストが変わる。これは人自身の証拠へ不変条件7を適用したものであり、記録は判定の編集として扱わずに入力として扱う。

### `tools.aaa.route`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/proposed.jsonl`、`policy/triage-policy.yaml` | `$RUN/routed.jsonl` | どの経路が各レコードを解消したかを持つ。レビューの本文の件数が、それを作った経路を述べられるようになる |

### `tools.aaa.score`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/routed.jsonl`、`policy/scoring.yaml`、`$RUN/severity.entries.json`（省略できる） | `$RUN/scored.jsonl` | `priority_score` と証拠の点数 |
| `$RUN/severity.json` | `$RUN/severity.entries.json` | `propose.sh` の内部のヒアドキュメントが抽出する。score が受け取るのはスナップショットの全体ではなく `entries` である |

severity のスナップショットが無ければ `priority_score` は null のままであるため、この場合のキューは証拠だけで並ぶ。この状態は `propose.sh` が標準エラーへ出す。

### `tools.aaa.overlay`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/scored.jsonl`、`$RUN/manifest.json`、`policy/evidence-requirements.yaml`、直前の overlay（省略できる） | `$RUN/overlay.json` | 当方の statement だけを持ち、SBOM を digest で参照する。一次 VEX は書き換えない |
| | `$RUN/delta/<cve>.json` | 変化した statement ごとに1ファイル。ここがレビューの対象である |
| | `$RUN/rejected.json` | `delta/` の隣へ、除去したものがあるときにだけ出力する |

非対称性を強制する2つ目の場所が、この overlay にある。`not_affected` は、標準語彙の justification、`policy/evidence-requirements.yaml` がその justification へ要求する証拠の一式、そして人間の承認を要求する。充足しない statement は除外して件数へ計上するため、レビュアが気付かなくても規則は保たれる。

### `tools.aaa.report`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/scored.jsonl`、`$RUN/manifest.json`、`$RUN/compiled-index.json` | `$RUN/metrics.json` | どの数値も run id と manifest digest を伴う |
| | `$RUN/summary.md` | `--markdown` を渡したときだけ出力する。`propose.sh` は渡す |

### `tools.aaa.finalize`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/overlay.json`、`$RUN/scored.jsonl`、`policy/triage-policy.yaml` | `$RUN/release.json` | `--out` は省略できる。`propose.sh` は失敗を無視して呼ぶため、ここで失敗してもその世代の他の出力は失われない |

## レビュー {#review}

### `skill-regression.sh`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/scored.jsonl`、`corpus/decisions.jsonl`（`AAA_CORPUS`） | `$RUN/regressions.json` | `tools.aaa.regress check` を経由する |

第1世代が承認されるまで corpus は存在しないが、これは想定どおりである。corpus は承認から作られるため、退行の検出が機能し始めるのは第2世代からである。スクリプトは 0 で終了して、corpus がまだ無いという旨を出す。

判定が反転したこと自体は誤りとは限らないため、0 以外の終了状態は、レビュアに注意を要求する指標にとどまる。変更が悪いという判定は、ここでは下していない。

`tools.aaa.regress record` はもう1つの半分であり、この下位コマンドが承認を corpus へ追記する。`assess-run.sh` がこれを呼ばないのは、承認の記録が人間の行為に属するためである。

### `tools.aaa.pr_body`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/metrics.json`、`$RUN/overlay.json`、`$RUN/delta/*.json`、`$RUN/proposed.jsonl` または `$RUN/scored.jsonl`、`$RUN/manifest.json`、`$RUN/rejected.json`、`$RUN/identity-queue.json`、`$RUN/scan-interpretation.json` | `$RUN/pr-body.md` | `metrics.json` 以外はすべて、存在しなければ空として読む。途中までの run でも本文を組み立てられる |

本文は、報告が出た順を踏襲せずに判定の順で並ぶ。このプルリクエストが人間へ承認を要求していること、各 finding をどこまで信用できるか、判定を要さずに解消したもの、Skill が提案したもの、そして動いた分で構成する。

### `open-pr.sh`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/metrics.json`、続いて `tools.aaa.pr_body` | `$RUN/pr-body.md` | `--body-only` はここで停止する。`assess-run.sh` は常にこれを使う |
| `$RUN/delta/`、`$RUN/overlay.json`、`$RUN/metrics.json`、`$RUN/summary.md` | ブランチ、コミット、プルリクエスト | `AAA_BRANCH_PREFIX`、`AAA_BASE_BRANCH`、認証済みの `gh` を要求する。ブランチ名の規約は、このプロジェクトが知らないリポジトリ側の取り決めである |

この経路では、プルリクエストのマージが承認に該当する。訂正は、判定そのものを編集せずに、それを生成した入力を指定する。指定する先は識別子レジストリ、Skill、`policy/` のしきい値のいずれかになる。変化した成果物から別の manifest が出て、そこから別の世代が実行される。

### `tools.aaa.register_vex`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/openvex.json`、`$RUN/openvex-check.json`、`$RUN/overlay.json`、`$RUN/manifest.json`、`$RUN/registration.json`、`$RUN/normalized.index.json`、および `registry/builds/<id>/registration.json` | `registry/builds/<id>/vex/gen<N>/openvex.json` | 複製する。registry が持つのはレビューされたバイト列そのものである |
| | `registry/builds/<id>/vex/gen<N>/approval.json` | `aaa.vex-approval/1`。ダイジェストの鎖は自身で持ち、`registration_digest` には包含されず引用する。フィールドは[承認済み VEX の記録](vocabulary.md#vocab-vex-approval)にある |
| | `registry/builds/<id>/vex/index.jsonl` | 承認された世代ごとに1行を追記する |

`register_vex` は `registry/builds/index.jsonl` には接触しない。その行は登録の時点で記録されたものであるため、まだどの世代も存在していない。各 build id について2行目を記録しようとすると、`register.py` が拒否する。

`review-merge.yml` はこれを `tools.aaa.regress record` と同じコミットで実行する。承認が1つの行為であるため、コミットを2つへ分ければ、片方だけが記録される事態が生じ得る。

## ループが搬送しないファイルの読み取り {#broker}

ループが搬送しない残置した詳細へは、`tools/aaa/broker.py` からしか入れない。

| 下位コマンド | 読み取り | 出力 |
|---|---|---|
| `exists`、`list` | `evidence-bundle/`、component、パスまたは glob | 標準出力 |
| `source` | bundle と `--dl-dir`。渡す前に digest の鎖を各工程で確認する | 標準出力と `<run>/evidence-access.jsonl` への追記 |
| `files`、`vex` | 大きい成果物をパスで受け取り、`--expect-sha256` と照合する | 標準出力と、同じアクセスの記録 |
| `locate` | `artefacts.json` | 各取得先へ `available_locally` を付けたもの |

bundle の外の component に対する拒否は、それ自体が正しい判定である。範囲を拡大することは run の変更にあたるため、broker が許可できる要求にならない。

`DL_DIR` へ再取得した tarball がビルドが登録したものの代わりにならないことは、digest の照合が保証する。broker を使う側の規則については、[入口は broker だけである](../design/skills.md#broker)が正本である。
