# データの流れ（抽出から登録まで）

*English version: [English](../../en/reference/dataflow/)*

このページは、抽出から登録までの各工程が何を読み何を出すかを工程ごとに示した一覧である。併せて、その成果物が登録とともに搬送されるか、どの digest が包含するかを記す。ループ以降の工程は[データの流れ（ループ）](dataflow-loop.md)にある。

## このページが答える1つの問い {#scope}

このページが工程ごとに答える問いは、その工程で何が読まれて何が出るかという1つだけである。

挙げるファイル名は、このリポジトリのスクリプトまたはツールが開くものに限る。省略できる工程と、正当に不足し得る入力は備考欄でそのように記すため、不足しているものを推論で補充することはしない。

![抽出から登録までのデータの流れ](../diagrams/dataflow.svg)

## 備考欄の2つの言葉 {#notation}

備考欄には、「搬送される」と「digest が包含する」という2つの性質が繰り返し現れる。

「搬送される」は、`tools/aaa/register.py` が `registry/builds/<build-id>/` へ複製した成果物がレジストリに存在することを指す。register は抽出ディレクトリにあるファイルとディレクトリをすべて複製するため、後の run が必要とするものより多くが入る。後の run へ到達するのは `scripts/fetch-pinned-inputs.sh` が名前を挙げて選択したものに限るため、レジストリにあって run へは一度も到達しない成果物も存在する。

「digest が包含する」は、その成果物がどのダイジェストの内側にあるかを指す。digest は複数存在し、それぞれが別の問いへ答えるため、1本の系列へまとまってはいない。

## digest の種類と包含の範囲 {#digests}

| digest | 計算するもの | 包含する範囲 |
|---|---|---|
| `extraction.json` の `content_digest` | `tools/yocto/extract.py` | 抽出の本体。image、machine、各成果物の sha256 を持つ artefact の表、データベースの revision、レイヤの revision、正規化したパス、config、tooling。`build_id`、`extracted_at`、`locations` は除外する |
| `build_id` | `tools/yocto/extract.py` | 同じ digest の先頭 16 文字。ビルドの同一性そのものである |
| `registration_digest` | `tools/aaa/register.py` の `digest_for` | `DIGESTED_ARTEFACTS` が挙げる10件である。`extraction.json` の `content_digest`、`normalized.index.json` の `content_digest`、`normalized.spdx.json` のファイルの sha256、`evidence-bundle/index.json` の `content_digest`、`patched-cves.json` の `content_digest`、`compiled-index.json` の `content_digest`、`spdx-validation.json` のファイルの sha256、`enabled.json` のファイルの sha256、`license-evidence.json` の `content_digest`、`installed-files.json` の `content_digest`。存在しないものは `null` として入るため、「bundle が存在しない」と「bundle が存在する」は別の digest になる |
| `normalized.index.json` の `content_digest` | `tools/sbom/normalize.py`。`tools/aaa/registry.py apply` が再計算する | index の本体。`normalised_at` は除外する |
| `evidence-bundle/index.json` の `content_digest` | `tools/yocto/evidence_bundle.py` | component ごとの項目。各項目は `paths_digest` と、読んだ各アーカイブの sha256 を持つ。`built_at` と `locations` は除外する |
| `patched-cves.json` の `content_digest` | `tools/yocto/patch_cves.py` | このビルドのパッチが名指す CVE の集合 |
| `compiled-index.json` の `content_digest` | `tools/yocto/sbom_index.py` | コンパイル済みソースのパスの集合と、component ごとの `compiled_sources_enabled`。`registration_digest` が包含する10件の1つであり、run の manifest も別に固定する |
| `manifest.json` の `content_digest` | `tools/aaa/freeze.py` | その run の入力の一式と、入力ごとの保証の水準。外部へ提示する数値が引用するのはこの digest である |
| `snapshot.json` の `digests` | `scripts/build-advisory-snapshot.sh` | スナップショットの直下のファイルごとの sha256。ディレクトリは `contents` へ名前が載るだけであり、ここでは digest を持たない |
| `patch-corpus/index.json` の `content_digest` | `scripts/prefetch-patches.py` | 参照の対応表と、どの参照を保存できたか |
| `identity-queue.json` の `content_digest` | `tools/aaa/identity_queue.py` | キューと、除外した理由の内訳 |
| `overlay.json` の `content_digest` | `tools/aaa/overlay.py` | その世代の statement。次の世代が `previous_overlay` として引用する |

## ビルド {#build}

ビルドは、このページが扱う成果物の入力の出所である。この工程はこのリポジトリの外にあるため、いくつかの成果物はここが最後の所在になる。

| 読み取り | 出力 | 備考 |
|---|---|---|
| `conf/local.conf`、`core/yocto/sbom-cve-check` フラグメント、`conf/aaa-compiled-recipes.inc` | `DEPLOY_DIR_IMAGE/<image>-<machine>.rootfs.spdx.json` | image SBOM。ギガバイトの単位である。digest と取得先だけを登録し、複製はしない |
| | `...rootfs.sbom-cve-check.spdx.json` | コンパイル済みソースのグラフを持つ評価 SBOM。これも digest だけを登録する |
| | `...rootfs.sbom-cve-check.yocto.json` | cve-check の軽量な出力。搬送できる大きさであり、実際に搬送される |
| | `...rootfs.vex.json` | recipe VEX。搬送される |
| | `SBOM_CVE_CHECK_DEPLOY_DB_DIR/{cvelist,nvd-fkie,...}` | git のチェックアウト。`AUTOREV` で取得するため、その revision はここにしか存在しない |
| | `DL_DIR/*` | 取得したソースのアーカイブ。`evidence_bundle` が読むだけであり、複製はしない |
| | `BBLAYERS` が指すレイヤのチェックアウト | パッチの配置先。`patch_cves` が読む |

`scripts/resolve-build.sh` は上記のすべてを読むが、ファイルは何も出力しない。`BUILD_DIR`、`IMAGE`、`MACHINE`、`DEPLOY`、`DL_DIR`、`LAYERS`、`DB_DIR`、`IMAGE_SBOM`、`CVE_SBOM`、`RECIPES`、`PER_RECIPE_ASSIGNMENTS` を `KEY=VALUE` で標準出力へ出すため、以下の工程はその出力を受け取って動く。

## 抽出 {#extract}

抽出を実行する `scripts/extract-local.sh <build-dir> <image>` は、`just extract` としても呼べる。この工程はツールの呼び出しが9つと、スクリプトへ埋め込まれた工程が1つで構成され、最後の登録で停止する。出力先となる `RUN` は、`runs/<timestamp>-<short-sha>` という名前のディレクトリになる。

### `tools.yocto.select_recipes capture`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$BUILD_DIR/conf/aaa-compiled-recipes.inc` | `$RUN/enabled.json` | `bitbake-getvar` を要求する。まず全体の値を照会し、次にインクルードファイルが名指す recipe ごとに照会する。設定は `local.conf` で一括して代入できるため、その場合はファイルへ1行も残らない。空のインクルードファイルも正常な状態である |

`enabled.json` は、run ディレクトリの他のファイルとともにレジストリへ複製される。`registration_digest` がこのファイルの sha256 を包含するのは、どの recipe で compiled sources が有効だったかを記録するのがこのファイルだけであり、レジストリへ複製するだけでは記録を証明しないためである。このファイルは後の run には選択されないため、その内容が評価へ到達するのは `compiled-index.json` を通る経路だけである。

### `tools.yocto.extract`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `DEPLOY_DIR_IMAGE`（4つのパターンで glob）、`DB_DIR`、`DL_DIR`、`bitbake-layers show-layers`、`bitbake-getvar`、`bitbake -e <image>`、各チェックアウトの `git` | `$RUN/extraction.json` | ビルドディレクトリを要求する唯一のツールである |
| | `$RUN/<image>-<machine>.rootfs.vex.json` | 複製する。`travels: true`。sha256 が `extraction.json` へ記録される |
| | `$RUN/<image>-<machine>.rootfs.sbom-cve-check.yocto.json` | 複製する。`travels: true` |

大きい SBOM の2つは `travels: false` として、sha256、バイト数、配置先だけを記録する。その sha256 は `extraction.json` の内部にあるため、ファイル自体は移動せずに `registration_digest` が包含する。

機械固有のパスは digest の対象から除外している。`paths` は正規形（`${DL_DIR}`、`${LAYERDIR:core}`）を持つため digest の内側にあるのに対し、`locations` は実際の配置先を持つため外側にある。`extracted_at` とホスト名も外側であり、ホスト名はそもそも記録しない。

`--scan-autorev` は、`bitbake -e` を実行した後に、revision が固定されずに解決された recipe を列挙する。この走査は遅いが、`extract-local.sh` はこれを常に渡す。

### `tools.yocto.sbom_index`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$CVE_SBOM`（評価 SBOM をストリームで読む）、`$RUN/enabled.json` | `$RUN/compiled-index.json` | component ごとに、コンパイル済みソースのパスの集合、そこから導出した形の特徴、`compiled_sources_enabled` を持つ。最後の1つは SBOM では表現できず、それがゲートの存在する理由である |

`compiled-index.json` はレジストリに存在し、後の run にも選択される。`registration_digest` がその `content_digest` を包含するのに加えて、`tools/aaa/freeze.py` がファイルの sha256 と `content_digest` の両方を `manifest.json` へ固定する。これはゲートの基準になる成果物であるため、登録の側と run の側の双方が固定する。

### `tools.sbom.normalize`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$IMAGE_SBOM`（ストリーム）、`$RUN/extraction.json` から読み返した `build_id` と `extracted_at` | `$RUN/normalized.index.json` | component スコープのビューへ当方の導出項目を追加したもの。`has_usable_identifier`、`purposes`、known unknown の宣言を含む |
| | `$RUN/normalized.spdx.json` | SPDX 3.0.1 の縮約した部分集合。element id をそのまま再利用するため、分離した VEX が引き続き解決する |

`created` は、同じ入力から同じバイト列を出すために、時計から読まずに引数で渡す。normalize は自身の出力を検証するため、SPDX として見えるだけの部分集合を出力する前に例外を送出する。`tools/sbom/sanitize.py` の修復は normalize がストリームの処理中に実行するため、検証は修復の後の状態に対して行う。この検証の詳細は[2つの成果物](../sbom/index.md)にある。

2つの成果物はどちらもレジストリに存在し、後の run へ到達する。`registration_digest` は index を `content_digest` で、文書をファイルの sha256 で包含する。

### `tools.sbom.spdx_validate`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/normalized.spdx.json`、`AAA_SPDX_TOOLS_JAR` の jar | `$RUN/spdx-validation.json` | 仕様についての当方の読み方ではなく SPDX の実装へ照会する。jar が存在しないときは skip せず失敗する。`extract-local.sh` は数分を要する resolver より先にそれを確認する |

判定を記録したこのファイルはレジストリへ複製され、`registration_digest` がこのファイルの sha256 を包含する。無効な文書が登録済みの文書にならなかったという主張がこの判定であるため、検証された文書と並べて固定する。このファイルは後の run には選択されない。

### `components.json`

これは、`extract-local.sh` の内部へ埋め込まれた `python3` のヒアドキュメントである。独立したツールとしては存在しない。

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/normalized.index.json` | `$RUN/components.json` | purposes が `source` だけではない component の `[{name, version}]`。取得したソースのアーカイブは来歴の記録であり、製品の component には計上しない |

これはレジストリに存在するが、後の run には選択されず、digest も包含しない。続く2つの工程の対象の範囲を決めるために存在する。

### `tools.yocto.recipe_vars capture`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN/components.json`、`DL_DIR`（アーカイブのある component へ限定するため）、component ごとに1回の `bitbake -e <recipe>` | `mktemp` の一時ファイル。終了の時点で消す | run ディレクトリの外へ置くのは意図である。register はそこにあるものを複製するため、ここへ置けば、エビデンスバンドルが component ごとに既に持っている値の、裏付けの無い2つ目の出所になる |

この一時ファイルは、展開の後の `PACKAGECONFIG`、`SRC_URI`、`HOMEPAGE`、`LICENSE`、および正規化した `S` を持つ。recipe が定義していない変数は、空文字列を入れずに `null` として記録する。この違いが `vulnerableCodeNotInExecutePath` の可否を決めるためである。

### `tools.yocto.evidence_bundle`

| 読み取り | 出力 | 備考 |
|---|---|---|
| `DL_DIR` のアーカイブの一覧、`$RUN/components.json`、recipe-vars の一時ファイル | `$RUN/evidence-bundle/<component>.json` | component ごとに、各アーカイブの sha256 を持つ `sources[]`、`paths`、`paths_digest`、`recipe_vars`、および小さいファイルの許可リストについては内容そのものを持つ |
| | `$RUN/evidence-bundle/index.json` | bundle 自身の `content_digest`。これを `registration_digest` が包含する |

アーカイブの内容は `DL_DIR` へ残るため、`tools/aaa/broker.py` が1ファイルずつ渡す。渡す前に各工程の digest を確認したうえで、その要求を `<run>/evidence-access.jsonl` へ追記する。

`dl_dir_snapshot.path` には、実際のディレクトリの代わりに `${DL_DIR}` という文字列が入る。ミラーした `DL_DIR` から別の bundle digest が出て、そこから別の registration digest が出る事態を避けるためである。

### `tools.yocto.patch_cves`

| 読み取り | 出力 | 備考 |
|---|---|---|
| recipe-vars の一時ファイル（展開の後の `SRC_URI` のため）、`$LAYERS` が指すレイヤのチェックアウト | `$RUN/patched-cves.json` | upstream の2つの規則をそのまま実装する。パッチのファイル名にある最後の `CVE-\d{4}-\d{4,}` と、パッチ本文の `CVE:` 行のすべてである |

これはレジストリに存在して後の run へ到達し、`content_digest` を通じて `registration_digest` が包含する。このツールより前に作られた登録では不足しているため、`scripts/assess-run.sh` は、不足していることを不足していると報告する。

## 登録 {#register}

| 読み取り | 出力 | 備考 |
|---|---|---|
| `$RUN` のファイルとディレクトリのすべて、`$RUN/normalized.index.json`、`$RUN/normalized.spdx.json` | `registry/builds/<build-id>/*` | run ディレクトリで検出したものをそのまま複製する |
| | `registry/builds/<build-id>/artefacts.json` | 搬送されない成果物ごとの取得先、sha256、バイト数、`resolvable_from`。`--artefact-store` があれば `anywhere`、無ければ `the build machine only` になる。どの digest からも意図して除外している。配置先は、何を作ったかを変えずに変わり得る |
| | `registry/builds/<build-id>/registration.json` | `registration_digest`、`triggers`、評価が読むものの役割名とファイル名の対応 |
| | `registry/builds/index.jsonl` | 追記する。ビルド1件が1行である。component の数、データベースの revision、CISA 2026 Minimum Elements の欠落を持つ |

register は何かをする前に `extraction.json` 自身の digest を再計算するため、編集された抽出は拒否される。同じ内容の再登録では何もしないのに対し、同じ `build_id` で別の内容を登録しようとすると失敗する。

終了状態 3 は、登録には成功したが、データベースの revision を1つ以上捕捉できなかったことを意味する。あらゆる hard failure を指す 1 とは区別される。
