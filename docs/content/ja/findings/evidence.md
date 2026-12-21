# 証拠の出所

*English version: [English](../../en/findings/evidence/)*

影響ファイルとエビデンスバンドルがどこまで届いているかをこのページが示す。影響ファイルの導出が供給するのは upstream が要求する入力であり、バンドルは Skill が参照できるものそのものである。基盤と分母については、[基盤と分母](index.md#baseline) が定めたものをそのまま使う。

## 影響ファイルの解決の割合 {#affected-files-coverage}

upstream が Unpatched と判定した 555 件の異なる CVE を対象に、影響ファイルの出所を計上した。advisory は `registry/advisory/2026-08-31` のスナップショットであり、パッチの corpus は固定したものである。

| 対象 | residual の CVE | 解決 | 割合 |
|---|---:|---:|---:|
| `linux-yocto` とカーネルのパッケージ | 459 | 448 | 97.6% |
| それ以外 | 96 | 43 | 44.8% |
| 合計 | 555 | 491 | 88.5% |

カーネル以外の解決の過半数は、`programFiles` 以外の情報源から取得した。`core-image-minimal` の基盤を測定した時点では、カーネル以外の `programFiles` は 30 件の CVE で取得できなかったが、基準ビルドではそれが 6 件である。

分割の後に residual として残ったレコードの CVE を分母とする場合、割合は 746 件のうち 550 件になるため、引用する前に使用する分母を明記する。

## 情報源ごとの内訳 {#affected-files-provenance}

解決した 491 件の情報源ごとの内訳は次のとおりである。

| 情報源 | カーネル | それ以外 |
|---|---:|---:|
| `cvelist_v5.programFiles` | 447 | 6 |
| `derived:fix_commit`（固定したパッチ corpus） | 0 | 22 |
| `derived:advisory_text`（L2 が本文から読み取り） | 1 | 15 |

run 全体では 1,447 件の CVE について影響ファイルを解決した。内訳は `programFiles` が 1,409 件、修正コミットが 22 件、advisory の本文が 16 件である。CVE あたりのファイル数は中央値が 1、最大が 20 である。

L2 が抽出した分は、`affected-files.json` の `strength` へ `weak` としてログへ残すため、強い証拠として扱わない。強度を「ファイルを保有している」へ平坦化することはない。

## 導出の決定論性 {#affected-files-derivation}

`programFiles` と修正コミットの2つの情報源にはモデルが関与しないため、この2つの導出は決定論的である。Skill のエージェントの役割は、advisory の本文が唯一の情報源である場合に限られる。

決定論的に解決できた内容は次のとおりである。

- どのコミットが修正かの判別。backport では 1 件の CVE が 5 件から 8 件のパッチを参照するが、ファイルの集合は同一であるため和を取得する。
- テストの除外。`Lib/test/test_tarfile.py` と `Lib/tarfile.py` はパスの形式で解決する。
- 他の forge の扱い。cgit と GitLab は URL の形式が異なるだけであり、形式は有限で列挙できるためハンドラで解決する。

取得と導出を別の工程へ分けているので、`scripts/prefetch-patches.py` がコミットを取得して固定したうえで、`tools/sbom/affected_files.py` が固定した corpus をオフラインで読む。固定した corpus を削除した場合に `programFiles` のみで解決するのが、正しいオフラインの動作である。ライブの取得に依存する導出は、GitHub のレート制限に当たったときに異なる結果を返却する。

この導出について upstream へ要望する点が1つある。`sbom-cve-check` は既に `programFiles` を消費するものの、パッチがタグを付与した参照へのフォールバックを実施していない。修正コミットから影響ファイルを導出することは、upstream の機能の候補に当たる。私的な回避策として実装したものに留まらない。要望は [upstream へ報告すべき欠陥](upstream.md#defect-02-source-list-provenance) が持つ。

## component へ偏る未解決 {#unresolved}

カーネル以外の未解決の 53 件の CVE は component へ偏在する。

| component | 未解決の CVE |
|---|---:|
| `curl` | 19 |
| `expat` | 6 |
| `glibc` | 6 |
| `openssh` | 3 |
| その他 7 component | 各 2 |

上の3 component で未解決の 58% を占める。制限の要因は、CNA がどのフィールドを記入するかである。エコシステムの一般的な性質がそれを決めるのではない。

## recipe を鍵とするバンドル {#bundle-keyed-by-recipe}

バンドルの鍵として使うのは recipe である。基準ビルドの 603 component のうち、recipe を鍵にすれば 555 件を覆うのに対し、component の名前では鍵にならない。

| 項目 | 名前を鍵 | recipe を鍵 |
|---|---:|---:|
| 603 のうちファイル manifest を持つ component | 83 | 555 |
| manifest を持つ recipe | 81 | 158 |
| 展開済み recipe 変数を持つ component | 81 | 554 |
| 列挙された git のミラー | 0 | 32 のうち 31 |
| バンドルのパス数 | 3,447 | 2,318,310 |
| ディスク上のバンドル | 1.1 MB | 26.0 MB |

`DL_DIR` のファイル名は、component の名前の接頭辞では component へ結び付けられない。603 component は 242 件の一意な recipe へ解決する。接頭辞の照合は 83 件についてのみ検出する。`-native` と `-cross` の変種は、対象 recipe の tarball を名前が一致しない形で共有する。

git で取得する recipe のミラー tarball は `git2_<host>.<path>.git.tar.gz` という名前である。何も取得しない recipe も存在するため、大文字小文字とアンダースコアを畳んでも 91 件までしか到達しない。

正確な対応は正規化インデックスに既に存在する。source purpose の component は、アーカイブのファイル名を自身の名前として持つ。取得元の recipe を示すのは namespace であり、`spdxio.recipe_of` がそれを読む。242 件の recipe のうち 160 件が取得したソースのアーカイブを持つ。

残る 48 件の残存には正当な理由がある。`base-files` と `core-image-full-cmdline` が何も取得しないのに対し、`binutils-cross-x86_64` は、展開済みのクローンがこの機械に存在しないミラー tarball を持つ。

## git で取得する recipe の列挙 {#git-listings}

git で取得する recipe が重要な半分であり、そこには `linux-yocto` が存在する。信用で受理した 955 件の判定もそこへ関わるため、件数は [ゲートが拒否した件数](gate.md#verify-direction-trust) が持つ。

`git2_*.tar.gz` はファイルツリーが存在しない bare repository である。Yocto が展開済みのクローンを `DL_DIR/git2/<host>.<path>` へ隣接して残すため、`git ls-tree -r <revision> --name-only` がその場で列挙する。カーネルでは 91,327 パスを 5.3 秒で列挙する。3.7 GB の tarball を一度も開かない。

revision はビルドから取得する必要があり、`SRCREV` を読むだけでは不十分である。`linux-yocto` は2つのリポジトリを取得して `SRC_URI` で各々へ名前を付与するため、単純な `SRCREV` を持たず、`bitbake-getvar SRCREV` は `INVALID` を返却する。

名前を付与したエントリの revision は `SRCREV_<name>` であるため、`tools/yocto/recipe_vars.py` は先に `SRC_URI` を読む。

カーネルは2つのリポジトリで到達する。`linux-yocto.git` が 91,327 パス、`yocto-kernel-cache` が 1,695 パスであり、両方とも revision を伴って列挙する。

## SBOM から取得できない展開済み recipe 変数 {#recipe-vars}

SBOM は `PACKAGECONFIG` を未展開で持つため、展開済みの recipe 変数は SBOM から取得できない。件数は [compiled sources の設定](compiled-sources.md#unexpanded-variables) が持つ。

`tools/yocto/recipe_vars.py` は、対象の recipe ごとに `bitbake -e` を1回実行して展開後の値を読む。81 recipe で約7分を要するこの処理が、このツールが bitbake を要求する理由である。

取得できない変数は `null` でログへ残す。`{}` を使わないのは、「何も有効化していない」と解釈され、そこから justification が構築されてしまうためである。

手続き Skill と `policy/evidence-requirements.yaml` の両方が、バンドルを `packageconfig_state` の出所として引用する。`vulnerableCodeNotInExecutePath` の要件はこのフィールドへ基づく。

## registration digest が覆うバンドル {#bundle-digest}

バンドルは registration の digest が覆う。`registration_digest` はバンドルの index を含むうえ、`registration.json` はバンドルを成果物として列挙する。

`tools/aaa/broker.py` は供給の前に鎖を検証する。index を対照するのはそれ自身の digest であり、component ごとの manifest を対照するのは、index がログへ残した digest である。

バンドルをレジストリへ複製するだけでは証明にならない。登録の後に交換されたバンドルは、下流のチェックのすべてを通過できず、どこかで失敗する必要がある。

digest の計算はここと、それを検証する `scripts/fetch-pinned-inputs.sh` の2箇所にあり、どちらも `tools.aaa.register.digest_for` を呼び出す。

アーカイブはバイト列を配信する前にハッシュを計算する。`DL_DIR` が存続する間に、登録の後で再取得した成果物をそのまま読むと、バンドルが捕捉した digest の配下でログへ残る。登録されていないファイルが証拠として引用されることになる。
