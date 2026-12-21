# upstream へ報告すべき欠陥

*English version: [English](../../en/findings/upstream/)*

upstream へ報告すべき欠陥を12件、反論されにくい順にこのページが並べる。件数が他のページに正本を持つ項目は、要望と出典だけを述べてそこへリンクする。基盤と分母については、[基盤と分母](index.md#baseline) が定めたものをそのまま使う。

## `no-version-ranges` から `Unknown` への写像 {#defect-01-no-version-ranges}

advisory がバージョンの範囲を全く持たない場合、upstream は `Unpatched` を出力するが、これは `Unknown` へ写像すべきである。基準ビルドでは 25 件が該当する。

`cve-check-map.conf` には `Unknown` の状態が既に存在するうえ、「脆弱性の存否を結論できないときに使用する」というコメントも付いている。この要望で追加する実装は無く、変わるのは写像だけである。件数と例は [一次評価が残したもの](primary.md#no-version-ranges) が持つ。

## ソースの一覧の出所によるテスト {#defect-02-source-list-provenance}

`sbom-cve-check` には、データが存在しない状態でこの判定を導出しないためのガードが存在するものの、そのガードは発火しない。`add_download_files` が無条件で実行されるため、`SRC_URI` を持つ recipe であれば `hasInput` の source の集合へ取得アーカイブが入り、集合が空にならない。判定はその後、tarball の名前への basename の照合だけに依拠する。

したがってテストの対象を、集合が空かどうかから一覧の出所へ変えるべきである。カーネルの健全性テストを他の recipe へ拡張することが、この提案の残り半分である。最低でも、`COMPILED_SOURCES` が存在しない component でこの処理が機能したときに警告を出力すべきである。

仕組みは [compiled sources の設定](compiled-sources.md#empty-test-cannot-fire) が持つ。証拠は `core-image-minimal` の基盤で検出した3件の判定であり、[ゲートが拒否した件数](gate.md#minimal-basis) が持つ。この処理への到達を抑制しているのはガードの側ではない。`programFiles` の充足がそれを決めることは、[compiled sources の設定](compiled-sources.md#programfiles-limits-reach) が記述する。

## SPDX へのコンパイル済みソースの印 {#defect-03-mark-compiled-sources}

ソースの一覧がコンパイル済みのものへ絞られているという事実が、成果物から読めない。このためゲートはビルドから読むしかないので、SPDX の側に印が要る。このリポジトリの compiled-sources index がその実装案である。

## `SPDX_INCLUDE_BUILD_VARIABLES` が残す展開前の値 {#defect-04-build-variables-unexpanded}

`SPDX_INCLUDE_BUILD_VARIABLES` は変数を展開する前の値をログへ残すため、設定によってビルドを区別するという本来の意図が、この形では実現できない。数値は [compiled sources の設定](compiled-sources.md#unexpanded-variables) が持つ。

## `not-applicable-platform` の写像とクラスの粒度 {#defect-05-not-applicable-platform}

`not-applicable-platform` から `vulnerableCodeNotPresent` への写像は、クラスの粒度が合わない。1つのクラスが2つの意味を持つため、クラスを単位とする写像はどちらを選択しても正しくならない。2つの意味の例は [一次評価が残したもの](primary.md#justification-mapping) が持つ。

## `security_vexVersion` の不一致 {#defect-06-vex-version}

1つの文書の中で `security_vexVersion` の値が一致しないことは、小さいうえに解釈の余地が存在しない欠陥である。件数は [compiled sources の設定](compiled-sources.md#unexpanded-variables) が持つ。

## `pkg:github` の purl での revision の二重化 {#defect-07-duplicated-revision-in-purls}

`pkg:github` の purl で `@<sha>` が二重化する現象は、基準ビルドで 12 component が該当する。**この欠陥は upstream で完了している。** 送った修正が oe-core の [`c89778d7b6`](https://git.openembedded.org/openembedded-core/commit/?id=c89778d7b6) として wrynose へ入ったため、このリポジトリはパッチを持たない。入ったものと送ったものの違いは引用符だけである。

## 設定で変化する `software_primaryPurpose` {#defect-08-primary-purpose-moves}

`SPDX_INCLUDE_SOURCES` を有効にすると `patch` purpose のファイルが 391 件から 6 件へ動くため、`software_primaryPurpose` の値は設定によって変化する。同じ文書の同じフィールドが、設定によって別の集合を指す。

## `SPDX_INCLUDE_COMPILED_SOURCES` によるコンパイル済みソースの除外 {#defect-09-compiled-sources-excluded}

`SPDX_INCLUDE_COMPILED_SOURCES` は、設定の名前が示す包含とは逆に、コンパイル済みソースを除外していた。12件のうち影響が最も大きく、実証が最も容易な欠陥である。機構と前後の実測は [compiled sources の設定](compiled-sources.md#filter-excluded-compiled-files) が持つ。

再現の数値は、スキャンした箇所が 172、対象のファイルが 708,509 本、一致が 0 である。

**この欠陥は upstream で完了している。** Benjamin Robin の修正が oe-core の [`c4bf5e9f24`](https://git.openembedded.org/openembedded-core/commit/?id=c4bf5e9f24) として wrynose へ入っている。同じシリーズの先行する3件（[`c05b6d9274`](https://git.openembedded.org/openembedded-core/commit/?id=c05b6d9274)、[`2f93028821`](https://git.openembedded.org/openembedded-core/commit/?id=2f93028821)、[`7402f4742d`](https://git.openembedded.org/openembedded-core/commit/?id=7402f4742d)）も wrynose にある。

基準ビルドはこの4件を cherry-pick した状態で測った。wrynose が4件を持つようになったため、このリポジトリはパッチを持たない。

隣接する欠陥のうち1つは、インストール済みファイルのスキャンにも同じフィルタが適用され、インストール先を起点とするパスが何とも一致しないことである。もう1つは、拡張子を最初のドット以降として取得することである。後者は [compiled sources の設定](compiled-sources.md#extension-after-first-dot) が記述する。

前者はこのビルドの SBOM へ現れるが、内容の欠落よりも重複の問題である。sysroot のスキャンに由来する `usr/include` の要素は 775 件あり、そのうちターゲットのコードをコンパイルする recipe のものは1件も存在しない。`openssl` は 146 本のヘッダを sysroot へ配置するが、文書はそのどれも sysroot の側へ記載しない。

そのうち 56 本は `openssl` のソースの一覧にも入るため、別の名前でログへ残る。残る 90 本は、ビルドの途中で `.h.in` から生成したファイルである。どのソースツリーにも存在せず、文書のどこにも現れない。隣に存在する `.pc` が残存するのは、`pc` が debug ソースへ出現しない拡張子であるためである。

つまり何が除外されるかを読む人が記述できないことに、報告の価値がある。仕組みはほぼ充足しているため、この項目の位置は提案よりも懸念に近い。

`get_package_sources_from_debug` は、debug ソースのパスを `SPDXWORK`、`PKGD`、`STAGING_DIR_TARGET`、`STAGING_DIR_NATIVE`、`STAGING_KERNEL_DIR` の下で解決する。検出したインスタンスをハッシュしてから、同じハッシュを持つソース要素へ紐付ける。`cpio` が glibc の `libio/stdio.h` を持つのはこの処理による。

この根の一覧に `${B}` が存在しないうえ、この関数は既に存在する要素へ結ぶだけであり、要素を作成しない。したがってビルドの途中で生成されたコンパイル済みファイルはどこにも解決せず、`bb.debug` の水準で破棄される。

スキャンがどれも消費しなかった debug ソースの割合が、この欠陥への診断そのものである。rooting が誤っていた間その割合は 100% であったため、警告を1つ出力するだけで初回のビルドで発見できた。

## パッケージのハッシュをログへ残す手段の不在 {#defect-10-no-package-hash}

`verifiedUsing` は、取得したソースのアーカイブについては fetcher の期待チェックサムから生成される。イメージのファイルについては `sha256_file` から生成される。ランタイムのパッケージ要素は名前、バージョン、purposes、`suppliedBy`、homepage、summary、description、purl を持つが、ハッシュを持たない。このハッシュはどの `SPDX_INCLUDE_*` 変数でも追加できない。

CISA 2026 Minimum Elements は Component Hash Value と Component Hash Algorithm を必須の要素とし、その値を実行可能な component の成果物のハッシュと定義する。それはビルドの時点で `tmp/deploy/ipk/<arch>/*.ipk` として存在する。`oe.spdx30.Hash` の仕組みは他の2箇所で既に使用されているため、追加の機能を実装せずに `spdx30_tasks.py:925` の数行で足りる。参照イメージの出荷 component 435 件は、すべて `.ipk` と一対一に対応する。

この実装は意図してローカルに置いていない。報告には、実装したときに発生する次の問いも同時に記載すべきである。

- 1つの recipe が多数のパッケージを生成する。このビルドでは `.ipk` が 5,914 件あり、インストールされたものは 435 件である。インストールされたサブパッケージ自体が component であるため、ハッシュは recipe ではなくパッケージ要素へ付与する。
- `PACKAGE_CLASSES` が複数あるビルドは component ごとに2つか3つの成果物を作成するが、要素は値を1つとアルゴリズムを1つだけ要求する。
- イメージの受取側はイメージのハッシュを検証すればよく、それは既に存在する。
- 値が役立つのはビルドが再現可能である場合のみである。

この判断は [CISA 2026 Minimum Elements](../sbom/minimum-elements.md#known-unknowns) が持つ。

## component のプロデューサーをログへ残す手段の不在 {#defect-11-no-component-producer}

`SPDX_PACKAGE_SUPPLIER` に設定した値が入る `suppliedBy` の欄を、仕様は「ビルドが生成した成果物を供給する Agent」と定義する。つまりこの欄が指すのは配布者である。

CISA 2026 Minimum Elements は Supplier Name を Component Producer へ置換した。これにより配布者との区別の曖昧性を解いた。要求するのは元のプロジェクトか維持する組織である。recipe が持つ `HOMEPAGE` は維持者を記載する場合も多いが、どちらも producer として SBOM へ反映されない。

反映されるまで、適合する SBOM は出荷 component 435 件のすべてを producer 不明と宣言する必要があるので、このリポジトリもそのように宣言している。

## ライセンス式の演算子の大文字小文字 {#defect-12-licence-expression-case}

recipe の `LICENSE` の文字列が `simplelicensing_licenseExpression` へそのまま渡る。このため `GPL-2.0-only or Apache-2.0` が無効な式として出荷され、文書が既に持つ式に対して2つ目の要素が生成される。1つのイメージで 13 の式が該当し、重複が 3 対生じる。

修正は式を記述する時点の正規化1箇所で済む。この欠陥の証拠は検証器の出力そのものである。検証の前後の数値は [3層の検証](../sbom/validation.md#upstream-repairs) が持つ。

文書がそもそも検証を通過しないため、12件のうち最も反論されにくい欠陥である。

**この欠陥は upstream で未決である。** 修正を `build-config/patches/0002-sbom30-canonicalize-license-expression-case.patch` が持つ。oe-core の wrynose にも master にも master-next にも、同じ修正は入っていない（2026-12-02 に照合した）。wrynose の先端 `1dc4b90903` へ `git am` が fuzz なしで通る。

## tools-java に属する2件 {#not-yocto}

上の欠陥のうち2つは spdx/tools-java の問題である。1つは大文字小文字を区別しない IRI の畳み込みであり、もう1つは未知の extension の拒否である。したがって報告先は tools-java のトラッカーである。Yocto のメーリングリストには出さない。

これらの欠陥へ依拠する数値には manifest digest を添える。凍結した run から再現できる形にするためである。
