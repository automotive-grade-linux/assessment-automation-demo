# CISA 2026 Minimum Elements for a Software Bill of Materials

*English version: [English](../../en/sbom/minimum-elements/)*

正規化 SBOM のフィールドの一覧は、CISA 2026 Minimum Elements から採った。このページは、23 の要素をどこまで充足しているか、どの要素を充足できないものとして宣言しているか、そしてその判断の分母を述べる。数値は基準ビルドの登録済みの `normalized.index.json` の `minimum_element_coverage` と `known_unknowns` から読んだ値である。

## 出典のバージョン {#source}

正式名称は *CISA 2026 Minimum Elements for a Software Bill of Materials* である。出典はそのバージョン 2.1 であり、2026-07-29 に CISA が NSA、FBI および国際のパートナーと公開した最終版である。この最終版が 2021年の NTIA の基準を置き換える。バージョンは実物と突き合わせて確認した。本文では以降、CISA 2026 Minimum Elements と記す。

23 の要素は、SBOM メタデータ 9、コンポーネントデータ 8、実践と手続き 6 に分かれる。前の2群の 17 がデータフィールドであるうち、13 を完全に充足して、残る 4 を充足できないものとして宣言している。

**この一覧は、フィールドの一覧を検討するための材料である。適合を宣言する基準として掲げるものではない。** SBOM が何を持てば足りるのか、またそれをどう測るのかは、より広い SBOM 運用設計の成果物である。つまり、このリポジトリが決着させたものではない。

すべての要素を保持しているため、正規化 SBOM は受領者へ渡す文書にもなる。別に縮約した配布用の SBOM を作らないのは、2つの文書が食い違ったときに、どちらが正しいと主張できなくなるためである。

2021年の NTIA の基準からは構造が変化している。Access Control 要素は削除されて Distribution and Delivery へ統合された。Known Unknowns は Explicitly Identifying Unknown Information へ置き換わった。Supplier Name は Component Producer へ、Other Identifiers は Component Identifiers へ、Version of the Component は Component Version へ改称された。

## 分母としての出荷 component {#denominator}

判定の基準は、その component がイメージへインストールされたかどうかである。`software_primaryPurpose` に `install` を持つ component だけを数えて、パッケージ要素は数えない。

受領者は「SBOM に記載されていないなら影響しない」と結論できるべきである。したがって、出荷されなかったホストのコンパイラは、文書へ出現してはならない。ビルド専用の component と取得したソースのアーカイブは分母へ入らない。

判定に使うのは purpose である。component の名前では判定しない。`-native` や `-cross` の名前を持つ component も同じ install のテストに掛かる。これらはインストールされていないため、分母に入らない。

基準ビルドの分母は出荷 component 435 件であるのに対し、`core-image-minimal` の出荷 component は 110 件である。分母が異なるため、2つのビルドの数値を並べて比較できない。分母の定義そのものは[基盤と分母](../findings/index.md#populations)にある。

## SBOM メタデータの9要素 {#sbom-metadata}

| 要素 | 充足 | 備考 |
|---|---|---|
| SBOM Author | 1/1 | この文書の著者はこのツールである |
| SBOM Author Signature | 0/1 | 署名していない。鍵は公開する主体のものである |
| SBOM Data Format Name | 1/1 | SPDX |
| SBOM Data Format Version | 1/1 | 3.0.1 |
| SBOM Generation Context | 1/1 | `software_sbomType: build` |
| SBOM Timestamp | 1/1 | 抽出の時刻。upstream の値は使わない |
| SBOM Tool Name | 1/1 | `assessment-automation tools/sbom/normalize.py` |
| SBOM Tool Version | 1/1 | `Tool` 要素の purl 識別子へ記載する |
| SBOM Version | 1/1 | `software_Sbom` の名前へ記載する |

分母が 1 になるのは、これらが「SBOM 1件」についての要求であるためである。

要素ごとに記載した場所は次の表のとおりである。

| 要素 | 記載した場所 |
|---|---|
| SBOM Generation Context | `software_Sbom.software_sbomType = ["build"]` |
| SBOM Version | `software_Sbom.name`。SPDX 3.0.1 に専用の欄が無い |
| SBOM Tool Version | `Tool` の `externalIdentifier`（`pkg:generic/assessment-automation@0.1`） |
| SBOM Author | `CreationInfo.createdBy` から当方の `SoftwareAgent` へ |

`Tool` にバージョンのフィールドが無いのは SPDX 側の制約である。Yocto は名前の文字列へ埋め込む（`oe-spdx-creator 1.0`）ため、受け取った側が散文を解析することになる。そこで、バージョンを識別子として保持する。

タイムスタンプは時計から読まず、`--created` で受け取る。`extract-local.sh` が渡すのは抽出ログの `extracted_at` である。したがって、同じ入力からは同じバイト列が出る（不変条件1）。

upstream 自身のタイムスタンプは、再現可能ビルドが固定したソースの日付である（161 件、値は `2009-04-20T02:00:22Z`）。要素が求める値ではないため、これを SBOM Timestamp として読まない。なお SPDX 3.0.1 は `created` へ `Z` 終端を要求するため、`+00:00` を受理しない。この制約はバリデータが指摘した。

## コンポーネントデータの8要素 {#component-data}

| 要素 | 充足 | 備考 |
|---|---|---|
| Component Name | 435/435 | |
| Component Version | 435/435 | |
| Component Identifiers | 435/435 | advisory データベースへ到達するのは 31 件である |
| Component Hash Value | 0/435 | Yocto が出荷パッケージへ付与しない |
| Component Hash Algorithm | 0/435 | 値が存在しないため、記述の対象も存在しない |
| Component License | 435/435 | |
| Component Producer | 0/435 | upstream が原プロジェクトの名前を保持しない |
| Component Dependency Relationship | 2,289 辺 | 分母を持たない。辺の数そのものが答えである |

Component License が 435 件すべてで充足する根拠は、分母が出荷 component であることである。771 を分母にすると、充足は 435 件にとどまるため、残る 336 件が空白になる。その 336 件は取得したソースのアーカイブ 168 件と、パッケージ化しない recipe の水準の要素 168 件である。パッケージを出力しない要素にパッケージ単位の宣言が無いことは、欠落に当たらない。したがって、この 336 件をライセンスの空白として報告すると誤りになる。

識別子は 435 件すべてにあるものの、advisory データベースへ到達するのは 31 件である。index はこの2つを別のフィールドで持つ。`identifier_candidates` が存在についての値であるのに対し、`has_usable_identifier` は有効性についての値である。

`pkg:yocto/...` は形式としては正しい purl であるが、背後に advisory フィードが存在しない。要素としては充足するが、脆弱性を照会する用途へは対応していない。件数と内訳は[識別子はすべての出荷 component にある](../findings/identifiers.md#reach)にある。

要素を充足することと、要素が存在する理由を特定することの間には開きがある。その開きが最も大きいのが識別子である。8要素のうち他の7つでは、充足した件数と役に立つ件数がここまで離れない。

## 実践と手続きの6要素 {#practices}

| 要素 | 扱い |
|---|---|
| Machine-Processable Data | SPDX 3.0.1 JSON-LD。外部の実装が valid と回答している |
| Explicitly Identifying Unknown Information | 充足しない要素を宣言する。2021年の NTIA の基準の Known Unknowns の後継である |
| Coverage | 出荷 component を網羅する。ビルド専用は意図して除外する |
| Accommodation of Updates to SBOM Data | 訂正は入力を変えて別の世代を作る。成果物を書き換えない |
| Distribution and Delivery | このリポジトリの範囲外である。配布の経路は運用側の決定である |
| Frequency | 同上。登録がトリガであることまでが範囲である |

## 充足できない要素の宣言 {#known-unknowns}

CISA 2026 Minimum Elements は Known Unknowns を Explicitly Identifying Unknown Information へ置き換えた。これは、著者が知らないことと、著者が保持していて開示しないことを区別する要求である。以下に挙げるものはすべて前者であるため、`withheld: false` として記録する。この宣言そのものが要素の1つであるため、宣言すれば規格へ沿う。

### Component Producer

要素が求めるのは原プロジェクトまたは維持する組織の名前である。Yocto の SBOM には、その名前が存在しない。homepage と recipe のレイヤは人が追跡できる参照情報であるものの、要素が求める主体の名前には当たらない。

参照情報を充足として計上することは中止した。基準ビルドでは 421 件の component に参照情報があるため、これを計上すると 435 件のうち 421 件を充足したと報告することになるものの、実際の答えは 0 件である。`core-image-minimal` の測定でも、参照情報を計上して 105/110 と見えていたものが、実際は 0/110 であった。

`SPDX_PACKAGE_SUPPLIER` を設定しても解決しないのは、このフィールドが指すのが配布者であるためである。CISA 2026 Minimum Elements が Supplier Name を Component Producer へ改称した理由が、その混同であった。

### Component Hash Value と Component Hash Algorithm

これは、要素の存在を把握したうえで値を入れない選択をした結果である。

要素が指すハッシュの対象は、実行可能な component の成果物、すなわち `.ipk` である。パッチの適用の後のソースツリー（`S`）ではない。パッチ適用の後のソースは、`SPDX_INCLUDE_SOURCES` が有効であれば File 要素ごとにハッシュが付いており、それは「どのファイルがビルドへ入ったか」という別の問いへの答えである。

基準ビルドでは出荷 component 435 件が `.ipk` 1つずつへ対応する。この対応は、`spdx30_tasks.py:925` がパッケージごとに `software_Package` を作ることを実測して確認した。

それでも入れなかったのは、決めるべきことが残っているためである。

第一に、サブパッケージが存在する。1つの recipe が多数のパッケージを作るため、この基準ビルドでは 5,914 個の `.ipk` が生成され、そのうち 435 個がイメージへ入った。例えば `acl` は `acl`、`acl-dev`、`acl-dbg`、`acl-doc`、`acl-locale-*` を生成する。

インストールされたサブパッケージは、それ自体が出荷 component として出現する（`glibc-locale-en-gb`、`mc-locale-en-gb` など）。一方 `glibc-locale` は `specification` purpose だけを持つため、出荷されていない。ハッシュが付くのはパッケージ要素である。recipe の水準の要素には付かない。配布する部分集合へ入るのは出荷されたものだけであるため、粒度の整理が先に必要である。

第二に、パッケージの形式が複数あり得る。この基準ビルドは `.ipk` だけを作るものの、`PACKAGE_CLASSES` へ deb と rpm を列挙すれば、同じ component へ2つか3つの成果物が対応する。要素が求めるのは値1つとアルゴリズム1つであるため、どれを選ぶかを決める必要がある。

第三に、受領者が受け取る単位も1つに決まらない。イメージを受け取る相手にとっては、イメージのハッシュが検証の対象である（`sha256_file` として存在する）。パッケージ単位のハッシュは、パッケージで配布する場合に意味を持つ。

前提として再現可能ビルドを要求する。同じソースから2回ビルドして `.ipk` のハッシュが変わるのであれば、その値は受領者の検証へ使えないためである。

要素自身が「著者が実行可能な成果物へアクセスできない場合は unknown と示すべきである」と定めている。SBOM を読む立場である当方は、この規定に該当する。upstream が付与すべき値であるため、要望として[パッケージのハッシュが無い](../findings/upstream.md#defect-10-no-package-hash)へ記載した。

### SBOM Author Signature

この要素を充足しないのは、署名の鍵が公開する主体のものであり、このリポジトリが文書を公開しないためである。

## SBOM の著者がこのツールである理由 {#authorship}

配布するのは縮約した文書であり、それを作ったのは当方である。したがって、SBOM Author は `normalize.py` である。Yocto は SBOM Author に当たらない。Yocto が作ったのは、縮約の前のイメージ SBOM であるためである。

`normalize.py` は自身の `CreationInfo`、`SoftwareAgent`、`Tool`、`software_Sbom` 要素を作る。upstream の `CreationInfo` はパッケージ要素の側へ残り、基準ビルドのイメージ SBOM では 161 件ある。この件数は、Yocto が 161 個の部分文書を統合したことを示す。

したがって、component のデータを記述したのが誰で、縮約したのが誰かが文書から読み取れる。両方の主張が同じ文書へ共存するものの、混合はしない。
