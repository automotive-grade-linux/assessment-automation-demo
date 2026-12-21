# 2つの成果物

*English version: [English](../../en/sbom/)*

`tools/sbom/normalize.py` はイメージ SBOM を2つの成果物へ縮約する。配布する側が `normalized.spdx.json`、評価ループが読む側が `normalized.index.json` である。このページは、配布する文書へ残るフィールド、そこから除外される要素、および除外したものを後から取得する経路を述べる。数値の出所は `core-image-full-cmdline` / `genericx86-64`、poky wrynose、登録 `a10555c9a3c6b520` である。

## 配布する文書と評価ループが読む文書 {#two-artefacts}

縮約を2つの成果物へ分けて、1つの文書へ混合しない理由は次のとおりである。

第一に、派生フィールドは当方の判断であるため、配布物へ混合すると、受領者が upstream の事実と当方の判断を区別できなくなる。
第二に、配布物へビルド専用の component を入れると、「SBOM に無いなら影響しない」という受領者の論理が成立しなくなる。

|  | `normalized.spdx.json` | `normalized.index.json` |
|---|---|---|
| 形式 | SPDX 3.0.1 の部分集合 | 独自スキーマ `aaa.normalized-sbom/1` |
| 配布の対象 | 対象である | 対象ではない |
| 大きさ | 1,154,325 バイト（要素 1,386） | 742,182 バイト |
| 内容 | 出荷されたものだけ | 出荷、ビルド専用、取得アーカイブの全 771 件へ派生フィールドを付与 |
| 読む側 | 受領者、SPDX ツール、分離した VEX | 評価ループ、`skills/` |

元のイメージ SBOM は 1,092,575,205 バイトであるのに対し、2つの成果物の合計はその 0.17% にとどまる。

`core-image-minimal` では 65.9 MB が 1,040 KB と 338 KB になるため、合計は 2.09% である。この2つの率を並べて読めないのは、基準ビルドが全 recipe で compiled sources を有効にしているのに対し、`core-image-minimal` の測定では1つの recipe でのみ有効であったためである。両者はイメージ SBOM の大きさが二桁異なる。

## 配布する文書へ残すフィールド {#kept}

残すフィールドの一覧は、`tools/sbom/normalize.py` の `KEEP_PACKAGE_FIELDS` が正本である。

| フィールド | 保持する理由 | 基準ビルドでの出現 |
|---|---|---|
| `type`、`spdxId` | 要素の同一性。VEX が `spdxId` で join する | する |
| `name` | Component Name | する |
| `software_packageVersion` | Component Version | する |
| `externalIdentifier` | Component Identifiers | する |
| `software_packageUrl` | 同上。Yocto が重複して出力する | する |
| `verifiedUsing` | Component Hash | しない |
| `suppliedBy` | Component Producer。表明がある場合 | しない |
| `creationInfo` | SBOM Author、Tool、Timestamp の参照先 | する |
| `software_homePage` | 生産者の参照情報 | する |
| `software_downloadLocation` | 生産者の参照情報 | しない |
| `software_sourceInfo` | recipe 名とレイヤ名。Yocto で生産者に最も近い情報 | する |
| `software_primaryPurpose` | 出荷されたかの判定。分母を決める | する |

`verifiedUsing` と `suppliedBy` は一覧にあるものの、基準ビルドの出荷パッケージには出現しない。つまり、この一覧は「存在すれば保持する」という指定として読む。

`verifiedUsing` は取得したソースのアーカイブの側には付いている。Yocto はダウンロードしたアーカイブのハッシュをログへ記録するものの、そこから作成したパッケージへは付与しないため、Component Hash は 0/435 である。この欠落を推論で埋める処理は置いていない。

## 除外するフィールドと要素 {#dropped}

件数は基準ビルドの登録済みの `normalized.index.json` の `dropped` から読んだ値である。

| 除外する対象 | 件数 | 理由 |
|---|---|---|
| `software_File` | 819,900 | ファイル単位のエントリ。必要になった時点で broker が digest で取得する |
| `hasDeclaredLicense`（起点がファイル） | 802,152 | Component License はパッケージ単位で足りる |
| `hasOutput` | 675 | 構造として見えるが、指しているのはファイルである |
| `generates` | 435 | build 要素への辺。依存関係ではない |
| `security_Vulnerability` | 343 | 状態には独自の寿命がある |
| `security_VexFixedVulnAssessmentRelationship` | 272 | 同上 |
| `build_Build` | 243 | 展開されていない変数の巨大な辞書。証拠として使えない |
| `hasInput` | 234 | 構造として見えるが、指しているのはファイルである |
| `patchedBy` | 128 | 状態の側の関係 |
| `security_VexNotAffectedVulnAssessmentRelationship` | 71 | 同上 |
| `hasAssociatedVulnerability` | 71 | 同上 |
| `description`、`summary` | 各 676 | 散文。CISA 2026 Minimum Elements の外にあり、残余の大半を占める |
| `externalRef` | 42 | CISA 2026 Minimum Elements の外 |
| `SpdxDocument` | 1 | 部分集合は元の文書そのものではない |
| `software_Sbom` | 1 | upstream の SBOM 要素。正規化 SBOM は自身のものを作る |

関係の総数はこの表から足し合わせられない。表の各行が示すのは種別ごとの件数であるため、`security_Vex*` の2行は関係の要素の件数を表す。除外した関係だけを数えた合計は 803,695 件である。この件数が、配布する文書へ残る依存の辺 2,289 件と対になる数値である。

`hasDeclaredLicense`（起点がファイル）の 802,152 件には注記が付く。これは、ライセンスの関係の分類を要素の順序へ依存しない形へ直す前に測った値であり、取得アーカイブ 168 件のパッケージ単位の宣言がこの内部へファイル単位として算入されている。そのため、取得アーカイブの分を除いた真の件数は未計測である。それでもこの表が 802,152 を掲げるのは、計画の指定と後の照合の結果が食い違ったときに、基準ビルドの登録済みの `normalized.index.json` が実際に持つ値を採ったためである。

`security_*` を除外する箇所が、この設計の分岐点である。状態が世代ごとに動くのに対し、SBOM は動かないため、評価ごとに再導出するものを動かない文書の内部へ置かない。SBOM と VEX を1つの成果物へ集約しないという不変条件が、ここに現れている。

OpenEmbedded 独自の `extension`（100 件、`is-native` を保持する）はこの表に出てこない。フィールドの選択より前の修復の工程で除去しているため、件数は `upstream_repairs` へ残る。詳細は[upstream の欠陥を機械的に修復して件数を記録する](validation.md#upstream-repairs)にある。

## 保持する関係の種別 {#relationships}

保持する関係は、`contains`、`dependsOn`、および `hasDeclaredLicense` と `hasConcludedLicense` のうち起点がパッケージであるものである。

ライセンスの関係は起点の要素の型で分ける。起点がパッケージであれば保持するのに対し、ファイルであれば除外して `dropped` の `relationship/<型>(file)` へ算入する。どちらにも該当しない起点、すなわち文書に存在しない id や他の型の要素であれば、`relationship/<型>(unclassified)` へ算入したうえで、標準エラーへ警告を出す。警告を出した場合も、終了コードは 0 のままである。

`unclassified` の件数が 0 でなくなった場合は入力の形が変化したと読むのに対し、基準ビルドではこの鍵が `dropped` そのものに出現しない。

`unclassified` へ入った関係は除外されるため、その関係が唯一の宣言であった component は、受領者から宣言なしと読まれる。出荷 component については、充足しない要素を宣言する経路がこの欠落を記録するため、配布を止めるほどの欠落にはならない。基準ビルドでは出荷 component 435 件のすべてがパッケージ単位の宣言を持つため、この経路は起きていない。宣言の形は[CISA 2026 Minimum Elements](minimum-elements.md#known-unknowns)にある。

分類のためには文書を2回読む必要がある。1回目はパッケージとファイルの id だけを集めて、2回目は宣言の関係を読んだその場で分類する。Yocto が取得アーカイブの宣言を、そのパッケージの要素より前へ記録することがあるためである。関係そのものをメモリへ保持して最後に分類する方法もあるものの、その方法ではメモリが関係の数に比例して増える。イメージの SBOM はファイル単位の宣言を数十万件持つ。

依存関係は自前で作らず、upstream の `dependsOn` 要素をそのまま保持する。自前で作ると id と `creationInfo` を当方が用意することになるため、SPDX 3.0.1 が全 Element へ要求する `creationInfo` を持たない要素を書くことになる。upstream の要素を保持すれば、どの辺を誰が主張したかが文書へ残る。基準ビルドでは依存関係の辺が 2,289 件である。

`hasInput` と `hasOutput` は構造として見えるものの、圧倒的にファイルを指している。したがって、ビルドとソースを結ぶ辺は compiled sources index の側にある。この文書にはその辺が入らない。

縮約した文書の `@graph` は 1,386 要素である。要素の種別ごとの内訳は次の表のとおりである。

| 種別 | 件数 |
|---|---:|
| `software_Package` | 509 |
| `Relationship` | 435 |
| `LifecycleScopedRelationship` | 293 |
| `CreationInfo` | 95 |
| `simplelicensing_LicenseExpression` | 48 |
| `Tool` | 2 |
| `Organization` | 1 |
| `SoftwareAgent` | 1 |
| `simplelicensing_SimpleLicensingText` | 1 |
| `software_Sbom` | 1 |

`CreationInfo` の 95 件は upstream の 94 件と当方の 1 件である。`Relationship` の 435 件はすべて `hasDeclaredLicense` であるため、出荷 component 435 件へ1件ずつ対応する。`LifecycleScopedRelationship` の 293 件はすべて `dependsOn` である。その 293 要素の内部が 2,289 件の辺を表現する。

要素の件数と component の件数を混合して引用しない。パッケージ要素は 509 件であるのに対し、出荷 component は 435 件である。1つの component が recipe の要素とパッケージの要素を持つためである。関係の要素の件数と辺の件数も同様に別の量である。293 が関係の要素の件数を示すのに対し、2,289 はその要素が表現する辺の件数である。これらの分母の規律は[基盤と分母](../findings/index.md#populations)が正本である。

## 原文の id の流用 {#ids}

`spdxId` を原文のまま流用するのは、分離した VEX が `spdxId` を指しているためである。id を作り直すと join がエラーを出さずに破綻するため、誰も気付かないまま処理が進む点が問題になる。

例外は `CreationInfo` の `@id` である。`CreationInfo` は Element ではないため `spdxId` を持たない。そのため Yocto 自身も `_:CreationInfo0` のような blank node で出力している。

参照は文書の内部で閉じていなければならない。部分集合を作るときに、ある要素を保持して参照先を除外すると、解決できない参照が残る。SPDX のバリデータは文書の全体を拒否するため、参照1つの欠落が文書全体の不合格になる。そこで `normalize.py` は、保持した要素が指すものを閉包が安定するまで追加する。追加の対象は `creationInfo`、`createdBy`、`createdUsing`、`suppliedBy`、`from`、`to` である。

## 順序とフォーマットの固定 {#ordering}

`normalized.spdx.json` のハッシュは登録のダイジェストへ入る。順序やフォーマットが入力の順に従うと、内容が同じ文書が別の文書として見えてしまうためである。

要素は `CreationInfo` を先頭として、型、id の順に並べたうえで、要素の内部の配列は集合として扱う。`externalIdentifier` は `packageUrl` を先頭に、続いて種別、識別子、最後に項目の全体の順とする。`to` は id の文字列の順とする。この文字列は Unicode のコードポイントで比較するため、順序はロケールや Python のバージョンに左右されない。

整列を実施するのは、宣言ライセンスの分類の後、出力の直前である。分類の結果は要素の順序に左右されないため、整列のための中間のファイルも作らない。index の `source.sha256` には、元の入力のハッシュがそのまま残る。

フォーマットは、Prettier 3 が JSON へ与える既定の形へ合わせる。インデントは 2 文字、キーは整列、オブジェクトは常に展開、値だけの配列は幅 80 文字へ収まれば1行、収まらなければ1項目ずつであるため、エディタで Prettier を適用してもファイルは変化しない。

ただし Prettier は実行せず、同じ形を `normalize.py` が出力する。Prettier を実行すると、正規化するすべての環境へ Node.js を要求することになるためである。加えて、Prettier のバージョンの更新でバイト列が変わり得る。

Prettier と Python で記述の形が異なる値は、整数ではない数値と、配列の内部の配列である。どちらもこの文書へ出現したことがなく、出現した場合は出力せずに停止する。

この順序とフォーマットは `normalized.spdx.json` だけのものである。index と他の成果物は `spdxio.write_json`（インデント 1）で出力する。

## index のフィールド {#index-fields}

index は配布しない成果物として、upstream の事実と当方の派生を分けて保持する。

component ごとに保持するフィールドは次のとおりである。

| フィールド | 意味 |
|---|---|
| `name`、`versions`、`purposes` | upstream の事実 |
| `purls`、`cpes` | upstream の事実 |
| `identifier_candidates` | 識別子が何個あるか。存在についての値 |
| `has_usable_identifier` | advisory データベースへ到達するか。有効性についての値 |
| `has_hash`、`has_license` | 証拠が充足しているか。`has_license` は component のいずれかの要素にパッケージ単位の宣言があれば true であり、取得アーカイブも対象へ入る |
| `producer_hint` | 人が追跡できる参照情報。homepage と recipe のレイヤ。要素の回答ではないため名前でそのように示す |
| `supplied_by` | upstream が `suppliedBy` を出力した場合のみ。基準ビルドでは全件が null |
| `deferred.elements` | 元の SBOM の要素 id。broker がこれで照会する |
| `deferred.file_count` | 除去したファイルの数。何を除去したかの記録 |

文書の全体について保持するフィールドは次のとおりである。

| フィールド | 意味 |
|---|---|
| `schema` | `aaa.normalized-sbom/1` |
| `build_id` | どのビルドの正規化であるか |
| `selection_criterion` | フィールドの選択の根拠を文書自身へ書く |
| `source.artefact`、`source.sha256` | 何から作ったか。broker がこれで元を追跡する |
| `sbom_generation_context` | `during_build`。成果物から導出できないため記録する |
| `component_counts` | 出荷 435、ビルド専用 168、取得アーカイブ 168 |
| `relations` | component 名の水準の依存の辺。2,289 件 |
| `minimum_element_coverage` | CISA 2026 Minimum Elements の要素ごとの充足。分母を伴う |
| `known_unknowns` | 供給されない要素の宣言 |
| `dropped` | 除去したものの種別と件数 |
| `upstream_repairs` | upstream の欠陥を機械的に修復した件数 |
| `content_digest` | 内容のダイジェスト。registry がこれを検証する |
| `normalised_at` | 時刻。`content_digest` の対象外である（不変条件1） |

`minimum_element_coverage` と `known_unknowns` の読み方は[CISA 2026 Minimum Elements](minimum-elements.md)にある。

## 除去した情報の取得の経路 {#deferred}

1 GB を 2 MB へ縮約すれば情報は失われるものの、除去したものの大半はファイル単位のログである。

必要になった時点で、`tools/aaa/broker.py` が元の成果物から digest の指定で取得して、その参照を run のアクセスログへ追記する。したがって、詳細はループの外にあるものの、要求すれば取得できる状態に留まる。

除去した種別と件数は index の `dropped` に残るため、受領者は「記録していない」と「存在しない」を区別できる。
