# 語彙

*English version: [English](../../en/reference/vocabulary/)*

このページは、このリポジトリが定義したフィールドと、それが取り得る値を並べた語彙である。標準の語彙に由来しないフィールドと値は、すべてこのページに集めてある。VEX の status と justification は、OpenVEX の仕様に由来する。それ以外のフィールドと値は、すべてこのリポジトリが定義したものである。

それぞれの値の一覧は、`tools/` のコードの側で定数として宣言している。テストがこのページをその定数と照合するため、値を追加してここへ書かなければテストが落ちる。成果物から読んだ値は、言い換えることなく綴りのまま載せる。

## entry_state — 判定の入口 {#vocab-entry-state}

判定の入口を示す `entry_state` の値を宣言している定数は、`tools/yocto/partition.py` の `ENTRY_STATES` である。

| 値 | 意味 |
|---|---|
| `asserted` | upstream が Patched または Ignored と主張した。理由クラスを伴う |
| `residual` | Unpatched である。バージョンが範囲に含まれ、status を記載した者が存在しない。発見ではなく作業キューである |
| `unassessed` | 一度も照合されていない。多くは、使える識別子が存在しないためである |

`entry_state` は `schema/aaa.assessment.json` の `enum` にもあるため、テストはコードをスキーマと照合する。消費する側が実際に検証するのはスキーマの側であるためである。

## product_scope — レコードの製品の範囲 {#vocab-product-scope}

レコードの製品の範囲を示す `product_scope` の値を宣言している定数は、`tools/yocto/partition.py` の `PRODUCT_SCOPE` である。

| 値 | 意味 |
|---|---|
| `in_product` | ビルドして出荷したものの一部である。レコードはトリアージの対象になる |
| `native` | ホスト側のツールである。ビルド機で動いただけであり、イメージへは含まれない。`tools/aaa/route.py` は仕事を1つも付与しないため、どのレイヤーへも到達しない |

`product_scope` は、component の名前を見ずに SBOM から読む。`native` のレコードはトリアージから除外するが削除しないため、component は SBOM にも compiled-sources index にも残る。ビルド用のツールに対する CVE は、ビルドを実行する者にとって実際の問題であるためである。

`native` を再び含めるかどうかを決めるのは、`policy/triage-policy.yaml` の `triage_scope` である。再び含める判断をした場合は、プログラムの側を変えずにポリシーの値を変更する。

## SCOPES — run が評価する component の範囲 {#vocab-scopes}

run が評価する component の範囲を宣言している定数は、`tools/aaa/scope.py` の `SCOPES` である。範囲の上書きは run への入力であるため、run は適用した範囲を記録する。

| 値 | 意味 |
|---|---|
| `product` | イメージが持つものだけである。SBOM が native と示す component は、ビルド機のツールがイメージに入らないため除外する |
| `all` | それらも評価する。ビルド機を監査するための範囲である |

`policy` は、ポリシーの値をそのまま使うよう呼び出し側が渡す値である。これは範囲そのものを指す値ではないため、manifest へ入るのは適用した `product` だけである。値の出どころが `policy` であったかどうかは、manifest へ入らない。

## gate — 完全性ゲートの判定 {#vocab-gate}

完全性ゲートの判定を宣言している定数は、`tools/aaa/gate.py` の `GATE_RESULTS` である。

| 値 | 意味 |
|---|---|
| `pass` | 必須の条件が成立した |
| `fail` | 条件のいずれかが成立しなかった。upstream の `not_affected` は拒否されたうえで `under_investigation` へ移行する |
| `incomplete` | 条件を確立できなかった。判定を保留する |
| `not_applicable` | recipe が宣言した verdict である。人間が記載したものは人間が所有する |

`tools/aaa/report.py` は、`pass` したレコードの内訳を、次の鍵を持つ `gate_pass_by_verification` として出力する。

| 鍵 | 意味 |
|---|---|
| `trusted` | `pass` である。比較は再実行していない |
| `verified` | `pass` である。比較を再実行し、upstream と一致した |

再実行して食い違ったものは `fail` として、`gate_outcomes` の側で計上する。`pass` が1件でもあれば両方の鍵が必ず入るため、0 件と未計算を区別できる。

## 条件の id {#vocab-conditions}

両方向のゲートが評価する条件の id を宣言している定数は、`tools/aaa/gate.py` の `VERIFY_CONDITIONS` と `PROPOSE_CONDITIONS` である。

| id | テストの内容 | 適用の方向 |
|---|---|---|
| `gate.compiled_sources_enabled` | その component で compiled sources が有効であったか | 両方向で必須 |
| `gate.index_sanity` | index の内容がソースツリーの形状を持つか | 両方向で必須 |
| `gate.affected_files_known` | 比較の対象となる影響ファイルの集合が手元にあるか | propose で必須 |
| `gate.affected_files_exist_upstream` | 比較の対象となるパスが upstream のアーカイブに存在するか | propose では必須。verify では確立できた場合にだけ加算する |
| `gate.no_affected_file_in_index` | 影響ファイルがコンパイル済みの集合に不在であるか | propose では必須。verify では確立できた場合にだけ加算する |
| `gate.match_confidence` | その finding が `lookup` の写像だけで到達していないか | propose |
| `gate.build_patch_present` | このビルドが、その CVE を名指すパッチを適用しているか | propose |

最後の2つは `tools/aaa/gate.py` の内部でリテラルとして現れるため、`VERIFY_CONDITIONS` にも `PROPOSE_CONDITIONS` にも入っていない。このページはその2つを定数と並べて載せるが、コードの定数を増やすかどうかは別の判断である。

方向ごとの条件の規則については、[ゲートの条件](../design/gate.md#conditions)が正本である。

## 検証の注記 {#vocab-verify-annotations}

ゲートが残す検証の注記の鍵を宣言している定数は、`tools/aaa/gate.py` の `VERIFY_ANNOTATIONS` である。

| 鍵 | 意味 |
|---|---|
| `comparison_redone` | 真偽値である。true は影響ファイルの集合が手元にあり比較を再実行したことを示す。false は再実行できず upstream の計算を信用していることを示す |
| `not_redone_because` | 文である。再実行できなかった理由を述べる。導出不可または upstream アーカイブへ到達不可のいずれかである |

`comparison_redone: false` の件数は、キューのどれだけが信用の上に成立しているかを示す。キューのうち信用の上に成立している件数は、[方向ごとの条件と信用](../findings/gate.md#verify-direction-trust)にある。

## crosscheck のラベル — 二次意見 {#vocab-crosscheck-labels}

二次意見を示す crosscheck のラベルを宣言している定数は、`tools/sbom/crosscheck.py` の `LABELS` である。

| 値 | 意味 |
|---|---|
| `both` | 一次評価とスキャナの両方が報告した |
| `primary_only` | 一次だけが報告した。スキャナの沈黙は証拠にならない |
| `secondary_only` | スキャナだけが報告した。一次の照合の範囲を測る値である。component についての発見ではない |
| `secondary_only_lookup` | 同じであるが、distro の名前で照会して到達した |
| `suppressed_by_primary_vex` | 一次が Patched または Ignored と主張し、ゲートがそれを受理した |
| `corroborated_against_a_refused_verdict` | 一次が not affected と主張し、ゲートがそれを拒否し、スキャナは報告している。ここを抑制すると独立した証拠が消える |

## CAUSES — 2つのツールが食い違う原因 {#vocab-reconcile-causes}

一次評価とスキャナの不一致の原因の名前を宣言している定数は、`tools/aaa/reconcile.py` の `CAUSES` である。一次評価とスキャナの不一致には、この閉じた集合から選んだ原因の名前と、根拠にしたフィールドの引用が付くため、不一致の集積が測定になる。

| 値 | 意味 |
|---|---|
| `wildcard_cpe_collision` | 二次が、vendor または product が `*` の CPE で一致した |
| `identifier_absent_from_primary` | 使える識別子が無いため、一次はこの component を一度も照合していない |
| `version_string_unparsed` | `+git`、snapshot、distro の接尾辞を持つバージョンが、どちらかのツールのパーサを破った |
| `subpackage_duplication` | 1つの upstream の CVE が、1つの recipe の複数のサブパッケージに対して報告された |
| `reason_class_not_honoured` | 二次は一次の VEX を読まないため、決着済みの CVE を再び報告する |
| `advisory_range_open_ended` | アドバイザリが上限を述べていないため、すべてが一致する |
| `renamed_upstream_component` | 同じソフトウェアが2つの名前を持つ。libcrypt と libxcrypt などである |
| `different_advisory_source` | ツールごとに参照したデータベースが別である。そのレコードは一致しない |
| `genuine_coverage_gap` | 一次が一致すべきであったのに一致しなかった。上のどの理由にも当たらない |

`genuine_coverage_gap` は、他のどれにも当たらない場合に残りを受ける区分である。最も重い意味を持つため、`reconcile.py` は、他のどれを排除したかをレコードが示さない限り、この原因を受け付けない。

## evidence_confidence — finding の信頼度 {#vocab-evidence-confidence}

finding の信頼度を示す値を宣言している定数は、`tools/sbom/crosscheck.py` の `TIERS` である。値はスキャナが自分の照合について記載した説明から導出するため、当方が宣言する値には使わない。

| 値 | 意味 |
|---|---|
| `identity` | 実在の vendor を持つ CPE、または意図して主張した purl である。このビルドについての主張になる |
| `weak` | 名前だけの一致である。vendor がワイルドカードであるか、言語エコシステムの推測である。衝突がここに集中する |
| `lookup` | 他の distro のパッケージであると名乗った結果である。問いを立てるだけであり、`under_investigation` が上限である |

`build_patch` には、そのビルドが適用しているパッチのファイル名が並ぶ。`matched_through` に並ぶのは、スキャナが照会した namespace である。信頼度ごとのレコードの件数については、[信頼度ごとの件数](../findings/identifiers.md#three-tiers)が示す。

## broker が記録する読み取りの種類 {#vocab-broker-tool}

ここに挙げる値は、`evidence-access.jsonl` の `tool` が取る値として、broker が記録する読み取りの種類を示す。

| 値 | 読み取る対象 |
|---|---|
| `broker.source` | upstream アーカイブの内部のファイルの内容 |
| `broker.exists` | そのパスが upstream に存在するか。ゲートの条件を決める読み取りであるため記録する |
| `broker.list` | パターンに一致するパス。パスそのものではなく一致の件数を記録する |
| `broker.files` | 登録済みの成果物のうち、component が含むファイル |
| `broker.vex` | component についての upstream VEX の文 |

下位コマンドの入出力については、[ループが搬送しないファイルの読み取り](dataflow-loop.md#broker)にある。

## TRIGGERS — 世代を起こすもの {#vocab-freeze-triggers}

世代を起こすトリガを宣言している定数は、`tools/aaa/freeze.py` の `TRIGGERS` である。凍結の対象になるのは、1つのビルドを1回評価する run である。1つのビルドに対して run は複数あるため、ビルドそのものは凍結の単位にならない。同じビルドはこのいずれかが動くたびに再び評価されるため、manifest はそのどれであったかを名指す。

| 値 | 意味 |
|---|---|
| `new_build` | 登録が加わった。それに対する最初の世代になる |
| `new_advisory_data` | 後の日付のアドバイザリスナップショット、またはそれに対する再スキャンである |
| `policy_change` | `policy/` の閾値または範囲が変わった |
| `skill_update` | Skill が変わった、または Skill の提案を承認した |
| `human_finding` | 人が finding を記録した。判定への書き換えではなく入力として届く |

参照ビルドの世代ごとのトリガについては、[4世代のトリガと変化した入力](../findings/corrections.md#four-generations)にある。

## guarantee — 入力の固定 {#vocab-guarantee}

入力の固定の水準を示す保証の値を宣言している定数は、`tools/aaa/freeze.py` の `GUARANTEE` である。この値は入力ごとに、その入力をもう一度どう得られるかを述べる。再現の強さは入力ごとに異なるため、1つの保証を全体へ暗示させない。

| 値 | 意味 |
|---|---|
| `git_sha` | upstream のリポジトリが記録であり、再取得できる |
| `checksum` | upstream がダイジェストを公開しており、保持されている限り再取得できる |
| `checksum_exploratory` | 同じ形であるが主張が異なる。他の distro のパッケージであると名乗って取得した結果である |
| `mirrored_tarball` | upstream が自身の履歴を保証しないため、こちら側の複製が記録になる |
| `content_addressed_at_registration` | ビルドは再実行しない。登録の時点で内容アドレス化されている |
| `recorded_at_extraction` | 抽出の時点でしか取得できない。`AUTOREV` が解決した値などである |
| `mixed_see_snapshot` | ソースごとに異なる。snapshot の側が個別に記録する |
| `human_statement` | 人の陳述である。どの機械も再導出できない。それが `satisfied_by: human_statement` の意味である。差分は取れるため、誰がいつどのビルドに対して確立したかをファイルが述べる |
| `replayable_not_rederivable` | 同じプロンプトと同じモデルであっても、同じ出力は保証されない。推論である |

## USES — 識別子レジストリ {#vocab-uses}

識別子レジストリのフィールド `use` の値を宣言している定数は、`tools/aaa/registry_accept.py` の `USES` である。

| 値 | 意味 |
|---|---|
| `identity` | この component はその upstream の製品である。識別子が確定しているものとして計上する |
| `lookup` | ある distro が同じソースをその名前で配布している。参照用であり、`has_usable_identifier` の判定にも証拠の件数にも入れない |

識別子レジストリが承認のエントリに持つ他のフィールドは、次のとおりである。

| フィールド | 意味 |
|---|---|
| `derived_for_version` | 承認の時点でレビュアの前にあったバージョン。来歴として保持する値であり、鍵には使わない |
| `unresolved` | ログである。照会したが候補が存在しなかった。誰がいつ記録したかを保持する |

## identifier_registry — 適用のログ {#vocab-identifier-registry}

識別子レジストリの適用のログは、`tools/aaa/registry.py apply` が index へ書く記録である。

| フィールド | 意味 |
|---|---|
| `added` | index へ追加した識別子。バージョンはビルドから取る |
| `lookup` | 参照用として分離して置いたもの |
| `version_from_build` | 付与したバージョン |
| `approved_as` | 承認の時点の形式。バージョンを保持していた場合である |
| `approved_against_another_version` | 承認の時点のバージョンと今回のバージョンが異なる |
| `not_applied` | バージョンを付与できず適用しなかったもの。理由を伴う |
| `unapplied_shape` | `pkg:` でも `cpe:` でもない形式。承認されているが適用先が存在しない |

## SKIP_REASONS — 識別子を決めるキュー {#vocab-skip-reasons}

キューから外れる理由を宣言している定数は、`tools/aaa/identity_queue.py` の `SKIP_REASONS` である。このキューは、推論の費用を run の数に比例させず、component の数に比例させるために存在する。

| 値 | 意味 |
|---|---|
| `already_identified` | ビルドが既に使える識別子を付与している |
| `mapped_in_registry` | 承認済みの写像が存在する。バージョンはビルドから入るため再利用できる |
| `asked_and_unresolved` | 照会したが候補が存在しなかったと記録済みである。これが無いと、毎世代モデルへ照会し続ける |
| `not_shipped` | イメージへ入っていない。受け取る側が影響を受けないものへ推論を使わない |

その件数については、[識別子は一度承認すれば以後の世代で再利用する](../findings/recall.md#identity-paid-once)にある。

## エビデンスバンドル {#vocab-evidence-bundle}

エビデンスバンドルの各項目が持つフィールドは、`tools/yocto/evidence_bundle.py` が component ごとに書く。

| フィールド | 意味 |
|---|---|
| `paths_digest` | その component のファイルの一覧のダイジェスト。broker が照合する |
| `recipe_vars` | 展開済みの recipe 変数。取得できていない場合は `{}` ではなく null である。空の設定と未取得は異なる主張になる |
| `recipe_vars_captured` | 上の真偽値 |
| `components_with_recipe_vars` | 取得できた component の数 |
| `inline_files` | allowlist に含まれるライセンス関連のテキストと `configure.ac` の内容 |
| `components_without_archive` | `DL_DIR` にアーカイブが存在しない component |
| `locations` | どこにあったか。digest の対象外である。機械の特性である。バンドルの特性ではない |
| `recipes` | recipe 1つに manifest 1つ、およびその recipe が担当する component。鍵が recipe であるのは、アーカイブを取得したのが recipe であるためである |
| `recipe`（component ごと） | どの recipe の manifest がこの component に対応するか |
| `git_sources` | git で取得する recipe が列挙したリポジトリと、それぞれが固定していた revision |
| `git_listings` | recipe ごとに、ミラーを列挙できたか、できなかった場合はその理由。誰も参照できなかった recipe が「ファイルの無い recipe」と読めてはならない |
| `fetched_but_not_listable` | recipe が取得したパッチや単体のファイル。アーカイブではないためファイルの一覧を持たない。件数だけを記録する |

`recipes` を鍵にしたときの component の件数については、[バンドルの鍵は recipe である](../findings/evidence.md#bundle-keyed-by-recipe)にある。

## パッケージスコープ {#vocab-package-view}

パッケージスコープのフィールドは、`tools/aaa/package_view.py` が作って integrated-assessment へ渡す subject が持つ。

| フィールド | 意味 |
|---|---|
| `signals` | パターンを事実として述べる。結論ではない。signal が存在しないパッケージは照会しない |
| `scope` | この subject では `package` であり、他は `record` である。パッケージ単位の判定はレコードを除去する。判断するのではない |
| `package_level_action` | 最も価値のある判定である。N 件の判断ではなく1つの行動である |
| `incoherence` | 各条件は成立しているのに互いに食い違っている状態である。報告すること自体が結果になる |
| `assessment` | `coherent`、`incoherent`、`insufficient` のいずれかである |
| `proposed_status` | 提案である。`tools/aaa/integrated_check.py` は status、decision、verdict を保持する出力を拒否する。消費する側が判定として読むフィールドが存在してはならない |
| `llm_self_confidence` | 記録するが重みは 0 である。モデルの自己評価は証拠にならない |

## パッチの記録 {#vocab-patch-record}

パッチの記録が持つフィールドは、`tools/yocto/patch_cves.py` がビルドごとにパッチ自身から読んで書く。

| フィールド | 意味 |
|---|---|
| `cves` | CVE から、それを名指すパッチのファイル名への対応 |
| `rules` | 適用した2つの規則と出典。ファイル名は最後の1つ、本文は `CVE:` 行である |
| `patches_not_scanned` | `SRC_URI` に名前はあるが実体を読めなかったパッチ。「CVE 行が存在しない」と「読んでいない」を混合しない |
| `patch_names_in_several_layers` | 同名のパッチが複数のレイヤに存在した |

## 取得ポインタ {#vocab-artefact-pointer}

取得ポインタの各項目が持つフィールドは、`registry/builds/<build-id>/artefacts.json` の各エントリの内部にある。

| フィールド | 意味 |
|---|---|
| `travels` | 真偽値である。登録とともに搬送されるか |
| `resolvable_from` | `anywhere` は URI であり、登録の断面を越えた側からも解決できる。`the build machine only` はローカルのパスであり、2リポジトリ構成では到達できないポインタになる |

## STATUSES と JUSTIFICATIONS — VEX の語彙 {#vocab-openvex}

status と justification を宣言している定数は、`tools/sbom/openvex.py` の `STATUSES` と `JUSTIFICATIONS` である。どちらも OpenVEX が定めた閉じた集合であるため、このリポジトリが定義したものではない。この集合の外にある status と justification は、消費する側へ運ばれる前に、文書を書く時点で拒否される。

| status | 意味 |
|---|---|
| `not_affected` | その脆弱性は製品に影響しない。justification を要求する |
| `affected` | 製品は影響を受ける。これを述べるのに証拠も承認も要らない |
| `fixed` | 製品が修正を含んでいる |
| `under_investigation` | 決着していない。ゲートが拒否したものはすべてここへ来る |

`not_affected` が持つ justification はちょうど1つであるため、その値は下の表から選ぶ。

| justification | 意味 |
|---|---|
| `component_not_present` | その component がイメージに入っていない |
| `vulnerable_code_not_present` | component は入っているが、脆弱なコードはコンパイルされていない |
| `vulnerable_code_not_in_execute_path` | コードは存在するが、どこからも到達しない |
| `vulnerable_code_cannot_be_controlled_by_adversary` | 到達はするが、攻撃者が握る入力はそこへ届かない |
| `inline_mitigations_already_exist` | ビルドの側が既にその経路を塞いでいる |

justification ごとに要求する証拠と、機械が決められるかどうかは `policy/evidence-requirements.yaml` にある。そのファイルの名前からこれらのラベルへの写像は `tools/aaa/overlay_vex.py` が持つため、両者が食い違う場合は import の時点で失敗する。

## 承認済み VEX の記録 {#vocab-vex-approval}

この記録を書く `tools/aaa/register_vex.py` は、スキーマを `aaa.vex-approval/1`、配置先を `registry/builds/<build-id>/vex/gen<N>/approval.json` とする。

| フィールド | 意味 |
|---|---|
| `document.file` | 同じディレクトリにある文書（`openvex.json`）。再直列化ではなく複製であるため、ここにあるバイト列はレビュアが承認したものそのものである |
| `document.sha256` | そのバイト列に対するダイジェスト。approval が自身で保持する鎖の最初の輪である |
| `document.id` | OpenVEX の `@id`。run と世代がここに入る |
| `document.version` | 文書自体のバージョン。値は世代である |
| `document.statements` | status ごとの statement の件数と `statements_total` |
| `cites.registration_digest` | この世代が評価した対象の登録。内包ではなく引用である |
| `cites.overlay_digest` | この文書が言い直した overlay |
| `cites.manifest_digest` | その run の凍結された入力 |
| `approved_by` | 誰が承認したか。`content_digest` の内側にある。誰が承認したかは主張の一部であるためである。既定値は存在しない |
| `approved_at` | いつ承認したか。ダイジェストの外側にある。エビデンスバンドルの `built_at` と同じ理由である。同一の承認を再記録したときに no-op になるのはこのためである |
| `checks` | その run の `openvex-check.json` にある判定。自分たちのテストと参照実装のテストを、check と同じ形で分離して保持する |
| `content_digest` | 本体に対するダイジェスト。自分自身と `approved_at` を除外する |

`cites.registration_digest` が引用である理由は、`registration_digest` が覆う範囲の意味そのものにある。これが覆うのは名前の挙がった8ファイルだけであり、しかもトリアージより前に取得したビルドの凍結である。世代ごとの判定は登録から数週間後に到達し、しかも1つの登録に対して N 個ある。これを対象へ含めるよう拡張すると承認のたびにダイジェストが変化するため、過去の assessment が引用した値を検証できなくなる。したがって承認は自身のダイジェストの系列を持つため、ビルドとの結び付きは引用として残る。

`vex/index.jsonl` は、承認された世代ごとに1行のカタログのエントリを保持する。承認のログを持つのはこのカタログであるため、ディレクトリを走査して一覧を作ることはしない。1行が持つのは `build_id`、`generation`、`run_id`、`path`、`document_sha256`、`content_digest`、`approved_by`、`approved_at` である。カタログに行があってディレクトリが消えている世代は、削除した registry entry を再登録できないのと同じ理由により、もう一度承認できない。

## justification の提案のテスト {#vocab-justification-proposal}

この記録を書く `tools/aaa/justification_proposals.py` は、提案を `policy/evidence-requirements.yaml` に照らして判定する。

| フィールド | 意味 |
|---|---|
| `evidence_score` | ここで再計算する。Skill の出力を信用しない。policy が挙げる id のうち確認済みの数と、要求の数の比である |
| `evidence_score_as_stated` | Skill 自身が主張した値。再計算の隣に残す |
| `score_disagrees` | 両者が食い違った。実モデルの初回で食い違っている |
| `evidence_ids_not_required_by_this_justification` | policy のリストに存在しない id。報告はするが件数には入れない |
| `still_missing` | 要求されていて確認できていない id |
| `complete` | 要求をすべて確認できた。それでも承認ではない |

## Skill への照会の記録 {#vocab-skill-request}

Skill への照会の記録が持つフィールドは、`tools/aaa/skill_request.py` と `tools/aaa/skill_context.py` が照会のたびに書く。

| フィールド | 意味 |
|---|---|
| `subjects` | 1会話に1件である。決定論的なツールが決める |
| `_subjects` / `_answered` | 照会した数と回答した数。回答しなかった subject は何も混合しない |
| `_subjects_available` / `_partial` | 試行で一部だけ照会した場合である。部分的な実行を世代の判定として読めないように記録する |
| `advisory_record_available` | 凍結したコーパスにその識別子のレコードが存在するか。スキャナの GHSA には存在しない |

## advisory スナップショット {#vocab-advisory-snapshot}

advisory スナップショットの `snapshot.json` が持つフィールドは、`scripts/build-advisory-snapshot.sh` がスナップショットを作る時点で書く。

| フィールド | 意味 |
|---|---|
| `synthetic` | 合成データであるか。自動の選択は真のものを候補から除外する |
| `derived_for_build` | どの build id から導出したか。強制する。`scripts/assess-run.sh` は他のビルド向けのスナップショットを拒否し、どのビルド向けか記載されていないものも拒否する。スキャンと導出済みの CVE の集合は、そのビルドのものであるためである |
| `queue` | CVE の総数と residual の数 |
| `sources.*.guarantee` | ソースごとの保証。`freeze.GUARANTEE` とは別の集合である |

`sources.*.guarantee` が `freeze.GUARANTEE` と別の集合であるのは、問いが異なるためである。`tools/aaa/freeze.py` が問うのは run の入力がどう固定されているかであるのに対し、snapshot が問うのは内容のデータをもう一度どう取得できるかである。

| 値 | 意味 |
|---|---|
| `dated_publication` | upstream が日付ごとにファイルを公開しており、それを取得し続けられる。EPSS である |
| `mirrored_copy` | upstream が履歴を残さないため、この複製が記録になる。KEV である |
| `covered_by_advisory_pin` | advisory データベースに由来し、その revision はビルドが既に固定している。CVSS である |

## 影響ファイルの出所 {#vocab-affected-files-provenance}

影響ファイルの出所を示す `provenance` の値は、`tools/sbom/affected_files.py` と `tools/sbom/affected_merge.py` が導出した影響ファイルごとに付ける。

| 値 | 意味 |
|---|---|
| `cvelist_v5.programFiles` | CVE List V5 の構造化フィールドに由来する（`strength: strong`） |
| `derived:fix_commit` | 固定済みの patch corpus の fix commit に由来する（`strength: strong`） |
| `derived:advisory_text` | 散文の抽出 Skill に由来する。このシステムで最も弱い証拠である（`strength: weak`） |

衝突した場合に推論を要さないものを常に優先するという規則は、`tools/sbom/affected_merge.py` が決める。出所ごとのレコードの件数については、[情報源ごとの内訳](../findings/evidence.md#affected-files-provenance)にある。

## 抽出の記録 {#vocab-extraction}

抽出の記録が持つフィールドは、`tools/yocto/extract.py` が抽出の時点で `extraction.json` へ書く。

| フィールド | 意味 |
|---|---|
| `BODY_KEYS` | build id がダイジェストを取る対象の鍵。変更するとすべてのビルドの id が変わるため、スキーマのバージョンと対にしてテストが固定する |
| `locations` | どこにあったか。パスは役割へ書き換えてある（`${DL_DIR}`、`${LAYERDIR:core}`、`${DB_DIR}/cvelist`）。digest の対象外である |
| `config` | 結論を左右する設定の実効値 |

## VERDICTS — 成果物とスキーマの照合 {#vocab-schema-check-verdicts}

成果物とスキーマの照合の判定を宣言している定数は、`tools/aaa/schema_check.py` の `VERDICTS` である。このリポジトリが書く成果物はどれも `schema` フィールドで自身のスキーマを名指すため、どのスキーマを当てるかを推測する必要が無い。判定は、そのスキーマに通らなかった場合に、通らなかった理由の種別を示す。

| 値 | 意味 |
|---|---|
| `conforms` | 名指したスキーマに対して妥当である |
| `violates` | ツリーにあるスキーマを名指し、それに対して妥当でない。ツールとスキーマの食い違いである |
| `other_version` | ツリーが別の版しか持たない形式の版を名指した。古い版のスキーマはこのファイルの履歴にある |
| `undefined` | 誰も書き起こしていない形式を名指した。その管理は `schema/index.json` が担う |
| `unlabelled` | `schema` フィールドを持たない。検査するにはどのスキーマを当てるかを `--as` で述べる |

`violates` は終了コード 1、`other_version` と `undefined` はどちらも 3 である。終了コードを分けているのは、要る仕事が違うためである。前者はツールとスキーマを照合する仕事であるのに対し、後者は形式を書き起こす仕事である。

## コードが正典であること

このページとコードに食い違いがある場合は、コードが正典である。`tools/` の定数とこのページのどちらが古いかを確かめたうえで、コードを正とする。
