# compiled sources の設定

*English version: [English](../../en/findings/compiled-sources/)*

`SPDX_INCLUDE_COMPILED_SOURCES` が何を保証し、何を保証しないかをこのページが示す。この設定を自分のビルドへ入れる人が読者である。基盤と分母については、[基盤と分母](index.md#baseline) が定めたものをそのまま使う。

## 結合している2つの包含設定 {#two-settings-coupled}

`SPDX_INCLUDE_SOURCES` は、oe-core がそれを設定するため、compiled sources を使用するビルドで 0 に保てない。基準ビルドで `bitbake-getvar --value SPDX_INCLUDE_SOURCES` は `1` を返却して、`aaa-assessment.inc` が `"0"` を代入しても同じである。

```python
# meta/classes/spdx-common.bbclass:92   (c6a2f1fca7、2025-06-10、
#                                        "spdx: add option to include only
#                                        compiled sources")
python () {
    if d.getVar("SPDX_INCLUDE_COMPILED_SOURCES") == "1":
        d.setVar("SPDX_INCLUDE_SOURCES", "1")
}
```

意図されたこの結合では、コンパイル済みの部分集合が debugsource の情報から識別され、File 要素が解析の対象を指すため文書へ必要になる。したがって確認する対象は `SPDX_INCLUDE_COMPILED_SOURCES` であり、`SPDX_INCLUDE_SOURCES` の値は何が設定されたかを示さない。

この区別へ依存する過去の数値が1つ残っている。`SPDX_INCLUDE_SOURCES = "1"` とすると、`libpam` の `CVE-2026-54411` が `Ignored (not-applicable-config)` から `Unpatched` へ戻る。ただしその測定は、オプションを有効にして compiled sources を無効にした状態で取得したものであり、このプロジェクトがビルドする設定ではない。compiled sources を有効にして再測定するまで、この数値を引用しない。

## 発火しない空かどうかのテスト {#empty-test-cannot-fire}

`sbom-cve-check` には、データが存在しない状態で判定を導出することを防止するガードが存在するものの、テストは集合が空かどうかであり、テストの対象になる集合は空にならない。

`compiled_sources_index` は、ビルドの `hasInput` 関係のうち `software_primaryPurpose` が `source` であるものから作成される（`sbom/lib_spdx3.py:867`）。oe-core 側でこの集合を充足するのは2箇所であり、条件が付くのは一方のみである。

```python
# meta/lib/oe/spdx30_tasks.py:851
source_files = add_download_files(d, build_objset)          # 無条件
build_inputs |= source_files
...
if oe.spdx_common.process_sources(d) and include_sources:   # SPDX_INCLUDE_SOURCES
    files, _ = add_package_files(..., [software_SoftwarePurpose.source], ...)
    build_inputs |= files
```

無条件である `add_download_files` は、`SRC_URI` の非パッチ項目すべてへ `primaryPurpose = source` を付与するため、何かを取得する recipe であれば、集合には少なくとも取得したアーカイブが含まれる。`compiled_sources_index` は空にならず、空かどうかのテストを通過する。

次の工程は basename の照合であり、tarball の名前はそれを充足しない。関数は、ソースファイルを1つも含まない一覧に対して `not_affected` と `vulnerableCodeNotPresent` を返却する。

```python
# sbom_cve_check/analysis/computed_vuln.py:335   (v1.3.1)
affected_files = {f for e in vuln_entries for f in e.affected_sources}
if not affected_files:
    return None
compiled_files = self._comp_build.compiled_sources_index
if not compiled_files:
    return None
for affected_file in affected_files:
    paths = compiled_files.get(pathlib.Path(affected_file).name)
    ...
        if f"/{path}".endswith(p):
            return None                        # コンパイル済み: 判定を出さない
return VexNotAffectedAssessment(
    impact_statement="Source code not compiled by config",
    status_notes="not-applicable-config",
    justification=VexJustification.VULNERABLE_CODE_NOT_PRESENT,
)
```

`core-image-minimal` の基盤で検出した3件の判定は、この仕組みの結果である。それらの recipe に固有のものとして出たわけではない。`libpam` が 9 パスで判定へ到達したときの明細は、tarball とパッチの名前である。この基盤での件数は [ゲートが拒否した件数](gate.md#minimal-basis) が持つ。

## 到達を決める `programFiles` の充足 {#programfiles-limits-reach}

この処理への到達を抑制しているのは、`programFiles` がどれだけ充足されているかである。ガードの側がそれを抑制しているのではない。`db_base.affected_sources` は空の集合を返却し、nvd-fkie は何も寄与しない（`database/db_cvelist.py:368`、`database/db_base.py:121`）。

`programFiles` の充足は、カーネルの residual CVE 459 件で 97.6%、それ以外の 96 件で 6.3% であるが、最初のテストが先に発動するため、この処理への到達はほとんど発生しない。到達の範囲は `programFiles` の内容の充実とともに拡大するため、ビルド側とは独立である。このカバレッジの明細は [証拠の出所](evidence.md#affected-files-coverage) が持つ。

設定の意図は基準ビルドで初めて活性化した。`SPDX_INCLUDE_COMPILED_SOURCES` を有効にすることは一覧をコンパイルされたものへ絞る意図であり、それが `not_affected` を導出できる状態の条件である。

修正前のターゲット recipe では、フィルタがコンパイルの対象になる言語のファイルを除外していた。この設定による精度の向上は意図としてのみ存在して、精度が出たのは `-native` recipe のみであった。修正後は 231 component のうち 129 件が `index_sanity` を充足するため、これらは除外の処理へ到達できる。

## コンパイル済みソースを除外していた upstream のフィルタ {#filter-excluded-compiled-files}

この節は、既に特定されて修正済みである欠陥について、修正前の状態を記述する。基準ビルドはパッチを適用した状態であり、前後の実測は `build-config/README.md` が持つ。機構をここへ残す理由は、`Ignored (not-applicable-config)` の判定が何へ依拠していたかが、この PoC の中心であることである。

`SPDX_INCLUDE_COMPILED_SOURCES` は、各 recipe のソースの一覧をコンパイル済みのファイルへ縮約する意図である。修正前のビルドは、すべてのターゲット recipe で逆の動作をした。コンパイル言語のファイルが欠落して、文書とテストデータとスクリプトが残った。

| component | `.c` | `.h` | 代わりに残ったもの |
|---|---:|---:|---|
| `openssl`（修正前） | 0 | 0 | `.pod` 898、`.pem` 819、`.t` 367、`.pl` 268 |
| `openssl-native`（修正前） | 1,656 | 546 | — |
| `openssl`（基準ビルド） | 1,134 | 480 | 5,054 パス、比 0.2244 |

分母が付く表の 0 本について、修正前の `openssl` では、recipe のビルド要素が `hasInput` の関係を 3,456 件持ち、文書はこの component について `software_File` 要素を 3,475 件保持していた。したがって `.c` の 0 本と `.h` の 0 本は、3,456 件のソースファイルに対する値である。`openssl-native` の `.c` 1,656 本と `.h` 546 本は、同じ recipe のビルド要素が持つ `hasInput` 5,705 件に対する値である。

upstream のリリースアーカイブに存在する `crypto/evp/digest.c` について、エビデンスバンドルは `exists_upstream: true` を返却した。それにもかかわらず、このファイルはコンパイル済み index の 3,447 パスのすべてから欠落していた。

機構はフィルタのパスの形どうしの不一致である。`compiled_sources` は `read_debugsources_info` に由来して、そのエントリはインストールパスである（`/usr/src/debug/openssl/3.5.7/crypto/evp/digest.c`）。`filename` は workdir 相対であるため（`sources/openssl-3.5.7/crypto/…`）、`filename in compiled_sources` は真にならない。

拡張子が `types` に存在するファイルはすべて除外されて、存在しないファイルは早期の return で保持された。`-native` recipe が影響を受けないのは、debug パッケージを作成せず `compiled_sources` が空であるため、フィルタがそこでは機能しないことである。

`sbom-cve-check` は、脆弱なファイルがコンパイルされたかを決定するためにこの集合を読む。修正前のイメージでは 963 件が `Ignored (not-applicable-config)` になった。ターゲット recipe では他の判定のクラスになり得ず、`.c` ファイルが1つも検出されないためである。1つのイメージの 963 件の判定が、構造として裏付けを持たなかった。不変条件4が記述する失敗が、実運用でこのスケールで発生した。

修正して再ビルドすると upstream 自身の判定が 6 件動いたこと（`cpio` 3 件、`perl` 3 件）が、この欠陥の実測である。修正は oe-core の [`c4bf5e9f24`](https://git.openembedded.org/openembedded-core/commit/?id=c4bf5e9f24) として wrynose へ入っており、基準ビルドはそれを cherry-pick した状態で測った。残っているパッチと適用の方法は `build-config/README.md` が持つ。upstream への要望は [upstream へ報告すべき欠陥](upstream.md#defect-09-compiled-sources-excluded) が持つ。

## 1つの設定が持つ3つの動作 {#three-behaviours}

`types` は、処理中の recipe の debug ソースから `get_compiled_sources` が作成する。コンパイル言語の拡張子を固定した表として存在するものではない。

```python
# meta/lib/oe/spdx_common.py:251
def is_compiled_source(filename, compiled_sources, types):
    if not compiled_sources:
        return True                      # debugsources.list 無し: すべて保つ
    basename = os.path.basename(filename)
    ext = basename.partition(".")[2]
    if ext not in types:
        return True                      # コンパイル言語ファイルではない: 保つ
    return filename in compiled_sources  # コンパイル言語ファイル: コンパイル済みなら保つ
```

debug 情報を持たない recipe には `types` も `compiled_sources` も存在しない。この場合 `is_compiled_source` は、何を照会されても最初の行で `True` を返却する。設定の目的は3行目のみであるが、修正前はその3行目が誤っていた。比較していた2つのパスは `/usr/src/debug/openssl/3.5.7/crypto/evp/digest.c` と `sources/openssl-3.5.7/crypto/evp/digest.c` であり、包含の判定は一度も成立しなかった。

3つの動作は recipe の種別へ対応する。

| recipe の種別 | `read_debugsources_info` の返却 | フィルタ | 文書へ入るもの |
|---|---|---|---|
| 何もコンパイルしない recipe | 空である | 働かない | ソースツリーの全体 |
| `-native` recipe | 空である。debug パッケージを作成しない | 働かない | ソースツリーの全体 |
| debug パッケージを持つターゲット recipe | debug ソースの一覧 | 働く | コンパイル済みの部分集合 |

前の2種別では文書の内容が、`SPDX_INCLUDE_SOURCES` だけを有効にした場合と同一になる。`SPDX_INCLUDE_COMPILED_SOURCES` を有効にしたという主張は文書へ残るが縮約は発生しないため、受領者はこの2つの状態を文書から区別できない。

判定へ影響するのは前の2行であるが、後からこれを3行目と区別する手段が存在しない。フィルタが無効であるというログが、文書のどこにも存在しないためである。ソースツリー全体を読んだ消費者は、偶然に完全なコンパイル済みの部分集合である場合と区別できない。

完全性ゲートの存在する理由はこの非対称性である。`gate.compiled_sources_enabled` は設定が有効であることのみを確認して、生成された一覧については何も確認しない。2番目の問いを引き受けるのが `gate.index_sanity` である。

## 最初のドット以降となる拡張子 {#extension-after-first-dot}

`basename.partition(".")[2]` のもう1つの帰結として拡張子が最初のドット以降のすべてになるため、`alloca.in.h` の拡張子は `in.h` であり、`types` に存在しないため残存するのに対し、`config.h` のほうは残存しない。残存の集合は、何かの一貫した部分集合ですらない。

ただしこの動作が発生させるのは残すことだけである。`types` も同じ解析から作成されるため両辺の表記が揃うので、コンパイル済みのファイルがこれで除外されることはない。

基準ビルドの 805,843 本のうち 3,261 本（0.40%）が、ドットを2つ以上含む名前でコンパイル言語の拡張子を持つ。大半は `vmlinux.lds.S` と gnulib のテンプレートである。この癖は判定へ向かう方向としては安全側である。コンパイルされていないファイルが一覧へ入ることは、`vulnerableCodeNotPresent` を出力しにくくするだけであり、出力させることはできない。

解析だけを修正すると網羅が低下するのは、gnulib が `alloca.in.h` から生成した `alloca.h` をコンパイルするのに、その生成物が `${B}` の下に存在してソースツリーには存在しないためである。29 component がテンプレートだけを持つ。

advisory が示すのはテンプレートの側である。そのファイルを文書へ残しているのはこの癖である。

## compiled sources を含む SBOM の重さ {#weight}

基準ビルドが全 recipe でこの設定を有効にしたため、assessment SBOM には、231 component にまたがる 805,843 本のコンパイル済みソースのパスが入る。

| 区分 | component | パス | 805,843 本に対する割合 |
|---|---:|---:|---:|
| 出荷（`install` purpose） | 67 | 68,295 | 8.5% |
| ビルド専用 | 164 | 737,548 | 91.5% |

最大の3つは `gcc-cross-x86_64`（143,605）、`linux-libc-headers`（90,467）、`qemu-native`（75,269）である。この3つで全パスの 38% を占めるが、どれもイメージに存在しない。

component ごとの中央値は 408 本であり、1,000 本を超えるのは 76 component である。算出元は基準 run の `compiled-index.json` と `normalized.index.json` である。

この分布が、前処理を大きさで分離せずに関心事で分離する理由である。ビルドツールの CVE は実際の関心事であるためパスを保持する。受取側の SBOM はその配置の場所ではないため、compiled-sources index へ残して縮約した文書へは入れない。

## 測定から決めた健全性チェックの閾値 {#sanity-ratio-calibration}

件数が 1 以上であることを要求するテストでは `openssl` が通過した。3,447 パスのうち 1 つのみを保持していたためである。したがって比で判別する `index_sanity.generic.min_compiled_extension_ratio` を `0.10` と置いて、このビルドで校正した。

`-native` recipe は上の欠陥へ影響されず、健全な一覧を示す。98 件のうち 64 件が 0.10 以上、最高は 0.84 であるのに対し、壊れた一覧は 0.01 未満へ集中する。

比のテストが捕捉できない向きが1つ残っている。フィルタがコンパイル言語のファイルを全部除外した場合は比がほぼ 0 になって拒否されるが、フィルタが最初から機能しなかった場合はソースツリーの全体が一覧に残るため、比は健全に見える。したがってこの向きを比のテストで判別できない。

ただしこの向きが自己維持的であるのは、全体のツリーには影響ファイルが含まれるため、upstream が検証すべき判定をそこから出さないことである。再比較の側も、そのファイルが一覧に存在すると判定して `not_affected` を拒否する。判定が出ない方向であるため、閾値を下げて捕捉する必要がない。

ゲートが component を判断するのは、upstream が影響ファイルをソースの一覧と比較して判定へ到達した場合のみである。基準ビルドでは 771 component のうち 5 component がこれに当たる。

| component | レコード | 比 |
|---|---:|---:|
| `linux-yocto` | 958 | 0.1269 |
| `openssh` | 2 | 0.2476 |
| `curl` | 1 | 0.1112 |
| `libpam` | 1 | 0.1626 |
| `perl` | 1 | 0.0088 |

修正前は 6 component であり、比は `perl` と `cpio` が 0.0、`curl` が 0.0006、`libpam` が 0.0020 であった。`cpio` と `perl` の判定が変動した理由は、その比の値が変動したことである。`index_sanity` による拒否は、`curl` と `libpam` が追加されて 6 件から 8 件へ増加した。

`openssl` がこの表に全く存在しない理由は、upstream がそれについて compiled-sources の判定を実施していないため、検証の対象が存在しないことである。133 のターゲット component のうち 118 件が閾値以下である。その他は適用する判定を持たないため、テストの対象外である。

`linux-yocto` は比 0.1269 で通過したうえ、upstream と同じマーカーパスのテストであるカーネル側のブランチも通過した。その 958 レコードが `incomplete` に留まる理由は別であり、影響ファイルの集合がまだ未導出であることである。

## 大域の代入と recipe ごとの読み取り {#per-recipe-read}

`SPDX_INCLUDE_COMPILED_SOURCES` は全 recipe へ一度に代入できるため、基準ビルドはそのように代入した。基本の設定は `1` を返却して、生成したインクルードファイルに存在しない `-r bash` も同様である。

`tools/yocto/select_recipes.py capture` がインクルードファイルを信用せずに有効な値を読むことが、このツールの存在する理由である。ただし recipe の一覧はそのファイルに由来するうえ、大域の代入はその内部へ行を残さない。

| 項目 | 拡大の前 | 拡大の後 |
|---|---:|---:|
| `compiled-index.json` の component | 231 | 231 |
| `compiled_sources_enabled` のマーク | 25 | 231 |
| 未知のままゲートが拒否 | 206 | 0 |

206 件はコンパイル済みソースの一覧を持っていたにもかかわらず、ゲートは、それらについて到達可能性の問いをすべて `under_investigation` へ送っていた。安全側ではあるが、設定が有効な状態で作成された証拠を破棄していた。

`capture` は基本の設定を1回照会して、その値を既定値としてログへ残す。インクルードファイルが示す recipe は、大域の値が最終の結果とは限らないため、recipe ごとに照会する。

bbappend は1つの recipe のみを上書きできるため、捕捉できない形は、インクルードファイルが不存在のまま `0` へ上書きする recipe である。231 件すべてを個別に照会すると、1 回の parse に 30 秒を要するため、これは非現実的である。

## 展開されずに入る変数 {#unexpanded-variables}

`PACKAGECONFIG` は展開されずにログへ入るため、基準ビルドの image SBOM を直接計上すると、101 エントリのうち 74 件が空でなく、そのうち 45 件が生の bitbake 式である。

| 変数 | 未展開の件数 |
|---|---|
| `S` | 243/243 |
| `B` | 243/243 |
| `CVE_VERSION` | 240/243 |
| `SRC_URI` | 空でない 229 件のうち 203 件 |
| `PN` | 154/243 |

捕捉した変数の鍵は 2,231 種類ある。このビルドは `SPDX_INCLUDE_KERNEL_CONFIG = "0"` であるため、カーネルの config は入らない。

未展開の `${@bb.utils.filter('DISTRO_FEATURES', 'pam', d)}` が `packageconfig_state` の証拠にならないことが、`tools/yocto/recipe_vars.py` の存在する理由である。

`sbom-cve-check` のフラグメントは、両方のデータベースの recipe について `SRCREV:pn-...-native = "${AUTOREV}"` を設定する。これによりベースラインのタグを除去する動作は意図されたものである。ビルドは advisory のデータベースを参照すべきであるためである。ただし解決した revision を抽出の時点で捕捉する必要があるのに、出力はその内部に何もログへ残さない。

同じ文書の中で値が一致しない項目が2つある。`security_vexVersion` は1つの文書で2つの値を持ち、`"1"` が 20,519 件、`"1.0.0"` が 343 件である。`security_actionStatementTime` は全 557 件の affected statement で `2011-04-05T23:00:00Z` であり、これは再現可能ビルドのために固定したソースの日付である。判定を実施した時刻は、この欄が持つものではない。
