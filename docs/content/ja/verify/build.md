# 経路B 実ビルドを評価する

*English version: [English](../../en/verify/build/)*

経路 B は、実ビルドを登録して評価するまでの手順である。ビルド環境を用意して2周ビルドしたうえで、抽出と登録を済ませてから、advisory スナップショットを作成して1世代を評価する。各工程で何を確認するかは、実行するコマンドごとに添付する。どの経路にも共通する準備については、[3つの経路](index.md)にある。

## 前提

この経路が通るのは、登録（B-5）、advisory スナップショット（B-7）、評価（B-8）までである。

[3つの経路](index.md)が述べる共通の準備を終えていることを前提とする。`just` と Python の依存が入っていて、`just test` が通っている状態である。

この経路が要するディスク容量は、他の経路より大きい。参照機で測った値は、2周の後の `build/tmp` が 107 GB、`DL_DIR` が 59 GB であった。

## 手順

### B-1. ビルド環境を用意する {#b-1-build-environment}

まず、Yocto 6.0 wrynose を対象とする次の一覧に従って、ビルドホストの依存を導入する。この一覧の一次情報は[Yocto の system requirements](https://docs.yoctoproject.org/ref-manual/system-requirements.html)にある。

```bash
sudo apt install -y build-essential chrpath cpio debianutils diffstat file gawk \
    gcc git iputils-ping libacl1 libcrypt-dev locales python3 python3-git \
    python3-jinja2 python3-pexpect python3-pip python3-subunit socat texinfo \
    unzip wget xz-utils zstd
```

bitbake-setup の配置であれば、ビルド環境の初期化は次の1行で終わる。

```bash
. /workdir/build/init-build-env
```

この init-build-env を持つ配置のディレクトリ構造は、次のとおりである。

```
workdir/
├── build/          ← TOPDIR。conf/ と tmp/ と init-build-env
├── layers/         ← openembedded-core、meta-yocto、bitbake
├── buildtools/
└── config/         ← bitbake-setup の config-upstream.json
```

bitbake-setup を使わずに素の poky から作る場合は、次の3行になる。このうち最後の1行で、評価に必要なフラグメントを有効にする。

```bash
git clone -b wrynose git://git.yoctoproject.org/poky
source poky/oe-init-build-env build-assess
bitbake-config-build enable-fragment core/yocto/sbom-cve-check
```

測定へ使うための設定を1箇所に持つ `build-config/aaa-assessment.inc` を、`conf/local.conf` から取り込む。

```bash
cat >> conf/local.conf <<'EOF'
MACHINE = "genericx86-64"
require <checkout>/build-config/aaa-assessment.inc
EOF
```

フラグメントが有効であることは、bitbake-setup の配置では `build/conf/toolcfg.conf` に次の行があるかどうかで確認する。

```
OE_FRAGMENTS += "distro/poky-altcfg machine/genericx86-64 core/yocto/sbom-cve-check"
```

### B-2. ビルドより前に2点を確認する {#b-2-two-checks-before-the-build}

この2つのどちらかが成立していない場合は、ビルドが成功しても測定へ使えない。

まず、脆弱性データベースのリビジョンが固定されていることを確認する。

```bash
bitbake -e core-image-full-cmdline | grep -i '^SRCREV.*AUTOREV' || echo "all pinned"
```

このコマンドの最後の行に `all pinned` が出力されれば、固定できている。フラグメントは既定で `AUTOREV` へ上書きするため、固定しているのは `build-config/aaa-assessment.inc` の2行、`SBOM_CVE_CHECK_CVELIST_SRCREV` と `SBOM_CVE_CHECK_NVD_SRCREV` である。データベースの更新は、このファイルの2行を編集することとして実施する。

次に、compiled sources の出力が有効であることを確認する。

```bash
bitbake-getvar --value SPDX_INCLUDE_COMPILED_SOURCES   # 1
```

このコマンドが `1` を出力すれば、compiled sources は有効である。2つの設定が結合しているため、`SPDX_INCLUDE_SOURCES` の値で確認してはならない。その理由は[compiled sources の設定](../findings/compiled-sources.md#two-settings-coupled)が述べる。

### B-3. 2周でビルドする {#b-3-two-passes}

1周目は、まだ空の `conf/aaa-compiled-recipes.inc` を置いた状態で回す。

```bash
touch conf/aaa-compiled-recipes.inc
bitbake core-image-full-cmdline
```

1周目の出力から、compiled sources を有効にする recipe を選択する。この選択を決めるのは1周目の結果そのものであるため、どの recipe を選ぶかを推測しない。

```bash
DEPLOY=$(bitbake-getvar --value DEPLOY_DIR_IMAGE)
IMAGE=core-image-full-cmdline; MACHINE=genericx86-64
cd <checkout>
python3 -m tools.yocto.partition \
    --cve-yocto  "$DEPLOY/${IMAGE}-${MACHINE}.rootfs.sbom-cve-check.yocto.json" \
    --recipe-vex "$DEPLOY/${IMAGE}-${MACHINE}.rootfs.vex.json" \
    --image-sbom "$DEPLOY/${IMAGE}-${MACHINE}.rootfs.spdx.json" \
    --run-id pass1 --out runs/pass1/assessments.jsonl

python3 -m tools.yocto.select_recipes select \
    --assessments runs/pass1/assessments.jsonl \
    --out "$BUILDDIR/conf/aaa-compiled-recipes.inc" --limit 25
```

選択のスケールを確かめる目安として、`core-image-minimal` では、出荷された 110 component のうち 10 が選択された。

生成された一覧を置いた状態で2周目を回したうえで、その終了まで待つ。

```bash
bitbake core-image-full-cmdline
```

### B-4. `.env` を記録し、バリデータを置く {#b-4-env-and-validator}

この機械についての回答を持つ `.env` を、次のコマンドで対話的に記録する。照会されるのは、ビルドツリー、評価するイメージ、バリデータの jar の配置先である。これらは順に `AAA_BUILD_DIR`、`AAA_IMAGE`、`AAA_SPDX_TOOLS_DIR` という名前で記録される。この3つはこの機械についての回答であるため、`.env.example` の形式で記録したうえでコミットしない。

```bash
just init
```

バリデータの jar を動かすため、Java の 11 以上を導入する。

```bash
sudo apt install -y openjdk-11-jre     # Ubuntu 22.04
java -version                          # openjdk version "11.0.32" のような行
```

SPDX の検証に使うバリデータの jar を、次のコマンドで取得する。

```bash
just validator
```

このコマンドが成功したときに期待する出力は、次の2行である。

```
/home/you/.local/share/spdx-tools/tools-java-2.0.7-jar-with-dependencies.jar: OK
SPDX Tool Version: 2.0.7; Specification Version: 3.0.1; License List Version: 3.28.0
```

1行目の `OK` は sha256 の照合の結果を、2行目はその jar が実際に動くことを示す。取得先と期待するダイジェストは justfile にあるため、`.env` 側にあるのは配置先だけである。`AAA_SPDX_TOOLS_JAR` は、`just extract` が渡すため、自分で export する必要は無い。

jar を再起動で消える `/tmp` へ置くと、次回の抽出が jar を見つけられずに失敗する。

### B-5. 抽出して登録する {#b-5-extract-and-register}

この工程へ進む前に、B-3 で始めた2周目のビルドの完了まで待つ。

読み取りだけを行って何も記録しないコマンドで、解決の結果だけを先に確認する。

```bash
just resolve
```

このコマンドが解決した結果の出力の例は、次のとおりである。

```
BUILD_DIR="/workdir/build"
IMAGE="core-image-full-cmdline"
MACHINE="genericx86-64"
DEPLOY="…/build/tmp/deploy/images/genericx86-64"
DL_DIR="/data/downloads"
LAYERS="…/layers/openembedded-core/meta …/meta-yocto/meta-poky"
DB_DIR="…/build/tmp/deploy/sbom-cve-check/databases"
IMAGE_SBOM="…/core-image-full-cmdline-genericx86-64.rootfs.spdx.json"
CVE_SBOM="…/core-image-full-cmdline-genericx86-64.rootfs.sbom-cve-check.spdx.json"
RECIPES="…/build/conf/aaa-compiled-recipes.inc"
PER_RECIPE_ASSIGNMENTS="1"
```

この出力のうち、先へ進む前に確認する内容は次のとおりである。

- `BUILD_DIR` が、ワークスペースの root を渡しても `build/` へ降りていること
- `DB_DIR` が `sbom-cve-check/databases` を指していること
- `PER_RECIPE_ASSIGNMENTS` が 1 であること

`DB_DIR` の行に `sbom-cve-check-db` が出ることはないが、名前が似ているため混同しやすい。`PER_RECIPE_ASSIGNMENTS` が 0 であれば、B-3 の2周目がまだ実行されていないことを意味する。

`.env` に書いた値以外を対象とする場合は、ビルドツリーとイメージを引数で渡す。値は引用符を伴うため、1つだけ参照する場合も `cut` を使わずに `eval` する。

```bash
just resolve /path/to/workspace core-image-minimal
eval "$(./scripts/resolve-build.sh "$WS" core-image-minimal)"; echo "$DB_DIR"
```

`SBOM_CVE_CHECK_DEPLOY_DB_DIR is not defined` で停止した場合は、フラグメントが無効になっているため、`build/conf/toolcfg.conf` の `OE_FRAGMENTS` を確認する。

抽出から登録までの工程を、次のコマンドで実行する。全体で十分ほどかかる内訳は、`AUTOREV` の走査に三分、recipe 変数の取得に七分である。

```bash
just extract
```

recipe 変数は component ごとに `bitbake -e` を1回実行して取得する。SBOM へは未展開で入っているため、ビルドが消えた後ではこの取得を実行できない。

次のコマンドで抽出の結果を確認すると、実行した CLI が1行ずつ出力されるため、確認したい数値はその行を複製すれば再導出できる。

```bash
just check-extract-result             # 最後の run
```

このコマンドは、引数で run か登録済みのエントリを指定できる。`just clean` の後は run が残っていないため、登録済みのエントリを指定する。

```bash
just check-extract-result registry/builds/<build id>
```

出力は報告と判定に分かれるため、この2つを混ぜて読まない。

| 種類 | 出力の内容 |
|---|---|
| 報告 | 人が読む値である。データベースのリビジョン、component 数、compiled sources を持つ数、正規化の後のサイズ、upstream SBOM の修復の件数、エビデンスバンドルの内訳 |
| 判定 | 機械が決定できるものである。一致しなければ非ゼロで終了する |

参照機での報告は、component 数 771、compiled sources を持つ数 231（分母 771）、正規化の後のサイズ 1.8M、エビデンスバンドルは 81 manifest / 未取得 522 / recipe 変数 81 であった。これらの値はビルドごとに動くため、確認の期待値としては扱わない。

判定の側が機械的に確認する項目は、次のとおりである。

- SPDX として valid であること
- manifest がある全 component で recipe 変数を取得できていること
- 登録されていること
- `registration_digest` を再計算して一致すること

取得できていない recipe 変数は、「設定が空」を意味する値を入れずに `null` として入るため、`not_affected` の根拠にならない。ファイルへ記録された値をそのまま読み返しても検証にならないため、ダイジェストは `tools.aaa.register.digest_for` で再計算する。

`enabled.json` の `default` には、base configuration での `SPDX_INCLUDE_COMPILED_SOURCES` が入る。

同じコマンドをもう一度実行して、同じ内容の再登録が no-op になることを確認する。

```bash
just extract
# a10555c9a3c6b520 already registered with identical content
```

追跡の対象である `registry/` をコミットする一方で、`runs/` の側は追跡しないためコミットへ入らない。この push が評価のトリガになることは、経路 C の[登録がトリガである](github.md#c-1-registration-is-the-trigger)が述べる。

```bash
just registry      # 何が登録されているか
git add registry && git commit -m "register $(jq -r .build_id $RUN/extraction.json)"
```

### B-6. SPDX の検証の結果を確認する {#b-6-spdx-validation}

検証は `just extract` の内部で、正規化の直後かつ登録より前に実行されるため、ログに次の2行が出ていることを確認する。

```
SPDX Tool Version: 2.0.7; Specification Version: 3.0.1; License List Version: 3.28.0
  runs/<id>/normalized.spdx.json: valid
```

registration digest へ含まれる判定と、upstream の欠陥の修復の件数を読む。

```bash
jq -c 'del(.document.sha256, .validator.jar_sha256)' $RUN/spdx-validation.json
jq .upstream_repairs $RUN/normalized.index.json
```

`spdx-validation.json` には jar と文書の sha256 が入っている。jar が無いときは、skip として扱わずに失敗する。黙って検証しなかった run が、通った run と同じに見えてはならないためである。修復の件数の前後の値については、[3層の検証](../sbom/validation.md#upstream-repairs)が正本である。

抽出を通さずに、検証だけを次のコマンドで手で実行してもよい。

```bash
python3 -m tools.sbom.spdx_validate --document $RUN/normalized.spdx.json --out /tmp/verdict.json
```

この検証が保証する範囲の限界は、把握しておく必要がある。検証の対象は正規化した文書に限るため、image SBOM そのものは検証しない（1 GB、要素 160 万、40 GB のヒープでも 30 分で終了しない）。tools-java 2.0.7 は不正なライセンス式を valid と回答する。この検証が保証するのは「SPDX として読める」ところまでである。`normalize.py` 自身の検証を置き換えることはできない。ここで挙げた限界の詳細は、[3層の検証](../sbom/validation.md#what-the-validator-does-not-check)が述べる。

### B-7. advisory スナップショットを作成する {#b-7-advisory-snapshot}

スナップショットは日付で名前が付くため、一度作成したら内容を変更しない。

スキャナとして使う Grype の導入は、この経路の全体で一度だけである。

```bash
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \
    | sh -s -- -b "$HOME/.local/bin"
grype version                          # 0.117.0 で確認
```

次のコマンドでスナップショットを作成すると、五分ほどかかる。

```bash
just advisory-snapshot <build id>
```

データベースの場所は `resolve-build.sh` へ照会するが、`.env` へ `AAA_DATABASES` を記録しても、第2引数で渡してもよい。スナップショットに付ける日付そのものは、第3引数で渡せる。

```bash
just advisory-snapshot a10555c9a3c6b520 /path/to/databases 2026-08-31
```

作成したスナップショットの内容を、次のコマンドで確認する。

```bash
jq -c '{snapshot, synthetic, queue, sources}' \
    registry/advisory/<date>/<build-id>/snapshot.json
```

次に挙げる出力の例では、`guarantee` が出所ごとに異なることが要点である。

```
{"snapshot":"2026-08-26","synthetic":false,
 "queue":{"cves":"20556","residual":"551"},
 "sources":{"epss":{…,"guarantee":"dated_publication"},
            "kev":{…,"guarantee":"mirrored_copy"},
            "cvss":{…,"guarantee":"covered_by_advisory_pin"}}}
```

スナップショットが持つ内容の出所と、ネットワークの要否は次のとおりである。

| ファイル | 出所 | ネットワーク |
|---|---|---|
| `cves.txt`、`unpatched.json`、`advisories.json`、`cve-records/` | 登録の内容と、ビルドが固定したデータベース | 不要 |
| `epss.csv` | FIRST の日付付きファイル | 要る |
| `kev.json` | CISA KEV | 要る |
| `scan.gen1.json` | Grype | 要る（データベースの取得） |
| `patch-corpus/` | fix commit | 要る |

CVSS を nvd-fkie から取得するのは、CVE List V5 側が metrics を持たない場合が多いためである。`synthetic` は実データで false、シナリオの fixture で true になるため、false のものだけが自動の選択に入る。

### B-8. 評価を実行する {#b-8-assess}

次のコマンドで1世代を評価すると、実データでも一分ほどで完了する。

```bash
just assess <build id>
```

世代の番号、使う advisory スナップショット、前世代の overlay の3つを解決した後に `assess-run.sh` を呼び出すため、出力先は `runs/<build id>-gen<N>/` になる。

評価の評価の結果を確認するコマンドの一式は、次のとおりである。

```bash
R=runs/<build id>-gen1
jq -c '.entry_states, .upstream_status, .gate_outcomes, .proposals' $R/metrics.json
jq -r '.labels' $R/../*/crosschecked.jsonl 2>/dev/null || true   # ログの crosscheck 節に出る
ls $R/delta | wc -l                        # 1 statement 1 ファイル
sed -n '1,20p' $R/summary.md
```

## 確認

レビューの判断に使う `metrics.json` の主要な鍵は、次のとおりである。

- `entry_states` は upstream の主張の種別ごとの件数である。定義は[語彙](../reference/vocabulary.md)に
  ある
- `gate_outcomes` は完全性ゲートの結果ごとの件数である。`fail` は upstream の `not_affected` を
  拒否した件数、`incomplete` は影響ファイルの集合が無く判断できなかった件数である
- `proposals` は提案した status ごとの件数である。証拠の一式と人の承認が充足していない
  `not_affected` は提案にならない
- `release.json` は、承認の無い `not_affected` が無ければ
  `release_with_declared_open_items` になる

この手順書は、確認したときに期待する数値そのものを持たない。基準ビルドのゲートの件数は[ゲートが拒否した件数](../findings/gate.md#reference-build-outcomes)が正本である。1世代の提案とラベルの件数は[1世代の結果](../findings/generation.md)が正本である。手順書へ数値を据えると、基盤が動いたときに2箇所がずれる。

`delta` のファイル数が 1 statement に 1 ファイルであるのは、プルリクエストの diff が判断の一覧として読めるようにしてあるためである。

数値を外部へ示すときは run id と manifest digest を添付する。評価した基盤が基準ビルドでなければ、その基盤の識別子も添付する。
