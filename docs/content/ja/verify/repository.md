# リポジトリ設定

*English version: [English](../../en/verify/repository/)*

ワークフローが読む変数と secret、変数の外側にある設定、そしてそれぞれが未設定であるときの動作である。経路 C の手順は[GitHub で承認する](github.md)にある。

## `.env` との分担 {#scope}

`.env` が持つのは、1台の機械についての回答である。ビルドツリーの場所、どのイメージを評価するか、バリデータの jar の配置先がそれにあたる。

このページが回答するのはもう半分である。ワークフローが有用な何かを実施する前に、GitHub のリポジトリへ何が要るかを述べたものであるため、ここに記載したものは push そのものには要求されない。

下の表の変数はすべて、存在しないときの動作が決まっているため、黙って既定値へ落ちるものは無い。この表は、何を設定しないでおくかという選択が、それによって何を選んでいることになるのかを把握するために使う。

設定には、変数であれば `gh variable set NAME --body value`、secret であれば `gh secret set NAME` を使う。どちらも Settings → Secrets and variables → Actions の下にある。

## 変数 {#variables}

| 名前 | 読む側 | 未設定の場合 |
|---|---|---|
| `CI_RUNNER` | すべてのジョブの `runs-on` | 組織が IP の許可リストを有効にしている場合、GitHub がホストする runner は `actions/checkout` が 403 で失敗する。その場合は許可されたネットワークの内部の self-hosted runner のラベルを設定する。ワークフローは `runs-on: ${{ vars.CI_RUNNER || 'ubuntu-latest' }}` と書いており、変数を置いていない場合は GitHub がホストする runner を使う。誰も提供していないラベルはエラーを出さず永遠にキューへ沈むため、設定する値は必ず存在する runner のラベルとする |
| `AAA_MODEL_L2` | `assess.yml`。手続き的な Skill 用である | Anthropic のトランスポートでは `claude-haiku-4-5` へ落ちる。Bedrock では**意図して失敗する**。モデルの id と推論プロファイルの id はリージョンとアカウントで変化し、id は凍結された入力であるため、捏造したものはログを壊す |
| `AAA_MODEL_L3` | `assess.yml`。推論 Skill 用である | runner 自身の既定値になる（Anthropic API では `claude-opus-5`）。Bedrock では推論プロファイルだけのモデルが大半であるため、id は `us.anthropic.claude-opus-5` のような形になる |
| `AAA_BEDROCK_ROLE_ARN` | `assess.yml`。OIDC で role を assume するためである | bearer token も無ければ Bedrock を使わない。ワークフローは stub の runner へ落ちる |
| `AAA_BEDROCK_REGION` | `assess.yml`。`AWS_REGION` として読む | role の経路では runner が拒否する。Bedrock はリージョナルであり、リージョンがどのモデルの id が存在するかを決める |

Bedrock での id は、`us.anthropic.claude-haiku-4-5-20251001-v1:0` や `global.anthropic.claude-opus-5` のような文字列になる。

`AAA_BEDROCK_ROLE_ARN` の経路では、GitHub 側の設定に加えて、OIDC の信頼関係を AWS の側で作成する必要がある。ワークフローは `id-token: write` を宣言して role を assume するが、その role がこのリポジトリの OIDC の主体を信用していなければ assume は失敗する。

self-hosted runner を使う場合は、その機械に GitHub CLI（`gh`）を導入する。評価と訂正のワークフローが `gh pr create` と `gh pr comment` と `gh workflow run` を呼ぶためである。GitHub がホストする runner に既に入っているものが、self-hosted runner には入っていない。

バリデータの jar のための変数は、抽出のワークフローを置いていないため存在しない。検証は抽出の時点でビルド機で実行されるのに対し、評価は登録が搬送する判定を読むため、CI でバリデータを再実行することはない。

## Secret {#secrets}

| 名前 | 読む側 | 未設定の場合 |
|---|---|---|
| `ANTHROPIC_API_KEY` | `assess.yml`。Skill を実行する step へスコープされる | role か bearer token があれば Bedrock、無ければ stub の runner である。**失敗ではない**。ループは secret が 0 件で端から端まで実行され、自身の出力を synthetic として記録する |
| `AWS_BEARER_TOKEN_BEDROCK` | `assess.yml`。Bedrock のもう1つの資格情報である | `AAA_BEDROCK_ROLE_ARN` があれば OIDC で role を assume する。無ければ stub である |
| `GITHUB_TOKEN` | すべてのワークフロー | Actions が提供する。何も設定しない。これによる push は別のワークフローを起動しないため、シナリオのワークフローは push へ依存せず、評価を明示的に dispatch する |

トランスポートは、API キー、次に Bedrock（bearer token、無ければ role）、次に stub の順で選ばれる。この選択を manifest へ記録するのは、推論について可能なのが再演にとどまるためである。同じ出力を計算から再導出することはできないため、その再演へ意味を与えるのはモデルの識別子だけである。

## 変数の外側にある設定 {#not-variables}

### GitHub Pages

Settings → Pages → Build and deployment で **Deploy from a branch** を選んだうえで、ブランチは **gh-pages**、フォルダーは **/ (root)** とする。

ビルドしたサイトをそのブランチへ push するのは `pages.yml` であるため、ブランチそのものは最初の実行が作る。Enterprise Server には artifact v2 の API が無いため、それを要求するデプロイ用の action は使わない。サイトを相対のリンクでビルドしているため、ワークフローはデプロイ先のアドレスの設定も要求しない。

### Actions の権限

Settings → Actions → General → Workflow permissions は読み書きを許可しなければならない。評価が、run のレビューの対象をブランチへコミットしてプルリクエストを開くためである。

各ワークフローは、それが要求する狭い側の集合を宣言する（`contents: write`、`pull-requests: write`、OIDC 用の `id-token: write`）。リポジトリの設定が定めるのは上限であるため、権限そのものはそこからは与えられない。

### ビルド機

抽出は Yocto のビルドツリー、`bitbake`、`DL_DIR`、CVE データベースを要求するため、このリポジトリにはワークフローとして置かず、それらがある場所で実行する。手順は[実ビルドを評価する](build.md#b-5-extract-and-register)にある。

抽出をワークフローとして置く場合は、`[self-hosted, yocto]` のようなラベルの self-hosted runner でのみ有効にする。この構成では、ラベルがアクセス制御のすべてにあたる。

### 任意

レビュアが評価のプルリクエストを絞り込む場合は、`aaa-assessment` という名前のラベルを使う。ワークフローはこのラベルを何も読まないため、ワークフロー側では適用しない。ラベルは使う前に存在しなければならず、適用に失敗すると破綻した実行として見える。

## 公開リポジトリの場合 {#public-repository}

ワークフローのうち3つは、外部の人が作れるものへ反応する。その発火の条件は、YAML の細部にとどまらず、設定の一部として扱う。

**runner の変数は、GitHub がホストする runner のラベルとする。** `pull_request` で実行される `tests.yml` では、fork からのプルリクエストが、その fork のコードを、この変数が指す runner のプール上で実行する。公開リポジトリで安全に使えるのは GitHub がホストする runner に限るため、組織のプールを使うのであれば、fork の場合をどう扱うかを決めたうえでの例外とする。

**訂正をパスで指定できるのは、元から push できる人だけである。** `skill-update.yml` は `issue_comment` で発火して `contents: write` を持つため、本文が `improve:` で始まるだけでは足りない。条件としているのは、コメントの投稿者の `author_association` が `OWNER`、`MEMBER`、`COLLABORATOR` のいずれかであることである。それ以外の人のコメントでは、ジョブそのものが実行されない。失敗したジョブとしても記録されないため、実行の一覧には何も現れない。

**承認を記録するのは、このリポジトリのブランチからのみである。** `review-merge.yml` は、プルリクエストがマージ済みであることと、head のブランチがこのリポジトリのものであることを要求する。fork も `aaa/assess/` で始まる名前のブランチを作れるため、イベントはそれでも発火する。

**モデルの資格情報は、fork からは到達できない範囲にある。** それを読む `assess.yml` が発火するのは、既定のブランチへの push か手動の dispatch である。fork のプルリクエストでは、そのどちらも起動できない。

**Pages は測定値を公開する。** Pages を有効にすると、`docs/` にある数値、run id、manifest digest がそのまま公開される。このリポジトリではそれが意図であるが、顧客のビルドが registry へ入っているリポジトリであれば、公開してよいかを先に決めておく対象になる。

## 設定の代わりにリポジトリへ置くもの {#in-the-repository}

| パス | 理由 |
|---|---|
| `registry/builds/<id>/` と `registry/builds/index.jsonl` | 登録がトリガであるためである。評価はカタログから非合成のビルドのうち末尾のエントリを解決し、digest でエントリを読む |
| `registry/advisory/<date>/<build-id>/` | 評価は**そのビルドのために導出された**スナップショットが無ければ中断するためである。スナップショットは、そのビルドのスキャナの出力と導出された CVE の集合を持つ。ビルド機で `just advisory-snapshot <build-id>` としてビルドし、コミットする |
| `corpus/decisions.jsonl` | 事前には要らない。`tools/aaa/regress.py` が最初の承認の時点でファイルとディレクトリを作る |

## 動かす前の確認 {#preflight}

```bash
gh variable list                       # 何が設定されているか
gh secret list                         # 名前のみ。値は読めない
gh workflow list                       # 有効なワークフローの全体
gh run list --limit 5                  # 最後の push が実際に実行させたもの
```

初回の push が実行させるのは `tests.yml` である。`docs/**` が変化していれば `pages.yml` も実行される。評価は登録が既定のブランチへ到達した時点で実行される。これら以外のワークフローは、自動では起動しない構成である。
