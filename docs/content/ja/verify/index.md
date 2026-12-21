# 3つの経路

*English version: [English](../../en/verify/)*

このリポジトリの主張を手で確認する経路は、オフラインで一周する経路 A、実ビルドを評価する経路 B、GitHub で承認する経路 C である。このページは、それぞれの経路が何を確立してどこで止まるかを示したうえで、どの経路にも共通する準備を述べる。各経路の手順そのものは、経路ごとのページにある。

## 前提

| 経路 | 用意するもの | 所要 | 確立できること |
|---|---|---|---|
| A: [オフラインで一周する](offline.md) | 無し | 1分 | 評価ループが登録から次の世代まで一周すること。合成した fixture でケースごとに確かめる |
| B: [実ビルドを評価する](build.md) | Yocto のビルド機、Grype | 数時間 | 実ビルドを登録し、評価まで通せること（設定から overlay まで） |
| C: [GitHub で承認する](github.md) | push 先のリポジトリ | 10分 | 承認がプルリクエストで発生すること |

初めてこのリポジトリを確認する場合は、経路 A から始める。ビルド機がある場合は、先に経路 B の B-1 から B-3 へ着手したうえで、ビルドの実行中に経路 A を確認する。

Yocto のビルド環境、`.env`、Java とバリデータの jar が要るのは経路 B だけであるため、経路 A は `.env` が無くても動く。これらを用意するのは、経路 B の B-1 と B-4 である。

設定する項目は[リポジトリ設定](repository.md)、設計の理由は `AGENTS.md`、各ファイルの役割は[tools と skills](../reference/files.md)にある。測定値とその分母については、[基盤と分母](../findings/index.md)が正本である。

数値を外部へ示すときは、どの経路の出力であっても run id と manifest digest を添える。

## 手順

### ツールを導入する {#tools}

```bash
sudo apt install -y python3-pip jq git                       # Ubuntu 22.04
curl --proto '=https' --tlsv1.2 -sSf https://just.systems/install.sh \
    | sudo bash -s -- --to /usr/local/bin                    # just
just --version                                               # 1.42 で確認
```

最後の1行が `just` のバージョンを表示すれば、導入できたことになる。この手順は 1.42 で確認しているが、Ubuntu 24.04 以降であれば `apt install just` でも導入できる。

### Python の依存を導入する {#python}

```bash
cd <checkout>
python3 -V                             # 3.10 以上。CI は 3.12
pip install -r requirements.txt        # ijson, PyYAML, pytest
```

この手順が導入する依存は ijson、PyYAML、pytest であり、動かすために必要な Python は 3.10 以上である。CI がテストを実行しているバージョンは 3.12 である。

### テストを通す {#test}

```bash
just test   # 全件が pass すること（件数は追加と統合で変動する）
```

件数は追加と統合で変動するため、全件が pass したかどうかの判定には結果だけを使う。1件でも失敗した場合は、原因を直すまで先へ進まない。

テストが1件ずつ固定しているのは不変条件であるため、失敗が示すのは設計のずれである。これをヘルパの破損と読んで先へ進むと、ずれた設計がそのまま残る。

### コマンドを確認する {#commands}

```bash
just               # 一覧と各コマンドの説明
```

使えるコマンドの一覧と、各コマンドが何のためのものかを確認する。この説明はレシピのコメントそのものであるため、一覧と実体が離れることがない。

## 経路ごとの手順

- 経路 A は[オフラインで一周する](offline.md)にある
- 経路 B は[実ビルドを評価する](build.md)にある
- 経路 C は[GitHub で承認する](github.md)にある
