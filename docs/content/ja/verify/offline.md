# 経路A オフラインで一周する

*English version: [English](../../en/verify/offline/)*

合成データで評価ループを一周させる手順である。登録から次の世代までを1分で通す。ケース
ごとに何が出るかは出力で確認する。共通の準備は[3つの経路](index.md)にある。

## 前提

[3つの経路](index.md)の共通の準備を終えていることを前提とする。`just` と Python の依存が
入っており、`just test` が通っている状態である。

ビルド機もネットワークも要らない。Yocto のビルド環境、`.env`、Java とバリデータの jar は
経路 B でしか要らない。

この経路が確立するのは、評価ループが登録から次の世代まで一周することである。合成データの
数値は測定値にならない。

## 手順

### A-1. シナリオテストを実行する {#path-a}

実ビルドの代わりに合成データを使う。合成データの中身は合成の SBOM と CVE のレコードで
ある。`scenarios/register_fixture.py` が、実ビルドと同じ手順でこれを登録する。この経路は
GitHub の workflow と同じスクリプトの列を通る。

```bash
just scenarios
```

### A-2. 後片付けする {#a-2-clean}

```bash
just clean
```

`registry/` は残る。削除する場合は `just clean --registry` と明示する。追跡している状態を
消すかどうかは人が決める。後片付けはそれを既定で実施しない。

## 確認

出力で確認するのは6点である。

| 確認する内容 | 出力 |
|---|---|
| 世代1と世代2で manifest digest が異なる | summary の `-gen1` と `-gen2` の digest が異なる |
| 訂正が入力を変更し、見えていなかった CVE が浮上する | `delta gen1 -> gen2` に `CVE-2026-11008__libyaml.json` がある |
| 承認済みの判定が黙って反転していない | `regression … "verdict": "clean"` |
| 証拠が不足するものを `not_affected` としない | `CVE-2026-11007 / libpam: … gate failed → under_investigation` |
| 散文のコメントを処理せず拒否する | `refused, as designed` |
| 承認の無い `not_affected` があるとリリースの可否が成立しない | `generation 2: not_releasable` |

前の4点は、評価ループが一周したことを示す。最後の2点は、証拠と承認が足りないときに何を
拒否するかを示す。設計の要点はこの2点にある。

測定値は[基盤と分母](../findings/index.md)から引く。数値を外部へ示すときは run id と
manifest digest を添える。

実ビルドを登録する手順は[実ビルドを評価する](build.md)にある。承認をプルリクエストで
確認する手順は[GitHub で承認する](github.md)にある。
