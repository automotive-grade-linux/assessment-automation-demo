# レビューのアプリケーション

*English version: [English](../../en/reference/webapp/)*

`webapp/` は、レビュアが判定を読んで承認するアプリケーションである。これは GitHub のプルリクエストで承認する経路の代替であるため、1つの世代について両方を使うことはない。このページは、このアプリケーションが何を見せ、何を書き、どのファイルがどの仕事を持つかを述べる。

## 2つの経路を同時に使わない {#one-or-the-other}

1つの世代のレビューは、GitHub Actions を通るか、このアプリケーションを通るかのどちらかである。両方が同じ世代の承認を記録すれば、1つの人間の行為に対して回答が2つ生成される。

承認のボタンを提示する前に、registry の `vex/index.jsonl` を読む。既に誰かが承認していれば、誰がいつ承認したかを表示したうえで、ボタンそのものを提示しない。

`scripts/register-vex.sh` は、内容の異なる二度目の承認を、どちらの経路から来たものであっても拒否する。この排他を強制しているのは成果物そのものであるため、それを装う設定のフラグはこのアプリケーションに存在しない。

## 標準ライブラリだけの構成 {#stdlib-only}

使うのは `http.server`、サーバー側で組み立てた HTML、そして表の絞り込みと並べ替えのための素の JavaScript 20 行である。ビルド機にネットワークが存在しないため、CDN へのリンクはどのページにも置かない。

既定の bind が loopback であることは、このアプリケーションの要点である。registry を読んで承認を記録するため、`0.0.0.0` を指定すると、読み取りと書き込みの両方が外部へ公開される。

## 形式とバージョンを入れた名前 {#naming}

どの機能にも、扱う形式とそのバージョンを名前へ入れる。これは `tools.spdx.org` と同じ付け方であるため、動詞の次に、どの形式のどのバージョンへ作用するかを書く。

ナビゲーションの項目は `Browse SPDX 3.0.1`、`Validate SPDX 3.0.1`、`Browse OpenVEX v0.2.0`、`Conformance Check OpenVEX v0.2.0`、`Compare SPDX 3.0.1` である。

バージョンの文字列は、SPDX であれば `CreationInfo` 要素の `specVersion` から、OpenVEX であれば `@context` の末尾から、文書自身を読んで取得する。アプリケーションの側へ定数として書けば、それは文書についての2つ目の主張になるため、2つが食い違った場合に、どちらが正しいかを決めるものが存在しない。

Validate と Conformance Check を別の項目としているのは、`tools.spdx.org` が同じ構成を取っていることと、どちらも別の問いへ答えていることによる。`Validate SPDX 3.0.1` が示すのは、本リポジトリが書いていない実装である spdx/tools-java から返る判定である。`Conformance Check OpenVEX v0.2.0` が持つのは、互いに別物である3つの主張である。当方のものは適合性、`vexctl` のものはパーサが文書を読めたということ、consumer のものは、評価した時点でそれが何に対して動けるかである。

この2つは、節の中へ入れずにページとして分けている。読む人が細部より先にこの区別へ到達するためである。

## 日本語と英語、そして訳さないもの {#i18n}

言語の切り替えは `?lang=ja` で指定し、選択した言語はクッキーへ残る。クエリを全リンクへ付与する方式は、`href` をすべて書き換えることになってどれか1つを書き損じるため、採らなかった。

訳すのはアプリケーション自身が書いた文に限り、成果物から読んだ値は、どちらの言語でも成果物の言葉のまま出力する。これに該当するのは、`guarantee_note`、ゲートの条件の `detail`、`tools/aaa/overlay.py` が statement を除去するときの文、そしてプログラムの出力である。レビュアが承認するのは成果物そのものであるため、日本語のページはフッターでそのことを述べる。

語彙はその場で訳さない。`not_affected` や `vulnerableCodeNotInExecutePath` は文書の内部の値であるため、綴りのまま出力したうえで `?` を付ける。

`?` を押して開く説明は HTML 自身の `popover` であるため、この部分にも JavaScript を使わない。用語の意味がこのリポジトリのファイルで決まっている場合は、説明を言い直さずにそのファイル名を挙げる。5つの justification の要件は `policy/evidence-requirements.yaml` から、camelCase と snake_case の対応は `tools/aaa/overlay_vex.py` の `JUSTIFICATIONS` から読む。どちらかをここで言い換えれば、policy が変わったときに黙って古くなる。

値の定義は[語彙](vocabulary.md)が正本である。

## ファイルの一覧 {#modules}

| ファイル | 内容 |
|---|---|
| `webapp/README.md` | 何であるか、何をしないか、経路の一覧、できないことの正直な列挙 |
| `webapp/__init__.py` | パッケージの入口。ロジックを持たない |
| `webapp/server.py` | 経路が入り、バイト列が出る。`--bind` の既定は `127.0.0.1`。ページがリンクする成果物は URL から導出せず、名前で許可する。URL に由来する run id はパターンでテストし、解決したディレクトリが読むべき場所の内側にあることもテストする |
| `webapp/data.py` | registry と run を読み、どのレコードが人を要求するかを述べる。自身の規則を持たない。`not_affected` が成立し得るかは `tools/aaa/overlay.py` の `build`、承認が何を覆うかは `tools/aaa/record_approval.py` の `approved_keys` が決める。導出しているのはキューだけである。キャッシュは2段階である。44 MB の `scored.jsonl` はそのファイルの版だけで切り、run のそれ以外は各項目の名前と更新時刻と大きさで切る。この filesystem は `st_mtime_ns` をミリ秒の単位で報告するため大きさも確認する。鍵は run id ではなく解決したパスである |
| `webapp/render.py` | サーバー側で組み立てる HTML。スタイルシートとスクリプトは同じファイルの内部へ置く。どのページも末尾へ run id と manifest のダイジェストを書く。成果物の文言は言い換えず引用する。OpenVEX の3つのテストは3つの見出しへ分け、それぞれの保証とともに出力する |
| `webapp/i18n.py` | 日本語と英語。表の鍵は英語の原文そのものである。作成した識別子ではない。`render.py` を読む人が `queue.lede.2` ではなく画面へ出る文を参照でき、訳が無い項目は構造として英語へ落ちる。代わりに失うのは沈黙である。英語を修正すると訳が孤児になり、ページには何も現れない。`tests/test_webapp.py` がそこを塞ぐ。言語は `ContextVar` へ置く。サーバは `ThreadingHTTPServer` のため、モジュールの変数では2つの要求が互いの設定を読む |
| `webapp/glossary.py` | 用語の説明を、用語がある場所で出力する。`?` は HTML の `popover` を開く。ボタンの複数から1つの popover を指定できるため、表の6行へ出る用語でも要素は1つで済む。ファイルが決めていることは言い直さない。使用した用語は `ContextVar` へ記録し、`page()` がその分だけ popover を出力する。スレッドは再利用されるため、モジュールの変数では前のページの用語が漏れる |
| `webapp/compare.py` | 比較する価値のある2文書の組へ名前を付け、比較そのものは `tools/sbom/compare.py` へ委譲する。比較をここで実装しない。ここが追加するのは、レビュアが知りたい組がどれであるかという点だけである。文書とその登録済みの複製、index とその登録済みの複製、この世代の overlay と別の世代の overlay の3組である。compare の3つの終了状態は3つの回答として読み、1つへ畳まない |
| `webapp/approve.py` | 書き込みの経路。`review-merge.yml` が実行するのと同じ順序でプログラム3本を呼ぶ。`tools/aaa/record_approval.py`、`tools/aaa/regress.py` の record、`scripts/register-vex.sh` である。いずれかが実行される前に4つの拒否がある。承認者が存在しない、その世代が承認を受けている、証拠が不足する statement がある、ページが delta を反映していない。何も書き換えない。承認が作るのはファイルである |
| `webapp/correct.py` | もう一方の書き込みの経路。レビュアの不同意を、その判定を生成した成果物へ振り分ける。`improve:` コメントが `skill-update.yml` を通って到達するのと同じプログラムを呼ぶ。`scripts/classify-improvement.sh`、対象ごとのスクリプト、`scripts/skill-regression.sh` である。`scripts/open-skill-pr.sh` は意図して除外している。プルリクエストは GitHub の経路が訂正そのものをレビューする手段である。このアプリケーションでは `git diff` がそれに該当する。実行される前に3つの拒否がある。レビュアが存在しない、policy が挙げていない対象、振り分ける内容が存在しない。終了状態 2 は失敗ではなく結果である |
| `webapp/finding.py` | トリアージそのもの。レビュアが調査して確認したことを `tools/aaa/record_finding.py` を通して記録する。policy が許容する justification と evidence id の組だけを出力する。`decidable_by: human` の主張と、その内部の `satisfied_by: human_statement` の id である。プログラムが拒否するコントロールは描画しない。その陳述がどのビルドと registration digest に対して行われたかを充足する。状態は動かさない。manifest が `corpus/findings/` を固定するため、次の世代がそれを入力として提案を再導出する |
