# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Japanese and English for the review pages, keyed on the English source string.

The table below is keyed on the English text as it appears in the source rather than
on an invented identifier. Two reasons, and the second is the one that matters. A
reader of `render.py` sees the sentence the page shows instead of `queue.lede.2`, and
a missing translation falls back to English by construction, so a half-translated
table renders a readable page rather than a blank one.

What that trades away is silence: editing the English orphans its translation, and
nothing about the page would say so. `tests/test_webapp.py` closes that by asserting
that every key here still occurs as a literal somewhere under `webapp/`, and that
every literal over a length threshold is either wrapped in `t()` or listed as
deliberately untranslated. A stale table fails a test rather than shipping.

## What is never translated

Text quoted out of an artefact stays in the artefact's own words. `tools/` writes
English into the registry, so a page showing `guarantee_note`, a gate condition's
`detail`, the sentence `tools/aaa/overlay.py` gives for dropping a statement, or a
program's stdout shows exactly those bytes in either language. A reviewer approves
what the artefact says; a page that paraphrased it into Japanese would be asking for
approval of the paraphrase. The Japanese footer says so, so a reader meets the
distinction rather than deducing it from a page that is half in each language.

Which is also why the vocabulary is not translated in place. `not_affected` and
`vulnerableCodeNotInExecutePath` are values in a document, so they appear verbatim
and carry a `?` that explains them (`webapp/glossary.py`).

## Where the language comes from

A cookie, set when a request carries `?lang=`. The alternative was a query parameter
on every link, which would have meant editing every `href` on every page and getting
one wrong. A `ContextVar` rather than a module global because the server is a
`ThreadingHTTPServer`: each thread gets its own context, so two requests in different
languages cannot read each other's setting.
"""

from __future__ import annotations

import contextvars
import urllib.parse

LANGUAGES = ("en", "ja")
DEFAULT = "en"
COOKIE = "aaa_lang"

# The current request's language. Per-thread by construction, which a module-level
# string would not be.
LANG: contextvars.ContextVar[str] = contextvars.ContextVar("lang", default=DEFAULT)

# The request's own path and query, so the switch can offer this page in the other
# language rather than sending a reader back to the index to find their place again.
PATH: contextvars.ContextVar[str] = contextvars.ContextVar("path", default="/")


def language() -> str:
    return LANG.get()


def other_language() -> str:
    return "en" if language() == "ja" else "ja"


def wanted(query: dict[str, list[str]], cookie_header: str | None) -> str:
    """The language for this request: the query first, then the cookie, then English.

    The query wins so that a link with `?lang=ja` is shareable and lands in Japanese
    even for a reader whose cookie says otherwise.
    """
    asked = (query.get("lang") or [""])[0]
    if asked in LANGUAGES:
        return asked
    for part in (cookie_header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE and value in LANGUAGES:
            return value
    return DEFAULT


def switch_href() -> str:
    """This same page, in the other language."""
    parsed = urllib.parse.urlparse(PATH.get())
    query = urllib.parse.parse_qs(parsed.query)
    query["lang"] = [other_language()]
    return parsed.path + "?" + urllib.parse.urlencode(query, doseq=True)


def t(text: str) -> str:
    """The current language's wording, or the English if there is none.

    Falling back rather than raising is deliberate: a page with one untranslated
    sentence is usable and a page that refused to render is not.
    """
    if language() == "en":
        return text
    return JA.get(text, text)


LANGUAGE_NAMES = {"en": "English", "ja": "日本語"}

# Text quoted out of an artefact is not translated, and a reader should be told that
# once rather than inferring it from a page in two languages. Shown in the footer.
QUOTED_NOTE_JA = (
    "成果物から引用した文（判定の理由、保証の説明、プログラムの出力）は原文の"
    "ままです。レビュアーが承認するのは成果物であって、その訳文ではありません。"
)

JA: dict[str, str] = {
    # L3 の提案について、人が確かめることを出す節。
    "What has to be checked, and by whom": "誰が何を確かめるか",
    "refused by evidence": "証拠が否定した",
    "the code is reached, so this justification does not apply":
        "コードに到達するので、この justification は当たらない",
    "only a person can settle": "人にしか決められないもの",
    "confirmed without a citation that re-runs": "再実行できる引用の無い確認",
    "counted toward nothing": "何にも数えない",
    "decision needed from": "決めるのは",
    "evidence, recounted": "再集計した証拠",
    "the model declined": "モデルは該当なしと答えた",
    "no justification in the vocabulary fits this record":
        "このレコードに当たる justification が語彙に無い",
    "what is missing": "足りないもの",
    # ---------------------------------------------------------------- the frame
    "aaa review": "aaa レビュー",
    "Registered builds": "登録済みビルド",
    "Browse {label}": "{label} を見る",
    "Validate {label}": "{label} を検証",
    "Conformance Check {label}": "{label} の適合性検査",
    "Compare {label} &middot; overlay": "{label} と overlay を比較",
    "Triage queue": "トリアージキュー",
    "Per package": "パッケージ単位",
    "Glossary": "用語集",
    "run <code>{run}</code> &middot; manifest <code>{digest}</code>":
        "run <code>{run}</code>、manifest <code>{digest}</code>",
    "no run selected; every figure below carries the run it came from":
        "run を選んでいません。以下の数値はどれも、出どころの run を併記します",
    "Figures on this page are from this run. Quote one outside the repository with the "
    "run id and the manifest digest above, and write down the denominator of any "
    "ratio. Nothing on these pages decides a status.":
        "この画面の数値はこの run のものです。外に出すときは上の run id と manifest "
        "ダイジェストを添えてください。割合なら分母も文章で書きます。この画面で status は決まりません。",
    "not recorded": "記録なし",
    "yes": "はい",
    "no": "いいえ",
    "no proposal": "提案なし",
    "filter rows": "行を絞り込む",
    "{n} rows": "{n} 行",
    "{shown} of {total} rows shown": "{total} 行のうち {shown} 行を表示",
    "(silent)": "（出力なし）",
    "back to the registered builds": "登録済みビルドに戻る",
    "no route for {path}": "{path} に対応する画面はありません",
    "{name} is not one of the artefacts this route serves":
        "{name} は、この経路が配信する成果物ではありません",
    "{run} has no {name}": "{run} に {name} はありません",
    # ------------------------------------------------------------------- index
    "What is registered, and per build the generations of assessment that ran against "
    "it. Registration is the freeze: everything downstream reads the entry rather than "
    "a build directory. An approval arrives generations later and carries its own "
    "digest chain.":
        "何が登録されているか、そしてビルドごとに、それに対して走った評価の世代です。登録が凍結点で、以降の工程はビルドディレクトリではなく登録された項目を読みます。承認は何世代か後に来て、独自のダイジェスト連鎖を持ちます。",
    "build": "ビルド",
    "image": "イメージ",
    "machine": "マシン",
    "run": "run",
    "generation": "世代",
    "approval": "承認",
    "manifest digest": "manifest ダイジェスト",
    "no run on disk": "run がディスク上にありません",
    "approved by {who}": "{who} が承認",
    "awaiting a person": "人の判断を待っています",
    "registered at": "登録時刻",
    "extracted at": "抽出時刻",
    "registration digest": "registration ダイジェスト",
    "content digest": "content ダイジェスト",
    "components": "コンポーネント",
    "database revisions": "脆弱性データベースのリビジョン",
    "minimum element gaps": "minimum elements の欠落",
    "Runs with no registered build": "登録済みビルドのない run",
    "A run whose build is not in the registry cannot be assessed reproducibly. Nothing "
    "downstream reads it.":
        "ビルドがレジストリにない run は、再現可能な形で評価できません。"
        "以降の工程はこれを読みません。",
    # -------------------------------------------------------------------- sbom
    "The normalised component-scope view. The distributable document is linked rather "
    "than printed here; it runs to about a megabyte.":
        "正規化したコンポーネントスコープの一覧です。配布用の文書はここには展開せず、リンクします。約 1 MB あります。",
    "format": "形式",
    "namespace": "名前空間",
    "document": "文書",
    "index schema": "索引のスキーマ",
    "selection criterion": "選択基準",
    "source artefact": "元の成果物",
    "index digest": "索引のダイジェスト",
    "generation context": "生成時の文脈",
    "upstream repairs": "upstream の記述に対する修復",
    "normalized.spdx.json</a>, a reduced subset with element ids reused verbatim":
        "normalized.spdx.json</a>。要素 id をそのまま引き継いだ縮小部分集合です",
    "components in the index": "索引中のコンポーネント",
    "shipped (install purpose)": "イメージに入った（install purpose）",
    "build-only": "ビルド時のみ",
    "fetched source archives": "取得したソースアーカイブ",
    "identifiers that reach a database": "データベースに届く識別子",
    "Coverage against the CISA 2026 Minimum Elements":
        "CISA 2026 Minimum Elements に対する充足",
    "Present is not usable: an identifier that reaches no advisory database satisfies "
    "the element and answers nothing. The usable column counts the ones that can be "
    "looked up.":
        "存在することと使えることは別です。どの脆弱性データベースにも届かない識別子は、要素としては満たしていて何も答えません。「使える」の列は、照会できるものだけを数えます。",
    "element": "要素",
    "present": "存在",
    "of": "母数",
    "usable": "使える",
    "value": "値",
    "what the count means": "その数の意味",
    "Declared known unknowns": "宣言済みの known unknown",
    "A known unknown is itself one of the minimum elements. None of these is "
    "filled in by inference.":
        "known unknown 自体が minimum elements の一つです。"
        "ここにあるものを推論で埋めることはしません。",
    "withheld": "非開示",
    "declaration": "宣言",
    "Components": "コンポーネント一覧",
    "Showing {what} ({shown} of {total}). ":
        "{what} を表示（{total} 件のうち {shown} 件）。",
    "component": "コンポーネント",
    "version": "バージョン",
    "purposes": "purpose",
    "purl": "purl",
    "cpe": "CPE",
    "candidates": "候補",
    "identifier reach": "識別子の到達",
    "licence": "ライセンス",
    "hash": "ハッシュ",
    "producer hint": "生成元の手がかり",
    "reaches a database": "データベースに届く",
    "no identifier a database answers to": "データベースが答える識別子がない",
    "all": "すべて",
    # --------------------------------------------------------------------- vex
    "Our statements, restated as OpenVEX. The primary VEX the build produced is "
    "unmodified, and it is the authority for anything not restated here.":
        "私たちの statement を OpenVEX で言い直したものです。ビルドが生成した一次 VEX "
        "は書き換えていません。ここで言い直していないものは、一次 VEX が正です。",
    "document id": "文書 id",
    "document version": "文書のバージョン",
    "author": "作成者",
    "timestamp": "時刻",
    "tooling": "使用ツール",
    "bytes": "バイト列",
    "overlay digest": "overlay ダイジェスト",
    "Conformance, whether a reference parser loaded the document, and what a consumer "
    "could act on are three separate questions. They have their own page: ":
        "仕様への適合、参照実装のパーサが読み込めたか、利用側が何に作用できるか。この三つは別の問いで、専用の画面があります。",
    "Statements": "statement 一覧",
    "vulnerability": "脆弱性",
    "status": "status",
    "justification": "justification",
    "products": "product",
    "status notes": "status notes",
    "action statement": "action statement",
    "nothing": "なし",
    # ------------------------------------------------------------- conformance
    "Three checks over one {label} document, and each makes a different claim. Reading "
    "any of them as \"valid\" overstates it.":
        "一つの {label} 文書に対する三つの検査で、主張の内容はそれぞれ違います。どれかを「valid」と読み替えると、実際より強い主張になります。",
    "Three checks, three different claims": "三つの検査、三つの別の主張",
    "Ours: conformance": "私たちの検査：仕様への適合",
    "conformant": "適合",
    "problems": "問題点",
    "Complete and uncorroborated: our reading of the specification, checked by us.":
        "網羅的ですが、裏づけはありません。私たちによる仕様の読みを、"
        "私たち自身が検査したものです。",
    "openvex/vexctl: that a consumer could load it":
        "openvex/vexctl：利用側が読み込めること",
    "tool": "ツール",
    "invocation": "呼び出し",
    "exit status": "終了ステータス",
    "what it establishes": "それで言えること",
    "binary": "バイナリ",
    "A consumer: what it could act on": "利用側：実際に何に作用できるか",
    "guarantee": "保証の強さ",
    "what that means": "その意味",
    "scan matches": "スキャンの一致件数",
    "filtered": "除外された件数",
    "statements that could filter": "除外に使える statement 数",
    "matches a consumer could filter": "利用側が除外できる一致件数",
    "why that number": "その数になる理由",
    "matches a consumer could augment": "利用側が補足できる一致件数",
    "prediction holds": "予測が成り立っているか",
    # -------------------------------------------------------- spdx validation
    "This run has no <code>spdx-validation.json</code>. The jar is a pinned input and "
    "a missing verdict is a failure rather than a skip, so a run without one has not "
    "reached registration.":
        "この run に <code>spdx-validation.json</code> はありません。jar "
        "は固定した入力で、判定が無いことはスキップではなく失敗です。これが無い run は、まだ登録に達していません。",
    "spdx/tools-java's verdict on the reduced document, taken before registration so "
    "an invalid document cannot become a registered one. The answer is an SPDX "
    "implementation's, not ours.":
        "縮小した文書に対する spdx/tools-java の判定です。登録の前に取るので、妥当でない文書が登録済みになることはありません。答えているのは "
        "SPDX の実装で、私たちではありません。",
    "valid": "妥当",
    "not valid": "妥当でない",
    "</b> against {label}, by an implementation this repository did not write.":
        "</b>（{label} に対して）。このリポジトリが書いたのではない実装による判定です。",
    "version, as the document states it": "文書自身が述べているバージョン",
    "tool version": "ツールのバージョン",
    "jar": "jar",
    "The jar is pinned by digest, so \"the same validator\" is still checkable a year "
    "from now. Our own checks - references resolve, every Element carries a "
    "creationInfo, no id was minted - run inside <code>tools/sbom/normalize.py</code> "
    "and are a separate claim.":
        "jar はダイジェストで固定してあります。一年後でも「同じ検証器」だと確かめられます。参照が解決すること、すべての Element が "
        "creationInfo を持つこと、id を新規に作っていないこと。これら私たち自身の検査は "
        "<code>tools/sbom/normalize.py</code> の中で走り、この判定とは別の主張です。",
    # ----------------------------------------------------------------- compare
    "Two documents, compared by <code>tools/sbom/compare.py</code>, which sets the "
    "wall-clock fields aside and prints which ones it set aside. The comparison is per "
    "element id, so a different ordering of the same elements is not a difference.":
        "二つの文書を <code>tools/sbom/compare.py</code> "
        "で比較します。時刻のフィールドは除外し、何を除外したかを毎回出力します。比較は要素 id ごとなので、同じ要素の並び順が違うだけなら差分になりません。",
    "Nothing to compare: this build has no registered copy of its normalised artefacts "
    "and no second generation.":
        "比較する対象がありません。このビルドには、正規化した成果物の登録済みの写しも、"
        "二つ目の世代もありません。",
    "documents": "文書",
    "the question it answers": "それが答える問い",
    "what to expect": "期待される結果",
    "{name} is not a comparison this run offers.":
        "{name} は、この run が提供する比較ではありません。",
    "equivalent, once the ignored fields are set aside":
        "除外したフィールドを除けば同等",
    "they differ, and the differences are named below":
        "差分があります。内容は下に出ています",
    "an input could not be read, or is not JSON":
        "入力を読めませんでした。あるいは JSON ではありません",
    "Is this run's <code>{artefact}</code> the artefact registered for build "
    "<code>{build}</code>?":
        "この run の <code>{artefact}</code> は、ビルド <code>{build}</code> に対して"
        "登録された成果物と同じですか。",
    "What did triage change between this run and <code>{other}</code>?":
        "この run と <code>{other}</code> のあいだで、トリアージは何を変えましたか。",
    "These have to be identical. <code>registration_digest</code> attests the "
    "registered copy, and the overlay and the OpenVEX document were derived from the "
    "run's. A difference means an approval would cite a freeze it was not assessed "
    "against.":
        "この二つは一致していなければなりません。登録済みの写しは <code>registration_digest</code> が証明しており、overlay "
        "と OpenVEX 文書は run 側の写しから導出しました。差があるなら、その承認は評価に使っていない凍結点を引用することになります。",
    "These differ where the identifier registry applied. The run applies it to the "
    "registered index, so the run's copy carries the identifiers the products were "
    "resolved against and the registry's carries what the build knew. Read the "
    "difference list against the <code>registry_application</code> block.":
        "識別子レジストリが適用された箇所には差が出ます。run は登録済みの索引にレジストリを適用するので、run 側の写しは product "
        "を解決するのに使った識別子を持ち、レジストリ側の写しはビルドが知っていた識別子を持ちます。差分の一覧は "
        "<code>registry_application</code> の内容と読み合わせてください。",
    "Two generations of one build. A difference is our side advancing while the build "
    "stands still, which is what the delta measures.":
        "一つのビルドに対する二つの世代です。差があれば、ビルドは動かないまま私たちの側が進んだということで、delta が測るのはその移動です。",
    "tools/sbom/compare.py exited {status}, which is not one of its three answers":
        "tools/sbom/compare.py が {status} で終了しました。"
        "これは三つの答えのいずれでもありません",
    # ------------------------------------------------------------------- queue
    "The records that need a person. Three named reasons put a record here, and a "
    "record may carry more than one, so the queue is their union.":
        "人の判断が必要なレコードです。ここに入る理由は三つあり、一つのレコードが複数を持つこともあるので、キューはその和集合です。",
    "in the queue": "キュー",
    "routed to L4": "L4 に振られた",
    "proposed under_investigation": "under_investigation の提案",
    "proposed not_affected": "not_affected の提案",
    "need nobody": "人の判断が不要",
    "The denominator for every count above is the {n} records in this run's "
    "<code>scored.jsonl</code>. The three reason counts overlap and do not sum to "
    "the union.":
        "上の数の分母はいずれも、この run の <code>scored.jsonl</code> にある "
        "{n} 件です。三つの理由の件数は重複しており、足しても和集合になりません。",
    "CVE": "CVE",
    "layer": "層",
    "why it needs a person": "人の判断が必要な理由",
    "proposal": "提案",
    "upstream": "upstream の判定",
    "CVSS": "CVSS",
    "EPSS": "EPSS",
    "KEV": "KEV",
    "priority": "優先度の完全性",
    "priority score": "優先度スコア",
    "applicability": "適用可能性",
    "routed to L4: no inference settles it, so a person decides":
        "L4 に振られた。推論では決まらないので人が決める",
    "the proposal moves toward not_affected, which needs a justification from the "
    "vocabulary, its full evidence set and a human (invariant 3)":
        "提案が not_affected に向いている。"
        "語彙から選んだ justification と、その完全な証拠一式と、人が必要（不変条件 3）",
    "the proposal is under_investigation: nobody has settled it, and the status says "
    "that instead of implying an answer":
        "提案が under_investigation。まだ誰も決めておらず、status はどちらかを示唆せず、決まっていないことを述べている",
    "incomplete: {signals}": "不完全：{signals}",
    "complete": "完全",
    "listed": "掲載あり",
    "not listed": "掲載なし",
    # -------------------------------------------------------------- approval
    "Approved. Three programs ran, in the order the merge workflow runs them.":
        "承認しました。マージ時のワークフローと同じ順で、三つのプログラムが走りました。",
    "Refused.": "拒否しました。",
    "Generation {generation} was approved by <b>{who}</b> at {when}, document "
    "<code>{digest}</code>. An approved generation is immutable (invariant 7); a "
    "better derivation reaches the registry as the next generation. Nothing to "
    "approve here.":
        "世代 {generation} は {when} に <b>{who}</b> が承認しています"
        "（文書 <code>{digest}</code>）。承認済みの世代は変更できません（不変条件 7）。"
        "より良い導出は、次の世代としてレジストリに入ります。"
        "ここで承認するものはありません。",
    "If that approval came from the GitHub review path, this repository is using that "
    "surface. A repository uses one or the other.":
        "その承認が GitHub のレビュー経路から来たものなら、このリポジトリはその面を使っています。使うのはどちらか一方です。",
    "Not approvable, and not offered.": "承認できないため、操作を出しません。",
    "<code>tools/aaa/overlay.py</code> drops these at write time, so they are not "
    "in the document:":
        "<code>tools/aaa/overlay.py</code> が書き出し時にこれらを落とすので、"
        "文書には入っていません。",
    "Nothing in this generation's delta moves toward <code>not_affected</code>, so "
    "there is nothing for a person to approve. Statements that raise the stated risk - "
    "<code>affected</code>, <code>under_investigation</code> - are written without "
    "approval (invariant 3).":
        "この世代の delta には <code>not_affected</code> "
        "に向かうものがないので、人が承認するものはありません。述べるリスクを上げる statement（<code>affected</code> と "
        "<code>under_investigation</code>）は承認なしで書かれます（不変条件 3）。",
    "Approve generation {generation}": "世代 {generation} を承認する",
    "These statements move toward <code>not_affected</code>. Each carries a "
    "justification from the vocabulary and the full evidence set "
    "<code>policy/evidence-requirements.yaml</code> lists for it; open the record to "
    "read the evidence before approving. <code>tools/aaa/record_approval.py</code> "
    "reads what gets recorded from the delta, and the boxes below are checked against "
    "it.":
        "次の statement は <code>not_affected</code> に向かいます。どれも語彙から選んだ justification "
        "と、<code>policy/evidence-requirements.yaml</code> "
        "がそれに対して挙げる証拠一式を伴っています。承認の前に、レコードを開いて証拠を読んでください。記録される内容は "
        "<code>tools/aaa/record_approval.py</code> が delta "
        "から読み、下のチェックボックスはそれと突き合わせて検査されます。",
    "Approved by ": "承認者 ",
    "your name, as you wish to be recorded": "記録に残したい名前",
    "Approve, and run the three programs": "承認して、三つのプログラムを走らせる",
    "This writes nothing in place. It runs <code>tools.aaa.record_approval</code>, "
    "then <code>tools.aaa.regress record</code>, then "
    "<code>scripts/register-vex.sh</code>, which is what "
    "<code>review-merge.yml</code> runs on a merge.":
        "既存のファイルは書き換えません。"
        "<code>tools.aaa.record_approval</code>、"
        "<code>tools.aaa.regress record</code>、"
        "<code>scripts/register-vex.sh</code> の順に走ります。"
        "これは <code>review-merge.yml</code> がマージ時に走らせるものと同じです。",
    "{command} exited {status}; nothing after it ran":
        "{command} が {status} で終了しました。それ以降は走っていません",

    # The correction path. A reviewer who disagrees names what produced the verdict, and
    # every word here is ours rather than a program's, so all of it is translated.
    "This verdict is wrong": "この判定は誤っている",
    "Name what produced it. Nothing on this record is edited: the artefact you name gets "
    "a new digest, which makes a new manifest and a new generation. This is the same "
    "routing an <code>improve:</code> comment takes on the GitHub review path, through "
    "the same programs.":
        "何がそれを生んだのかを指定してください。このレコードは書き換えません。"
        "指定した成果物に新しいダイジェストが付き、それが新しいマニフェストと新しい世代になります。"
        "GitHub のレビュー経路で <code>improve:</code> コメントが通るのと同じ振り分けで、"
        "同じプログラムを通ります。",
    "Target ": "対象 ",
    "Detail ": "内容 ",
    "Reviewed by ": "レビュー者 ",
    "as the convention above": "上の書式のとおりに",
    "Route this correction": "この訂正を振り分ける",
    "This runs <code>scripts/classify-improvement.sh</code>, then the script for the "
    "target, then <code>scripts/skill-regression.sh</code>, which is what "
    "<code>skill-update.yml</code> runs on an <code>improve:</code> comment. It does not "
    "open a pull request: on this surface <code>git diff</code> is the review.":
        "<code>scripts/classify-improvement.sh</code>、対象ごとのスクリプト、"
        "<code>scripts/skill-regression.sh</code> の順に走ります。"
        "これは <code>skill-update.yml</code> が <code>improve:</code> コメントに対して走らせるものと同じです。"
        "プルリクエストは作りません。この面では <code>git diff</code> がレビューです。",
    "Not routed.": "振り分けませんでした。",
    "Routed, and the named artefact changed.": "振り分けて、指定された成果物が変わりました。",
    "Routed. Nothing was applied, which is an answer.":
        "振り分けました。何も適用していません。これも答えです。",
    "The request is recorded with the digest of the instructions it complains about. "
    "Rewriting a Skill's instructions is inference rather than substitution, so it takes "
    "a reviewed commit; a correction that belongs upstream takes a recipe patch. Either "
    "way a new generation follows the change, not this page.":
        "要求は、対象としている指示のダイジェストとともに記録されました。"
        "Skill の指示を書き直すのは文字列の置き換えではなく推論なので、レビューを通したコミットが必要です。"
        "upstream に属する訂正は recipe のパッチになります。"
        "どちらの場合も、新しい世代はその変更に続いて生まれます。このページではありません。",
    "Nobody is named as the reviewer. A correction is a human act: "
    "scripts/update-registry.sh would record it as `unknown`, and an unattributable "
    "input is worse than none.":
        "レビュー者が指定されていません。訂正は人間の行為です。"
        "scripts/update-registry.sh はこれを `unknown` として記録するので、"
        "誰のものか分からない入力は、入力が無いことより悪いです。",
    "{target} is not one of the improvement targets policy/triage-policy.yaml lists: "
    "{known}.":
        "{target} は policy/triage-policy.yaml が挙げている訂正対象ではありません。対象は {known} です。",
    "A correction has to say what to change. The convention for {target} is "
    "{convention}.":
        "訂正は何を変えるのかを述べなければなりません。{target} の書式は {convention} です。",
    "(nothing)": "（指定なし）",

    # What a person established, and what a generation moved. Both are this application's
    # own words, so all of it is translated; a statement quoted out of the findings file
    # stays in the words the person wrote.
    "What a person established": "人が確かめたこと",
    "Record what you established": "確かめたことを記録する",
    "Record this finding": "この調査結果を記録する",
    "Recorded. It is an input, so the next generation reads it.":
        "記録しました。これは入力なので、次の世代が読みます。",
    "Not recorded.": "記録しませんでした。",
    "Nothing has been established about this record by a person yet.":
        "このレコードについて、人がまだ何も確かめていません。",
    "Only the evidence ids <code>policy/evidence-requirements.yaml</code> marks "
    "<code>satisfied_by: human_statement</code> are offered: an id settled by a read "
    "cannot be settled by a sentence. This records a statement and moves no status — the "
    "next generation re-derives the proposal with it.":
        "<code>policy/evidence-requirements.yaml</code> が "
        "<code>satisfied_by: human_statement</code> と印を付けた evidence id だけを出します。"
        "読み取りで決まる id は、文章では決まりません。"
        "ここで記録するのは陳述であって、状態は動きません。次の世代がそれを入れて提案を再導出します。",
    "Read from <code>corpus/findings/</code>, which is durable: a statement about the "
    "product outlives one advisory snapshot. The newest statement about an evidence id is "
    "the one in force, and an earlier one stays as the record of what was thought before.":
        "<code>corpus/findings/</code> から読んでいます。ここは持続します。"
        "製品についての陳述は、一つの勧告スナップショットより長く生きます。"
        "一つの evidence id について最新の陳述が有効で、それより前のものは、"
        "以前どう考えていたかの記録として残ります。",
    "This runs <code>tools.aaa.record_finding</code>, which writes one statement into "
    "<code>corpus/findings/</code>. The manifest pins that directory, so the finding is "
    "what makes the next generation different.":
        "<code>tools.aaa.record_finding</code> を走らせ、"
        "<code>corpus/findings/</code> に陳述を一つ書きます。"
        "マニフェストがこのディレクトリを固定するので、次の世代が違うものになる理由はこの調査結果です。",
    "The bundle contradicts it. A component that ships a service unit is started, so its "
    "code cannot be said never to be reached - whoever states otherwise. A refusal needs "
    "no approval (invariant 3).":
        "バンドルがこれを否定しています。サービスユニットを出荷する component は起動されるので、"
        "そのコードが到達されないとは言えません。誰がそう述べても同じです。"
        "否定には承認が要りません（不変条件 3）。",
    "Nobody is named. A statement nobody signed is not a human statement, and "
    "tools/aaa/record_finding.py has no default for it.":
        "名前がありません。誰も署名していない陳述は人間の陳述ではなく、"
        "tools/aaa/record_finding.py は既定値を持ちません。",
    "There is no statement. What was established is the evidence; a tick with no words "
    "behind it is what an Evidence Score must not count.":
        "陳述がありません。確かめた内容そのものが証拠です。"
        "言葉の裏付けが無いチェックは、Evidence Score が数えてはいけないものです。",
    "{evidence_id} is not a statement policy accepts for {justification}. A justification "
    "tools/ decides, or an evidence id satisfied by a read, cannot be settled by a "
    "sentence.":
        "{evidence_id} は、policy が {justification} に対して受け付ける陳述ではありません。"
        "tools/ が決める justification や、読み取りで満たされる evidence id は、文章では決まりません。",
    "tools/aaa/record_finding.py refused it, in its own words.":
        "tools/aaa/record_finding.py が拒否しました。文言はそのプログラム自身のものです。",
    "Claim and evidence ": "主張と証拠 ",
    "Direction ": "向き ",
    "What you established ": "確かめたこと ",
    "Where you looked ": "見た場所 ",
    "Established by ": "確かめた人 ",
    "in your own words": "自分の言葉で",
    "the artefacts, files or documents consulted": "参照した成果物・ファイル・文書",
    "supports the justification": "justification を支持する",
    "contradicts it": "否定する",
    "supports": "支持",
    "contradicts": "否定",
    "direction": "向き",
    "evidence id": "evidence id",
    "for": "対象の主張",
    "statement": "陳述",
    "looked at": "見た場所",
    "by": "記録者",
    "at": "時刻",
    "confirmed": "確認済み",
    "still missing": "まだ足りない",
    "waiting on a person": "人を待っている",
    "contradicting it": "否定しているもの",
    "stated against another build": "別のビルドに対する陳述",
    "complete": "揃った",
    "incomplete": "揃っていない",
    "refused by a contradiction": "否定により拒否",

    "What moved": "何が動いたか",
    "What this generation moved": "この世代で動いたもの",
    "compared with": "比較対象",
    "nothing: the first": "なし（最初の世代）",
    "added": "追加",
    "changed": "変化",
    "change": "変化",
    "withdrawn": "取り下げ",
    "A generation is a re-derivation, not an edit: every statement here was produced again "
    "from the inputs the manifest pins, and a difference means one of those inputs changed. "
    "<code>added</code> and <code>changed</code> come from this generation's overlay; "
    "<code>withdrawn</code> is a statement the previous overlay carried and this one does "
    "not, which is what happens when the evidence stopped supporting it.":
        "世代は再導出であって編集ではありません。ここにある statement はすべて、"
        "マニフェストが固定した入力からもう一度作られたもので、差があるということは入力のどれかが変わったということです。"
        "<code>added</code> と <code>changed</code> はこの世代の overlay から来ます。"
        "<code>withdrawn</code> は前の overlay が持っていてこの overlay が持たない statement で、"
        "証拠がそれを支えなくなったときにこうなります。",
    "{n} of these came from a person's findings rather than from a program, which is what "
    "<code>proposed_by</code> says.":
        "このうち {n} 件は、プログラムではなく人の調査結果から来ています。"
        "<code>proposed_by</code> がそう述べています。",
    "Nothing moved. Either this is the first generation and there is nothing to compare "
    "with, or the inputs that changed did not change a statement - which is the answer a "
    "run gives when advisory data advanced and no verdict depended on what moved.":
        "何も動いていません。最初の世代で比較対象が無いか、"
        "変わった入力が statement を変えなかったかのどちらかです。"
        "後者は、勧告データが進んだが、動いた部分に依存する判定が無かったときの答えです。",
    "Compare the documents themselves": "文書そのものを比較する",
    "this page is statement by statement; that one is document against document, through "
    "<code>tools/sbom/compare.py</code>.":
        "このページは statement 単位、あちらは文書同士の比較で、"
        "<code>tools/sbom/compare.py</code> を通します。",
    "Nobody is named as the approver. Neither tools/aaa/record_approval.py nor "
    "scripts/register-vex.sh has a default for it.":
        "承認者が指定されていません。tools/aaa/record_approval.py も scripts/register-vex.sh "
        "も既定値を持ちません。",
    "generation {generation} of {build} was already approved by {who} at {when}, and "
    "an approved generation is immutable (invariant 7). A better derivation reaches "
    "the registry as the next generation. If that approval came from the GitHub review "
    "path, this repository is using that surface.":
        "{build} の世代 {generation} は {when} に {who} が既に承認しており、承認済みの世代は変更できません（不変条件 "
        "7）。より良い導出は次の世代としてレジストリに入ります。その承認が GitHub "
        "のレビュー経路から来たものなら、このリポジトリが使っているのはその面です。",
    "tools/aaa/overlay.py drops these statements at write time, so they are not in "
    "the document and there is nothing here to approve:":
        "tools/aaa/overlay.py が書き出し時に次の statement を落とすので、"
        "文書には入っておらず、ここで承認するものはありません。",
    "the statements on the page are not the ones this generation's delta carries, "
    "so the run has moved underneath it. In the delta and not on the page: "
    "{missing}. On the page and not in the delta: {extra}. Reload before "
    "approving.":
        "画面にある statement が、この世代の delta の内容と一致しません。"
        "画面の下で run が動いたということです。"
        "delta にあって画面にないもの：{missing}。"
        "画面にあって delta にないもの：{extra}。"
        "承認の前に読み込み直してください。",
    # ------------------------------------------------------------------ record
    "Everything accumulated about this record, so that deciding does not mean opening "
    "files.":
        "このレコードについて集まったものすべてです。判断のためにファイルを開かなくて済みます。",
    "entry state": "入口の状態",
    "decision slot": "decision の枠",
    "Proposal": "提案",
    "reason": "理由",
    "proposed by": "提案元",
    "requires a human": "人の判断が必要か",
    "evidence score": "証拠スコア",
    "evidence": "証拠",
    "affected files source": "affected files の出どころ",
    "Gate conditions": "ゲートの条件",
    "condition": "条件",
    "result": "結果",
    "detail": "詳細",
    "<i>no gate condition was recorded for this record</i>":
        "<i>このレコードにはゲートの条件が記録されていません</i>",
    "Crosscheck against the secondary scanner": "二次スキャナとの相互検査",
    "label": "ラベル",
    "why": "理由",
    "matched through": "一致した経路",
    "evidence confidence": "証拠の確度",
    "Affected files": "影響を受けるファイル",
    "files": "ファイル",
    "provenance": "由来",
    "strength": "強さ",
    "note": "注記",
    "Two questions, two sources. The evidence bundle says whether a path exists "
    "upstream; the compiled-sources index says whether it was compiled. Only \"exists "
    "but was not compiled\" is evidence.":
        "問いは二つ、出どころも二つです。エビデンスバンドルは、そのパスが upstream に存在するかを答えます。コンパイル済みソースインデックスは、それがコンパイルされたかを答えます。証拠になるのは「存在するがコンパイルされていない」だけです。",
    "Severity, from the frozen snapshot": "深刻度（凍結したスナップショットから）",
    "CVSS base": "CVSS 基本値",
    "CVSS vector": "CVSS ベクタ",
    "incomplete: {signals} unknown. An unlisted EPSS or CVSS is recorded as "
    "unknown and not as zero, because zero would sort the newest vulnerabilities "
    "to the bottom.":
        "不完全：{signals} が不明です。"
        "EPSS や CVSS に載っていないものは 0 ではなく不明として記録します。"
        "0 にすると、最も新しい脆弱性が並び順の最後に沈むからです。",
    "Routing": "振り分け",
    "tasks": "作業",
    "Score": "スコア",
    "calibration": "校正の状態",
    "weights digest": "重みのダイジェスト",
    "signal": "信号",
    "group": "群",
    "basis": "根拠",
    "<li><b>{group}</b>: coverage {coverage}, used {used}, absent {absent}</li>":
        "<li><b>{group}</b>：充足 {coverage}、使用 {used}、欠落 {absent}</li>",
    "none": "なし",
    "What upstream said": "upstream が述べたこと",
    "reason class": "理由の分類",
    "derived by": "導出元",
    "impact statement": "impact statement",
    "The record as stored": "保存されているレコード",
    "scored.jsonl entry": "scored.jsonl の該当行",
    # --------------------------------------------------------------- asymmetry
    "No approval needed.": "承認は不要です。",
    "<code>{status}</code> raises the stated risk, which is always free (invariant 3). "
    "The statement is written without anyone's signature, so there is no button for "
    "it.":
        "<code>{status}</code> は述べるリスクを上げる向きで、その向きは常に無条件です（不変条件 3）。この statement "
        "は誰の署名もなく書かれるので、対応する操作はありません。",
    "No proposal.": "提案がありません。",
    "Nothing was proposed for this record, so there is nothing to approve. It is "
    "in the queue because of where it was routed.":
        "このレコードには提案がないので、承認するものはありません。キューにあるのは、振り分け先によるものです。",
    "This moves toward not_affected.": "これは not_affected に向かいます。",
    "<code>policy/evidence-requirements.yaml</code> lists {n} requirements for "
    "<code>{justification}</code>, decidable by {who}:":
        "<code>policy/evidence-requirements.yaml</code> は "
        "<code>{justification}</code> に対して {n} 個の要件を挙げており、"
        "判定できるのは {who} です。",
    "Evidence sources it names: ": "そこで挙げられている証拠の出どころ：",
    "The justification <code>{justification}</code> is not one "
    "<code>policy/evidence-requirements.yaml</code> names, so no evidence set can "
    "complete it.":
        "justification <code>{justification}</code> は "
        "<code>policy/evidence-requirements.yaml</code> が挙げているものではないので、"
        "どの証拠一式でも満たせません。",
    "Conditions that did not pass.": "通らなかった条件。",
    "The writer would drop this statement, so there is nothing to approve.":
        "書き出し側がこの statement を落とすので、承認するものはありません。",
    "This wording is <code>tools/aaa/overlay.py</code>'s own. There is no button "
    "because the writer refuses the statement at write time.":
        "この文言は <code>tools/aaa/overlay.py</code> 自身のものです。書き出し時に拒否されるので、承認の操作はありません。",
    # ---------------------------------------------------------------- packages
    "Per package, because a package-level answer removes records rather than deciding "
    "them one at a time: one upstream release closing 459 residual CVEs in a single "
    "component.":
        "パッケージ単位の画面です。パッケージ単位の答えは、レコードを一件ずつ決めるのではなく、まとめて消します。upstream の一つのリリースが、一つのコンポーネントの "
        "residual CVE 459 件を閉じる、という形です。",
    "with residual CVEs": "residual の CVE あり",
    "with a signal": "信号あり",
    "show all components": "すべてのコンポーネントを表示",
    "records": "レコード数",
    "signals": "信号",
    "entry states": "入口の状態",
    "proposals": "提案",
    "routed to": "振り分け先",
    "gate": "ゲート",
    "crosscheck": "相互検査",
    "residual without affected files": "影響ファイル未特定の残存",
    "reason classes": "理由の分類",
    "{n} classes": "{n} 分類",
    "versions": "バージョン",
    # ---------------------------------------------------------------- glossary
    "The terms these pages use, and where each one is defined. Where a file in this "
    "repository settles a term's meaning, that file is named and the values are read "
    "from it.":
        "この画面群で使う用語と、それぞれの定義の場所です。用語の意味がこのリポジトリのファイルで決まっているものは、そのファイル名を挙げ、値もそこから読んでいます。",
    "term": "用語",
    "meaning": "意味",
    "where it is defined": "定義の場所",
    "Explain": "説明",
    "Close": "閉じる",
    "requirements <code>policy/evidence-requirements.yaml</code> lists, decidable "
    "by {who}:":
        "<code>policy/evidence-requirements.yaml</code> が挙げる要件"
        "（判定できるのは {who}）：",
}
