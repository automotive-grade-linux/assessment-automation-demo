# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""What a term on these pages means, in both languages, next to the term itself.

A reviewer meeting `vulnerableCodeNotInExecutePath` in a table has three ways to
find out what it commits them to: read the specification, read this repository, or
guess. The third is the one that happens, so the term carries a `?` and the
explanation opens where the term is.

**A definition here restates nothing that a file already settles.** Where a term's
meaning is fixed by an artefact or a policy file, the explanation names that file and
the values are read from it at render time - the five justifications' requirement
lists come out of `policy/evidence-requirements.yaml`, and the camelCase-to-snake_case
mapping out of `tools/aaa/overlay_vex.JUSTIFICATIONS`. A glossary that paraphrased
either would go stale against the file it describes, without either side saying so.
What is written here is only what no file says: the sentence
a person needs in order to read the file.

The popup is HTML's own `popover`, so there is no JavaScript behind it and no library:
a `<button popovertarget=x>` and a `<div popover id=x>`. Several buttons may target one
popover, which is what makes a term appearing in six table rows cost one element.
`page()` emits the popovers for the terms a request actually used, tracked in a
`ContextVar` for the same reason `i18n` keeps the language in one - the server is
threaded, and a module-level set would leak one page's terms into another's.
"""

from __future__ import annotations

import contextvars
import html

from tools.aaa import overlay_vex

from . import data, i18n

# The terms this request has marked, so `page()` can emit one popover for each.
USED: contextvars.ContextVar[frozenset[str]] = contextvars.ContextVar(
    "glossary_used", default=frozenset()
)

# term -> (English, Japanese, where it is defined). "Where" is a file in this
# repository or the specification that owns the term; a term nothing owns says so.
TERMS: dict[str, tuple[str, str, str]] = {
    "VEX": (
        "A statement about whether a vulnerability affects a product. The SBOM and the "
        "advisory say what exists; a VEX says what this product's situation is.",
        "ある脆弱性がその製品に影響するかどうかを述べる文書です。何が存在するかは SBOM と勧告が述べ、VEX はこの製品の状況を述べます。",
        "openvex.dev",
    ),
    "OpenVEX": (
        "One of several VEX formats, and the one a scanner is most likely to accept. "
        "This repository emits it because grype reads it. The primary VEX the build "
        "produced is not rewritten into it.",
        "複数ある VEX 形式の一つで、スキャナが受け付ける見込みが最も高いものです。grype が読めるのでこれを出しています。ビルドが生成した一次 VEX を "
        "OpenVEX に書き換えることはしません。",
        "openvex.dev/ns/v0.2.0",
    ),
    "SPDX": (
        "The SBOM format this pipeline works in. The normalised document is a reduced "
        "subset of the build's own SPDX 3.0.1 document, and element ids are reused "
        "verbatim so a VEX statement still resolves against it.",
        "このパイプラインが扱う SBOM 形式です。正規化した文書はビルド自身の SPDX 3.0.1 文書を縮小した部分集合で、VEX の statement "
        "がそのまま解決できるよう要素 id を引き継いでいます。",
        "tools/sbom/normalize.py",
    ),
    "purl": (
        "A package URL: which package this is, in which ecosystem. No advisory "
        "database is keyed on `pkg:yocto`, so a Yocto purl names a component without "
        "making it findable.",
        "パッケージ URL です。どのエコシステムのどのパッケージかを表します。`pkg:yocto` を鍵にした脆弱性データベースは無いので、Yocto の "
        "purl は名前を与えるだけで、照会には使えません。",
        "tools/sbom/identifiers.py",
    ),
    "CPE": (
        "NVD's identifier. A CPE whose vendor field is `*`, `-` or empty matches "
        "whatever shares the product name, so it is not counted as an identifier.",
        "NVD の識別子です。vendor 欄が `*`、`-`、空のいずれかである CPE は、product "
        "名が一致したものすべてに当たるので、識別子として数えません。",
        "tools/sbom/identifiers.py",
    ),
    "CVSS": (
        "How severe the vulnerability is in the abstract, from the advisory. It orders "
        "the human queue and never reaches the gate.",
        "その脆弱性が一般にどれくらい深刻かを、勧告から取った値です。人のキューを並べるのに使い、ゲートには届きません。",
        "tools/sbom/severity.py",
    ),
    "EPSS": (
        "The modelled probability that a vulnerability will be exploited in the next "
        "30 days. Republished daily, so a run pins a dated snapshot. Unlisted is "
        "recorded as unknown rather than zero, which would sort the newest "
        "vulnerabilities to the bottom.",
        "その脆弱性が今後 30 日間に悪用される確率のモデル値です。毎日更新されるので、run は日付つきのスナップショットを固定します。掲載が無いものは 0 "
        "ではなく不明として記録します。0 にすると、最も新しい脆弱性が最後に沈みます。",
        "tools/sbom/severity.py",
    ),
    "KEV": (
        "CISA's catalogue of vulnerabilities known to have been exploited. Not listed "
        "means not known-exploited, which is not true of the other signals.",
        "実際に悪用が確認された脆弱性の CISA による一覧です。掲載が無ければ悪用が知られていないという意味で、他の信号ではそうは言えません。",
        "tools/sbom/severity.py",
    ),
    "not_affected": (
        "The product is not affected. Reaching it needs a justification from the "
        "vocabulary, the full evidence set the policy lists for that justification, "
        "and a human.",
        "その製品は影響を受けません。ここに至るには、語彙から選んだ justification、policy がその justification "
        "に対して挙げる証拠一式、そして人の承認が要ります。",
        "policy/evidence-requirements.yaml",
    ),
    "affected": (
        "The product is affected. Written automatically, with no evidence required: "
        "raising the stated risk never needs approval.",
        "その製品は影響を受けます。証拠なしで自動的に書かれます。述べるリスクを上げる向きに承認は要りません。",
        "AGENTS.md invariant 3",
    ),
    "under_investigation": (
        "Nobody has settled it. A record goes here when completeness cannot be "
        "established, because absence of evidence is not evidence of absence.",
        "まだ誰も決めていません。網羅性を確立できないレコードはここに入ります。証拠が無いことは証拠ではないからです。",
        "AGENTS.md invariant 4",
    ),
    "justification": (
        "Why a `not_affected` holds, named from a fixed vocabulary. Two spellings for "
        "the same vocabulary: SPDX and this repository's policy use camelCase, OpenVEX "
        "uses snake_case.",
        "`not_affected` が成り立つ理由で、決まった語彙から名前で選びます。同じ語彙に綴りが二つあり、SPDX とこのリポジトリの policy は "
        "camelCase、OpenVEX は snake_case です。",
        "tools/aaa/overlay_vex.py",
    ),
    "gate": (
        "The check that refuses an upstream assertion its own inputs cannot support. "
        "Upstream reads a source list and concludes \"not compiled, so not affected\"; "
        "the gate asks whether that list is known to be a compiled-sources list, and "
        "routes the record to `under_investigation` if it is not.",
        "upstream の断定を、その入力だけでは支えられないときに拒否する検査です。upstream はソース一覧から「コンパイルされていないので影響なし」と結論します。ゲートは、その一覧がコンパイル済みソースの一覧だと分かっているかを問い、分かっていなければレコードを "
        "`under_investigation` に回します。",
        "tools/aaa/gate.py",
    ),
    "overlay": (
        "Our statements, in a separate document that references the SBOM by digest. "
        "`upstream:yocto:<recipe>` and our own statements stay in separate artefacts, "
        "so provenance is readable.",
        "私たちの statement を、SBOM をダイジェストで参照する別文書に置いたものです。`upstream:yocto:<recipe>` と私たちの "
        "statement は別の成果物に残るので、由来が読めます。",
        "tools/aaa/overlay.py",
    ),
    "delta": (
        "What changed between this generation and the previous one. A reviewer is "
        "shown the delta, and an approval covers what it carries.",
        "この世代と前の世代のあいだで変わったものです。レビュアーが見るのは delta で、承認が覆うのもその内容です。",
        "tools/aaa/record_approval.py",
    ),
    "generation": (
        "One pass of the triage loop over one registered build. A better derivation "
        "arrives as the next generation; the approved one stays as it was.",
        "一つの登録済みビルドに対するトリアージの一巡です。より良い導出は次の世代として現れ、承認済みの世代はそのまま残ります。",
        "AGENTS.md invariant 7",
    ),
    "build_id": (
        "What was built: a digest of the extraction body alone, so nothing downstream "
        "moves it.",
        "何がビルドされたかです。抽出結果の本体だけのダイジェストなので、以降の工程で何が変わっても動きません。",
        "tools/yocto/extract.py",
    ),
    "registration digest": (
        "What was registered: every artefact an assessment reads out of the entry. "
        "Downstream verifies against this one.",
        "何が登録されたかです。評価が登録項目から読む成果物をすべて覆い、以降の工程はこれと突き合わせます。",
        "tools/aaa/register.py",
    ),
    "manifest digest": (
        "The digest of one run's input manifest: which advisory snapshot, which "
        "policy, which thresholds. Quote any figure from this run with it.",
        "一つの run の入力マニフェストのダイジェストです。どの勧告スナップショットか、どの policy か、どのしきい値かを表します。この run "
        "の数値を引くときは、これを添えます。",
        "tools/aaa/freeze.py",
    ),
    "evidence bundle": (
        "The whole surface a Skill may look at: file manifests, expanded recipe "
        "variables, a few licence files. Source content arrives through the broker one "
        "file at a time, and every read is logged.",
        "Skill "
        "が見てよい範囲のすべてです。ファイル一覧、展開したレシピ変数、いくつかのライセンスファイルです。ソースの中身はブローカ越しに一ファイルずつ届き、読み取りはすべて記録されます。",
        "tools/yocto/evidence_bundle.py",
    ),
    "compiled sources index": (
        "Which paths were compiled into the image. Whether a path exists upstream is a "
        "different question, answered by the evidence bundle.",
        "どのパスがイメージにコンパイルされたかです。そのパスが upstream に存在するかは別の問いで、エビデンスバンドルが答えます。",
        "tools/yocto/sbom_index.py",
    ),
    "known unknown": (
        "A field the build supplies nothing for, declared absent rather than filled in "
        "by inference. The declaration is itself one of the minimum elements.",
        "ビルドが何も供給しないフィールドを、推論で埋めずに「無い」と宣言したものです。宣言そのものが minimum elements の一つです。",
        "tools/sbom/normalize.py",
    ),
    "minimum elements": (
        "The 2026 SBOM minimum elements, published 2026-07-29, replacing the 2021 NTIA "
        "baseline. The normalised document retains all of them, so it can be the "
        "distributable artefact.",
        "2026 年版の SBOM minimum elements です。2026 年 7 月 29 日に公表され、2021 年の NTIA "
        "の基準を置き換えました。正規化した文書はこれを全部保持しているので、そのまま配布できます。",
        "tools/sbom/normalize.py",
    ),
    "install purpose": (
        "The mark on a component that reached the image. Coverage figures count this "
        "population, so a host compiler that never shipped is out of it.",
        "イメージに入ったコンポーネントに付く印です。充足率が数える母集団はこれなので、出荷されないホスト側のコンパイラは入りません。",
        "tools/sbom/normalize.py",
    ),
    "entry state": (
        "What upstream said about this record before we looked. `residual` is the one "
        "to watch: upstream left it open.",
        "私たちが見る前に、upstream がこのレコードについて何と述べていたかです。見るべきは `residual` で、upstream が未決のまま残したものです。",
        "tools/yocto/partition.py",
    ),
    "reason class": (
        "The shape of upstream's reasoning, classified, which is what makes \"upstream "
        "concluded this the same way 941 other times\" countable.",
        "upstream の推論の形を分類したものです。「upstream は他の 941 件でも同じ形で結論した」を数えられるようになります。",
        "tools/yocto/partition.py",
    ),
    "layer": (
        "Where a record was routed. L1 to L3 are degrees of automatic handling; L4 "
        "means a person decides.",
        "レコードがどこに振り分けられたかです。L1 から L3 は自動処理の度合いで、L4 は人が決めます。",
        "tools/aaa/route.py",
    ),
    "crosscheck": (
        "A second scanner's opinion on the same component, read as a signal and not as "
        "a verdict. Which identifier it matched on comes from its own match details.",
        "同じコンポーネントに対する二つ目のスキャナの見解です。信号として読み、判定としては読みません。どの識別子で一致したかは、そのスキャナ自身の一致情報から取ります。",
        "tools/sbom/crosscheck.py",
    ),
    "applicability score": (
        "How much evidence there is that this vulnerability applies here. A high CVSS "
        "with no applicability evidence scores low.",
        "この脆弱性がここに当てはまるという証拠がどれだけあるかです。CVSS が高くても、適用可能性の証拠が無ければ低くなります。",
        "tools/aaa/score.py",
    ),
    "priority score": (
        "Where this sits in the human queue, from CVSS, EPSS and KEV. A score with an "
        "unknown signal is flagged `priority_incomplete`.",
        "CVSS、EPSS、KEV から決まる、人のキューでの位置です。信号が不明なスコアには `priority_incomplete` の印が付きます。",
        "tools/aaa/score.py",
    ),
    "conformance": (
        "Whether a document satisfies its specification, as checked by us. Validation "
        "is an independent implementation's verdict, and what a consumer can act on is "
        "a third question.",
        "その文書が仕様を満たしているかを、私たちが検査した結果です。validation "
        "は独立した実装による判定で、利用側が何に作用できるかはさらに別の問いです。",
        "tools/sbom/openvex.py",
    ),
    "validation": (
        "An independent implementation's verdict. spdx/tools-java answers here; our "
        "own checks are our reading of the specification.",
        "独立した実装による判定です。ここで答えるのは spdx/tools-java で、私たち自身の検査は私たちによる仕様の読みです。",
        "tools/sbom/spdx_validate.py",
    ),
    # The five values a `not_affected` may name. Each one's requirement list is read
    # from the policy below rather than written here, so what a popup demands and what
    # the writer demands cannot drift apart.
    "componentNotPresent": (
        "The component is not in the product. The strongest of the five, and the only "
        "one decidable from the SBOM alone.",
        "そのコンポーネントは製品に入っていません。五つのうち最も強く、SBOM だけで判定できます。",
        "policy/evidence-requirements.yaml",
    ),
    "vulnerableCodeNotPresent": (
        "The component is present, the vulnerable code is not: a build that compiled a "
        "subset of the sources, or a version predating the defect. It holds only when "
        "the file list is known to be a compiled-sources list, which is what the gate "
        "checks.",
        "コンポーネントは入っているが、脆弱なコードは入っていません。ソースの一部だけをコンパイルしたビルドや、欠陥が入る前のバージョンです。ファイル一覧がコンパイル済みソースの一覧だと分かっているときだけ成り立ち、それをゲートが確かめます。",
        "policy/evidence-requirements.yaml",
    ),
    "vulnerableCodeNotInExecutePath": (
        "The vulnerable code is present, but nothing in this product reaches it. A "
        "claim about configuration and call paths, which is why the expanded recipe "
        "variables matter: a variable nobody captured is recorded as null, not as "
        "empty.",
        "脆弱なコードは入っているが、この製品からはそこに到達しません。設定と呼び出し経路についての主張なので、展開したレシピ変数が効きます。捕捉されなかった変数は、空ではなく "
        "null として記録されます。",
        "policy/evidence-requirements.yaml",
    ),
    "vulnerableCodeCannotBeControlledByAdversary": (
        "The vulnerable code runs, but an attacker cannot influence what reaches it. A "
        "claim about every input path, which makes it the hardest of the five to "
        "support.",
        "脆弱なコードは動くが、そこに届く入力を攻撃者が左右できません。すべての入力経路についての主張なので、五つのうち最も支えにくいものです。",
        "policy/evidence-requirements.yaml",
    ),
    "inlineMitigationsAlreadyExist": (
        "Something in the product already blocks the exploit. The mitigation has to be "
        "in this build, not merely available for it.",
        "製品の中にある何かが、既にその悪用を止めています。緩和策がこのビルドに入っている必要があり、使える状態にあるだけでは足りません。",
        "policy/evidence-requirements.yaml",
    ),
}

# OpenVEX spells the same vocabulary in snake_case, and both spellings appear on these
# pages: the proposal on a record carries the policy's camelCase, a statement in the
# document carries OpenVEX's. One entry serves both, and the popup shows the other
# spelling, because "are these two the same term" is the question a reader has.
ALIASES = {snake: camel for camel, snake in overlay_vex.JUSTIFICATIONS.items()}


def mark(term: str, label: str | None = None) -> str:
    """A term, followed by a `?` that opens its explanation.

    An unknown term is returned as itself. A glossary that raised on a missing entry
    would turn a documentation gap into a broken page.
    """
    text = html.escape(label if label is not None else term)
    entry = ALIASES.get(term, term)
    if entry not in TERMS:
        return text
    USED.set(USED.get() | {entry})
    return (
        f"{text}<button class=q type=button "
        f'popovertarget="{_ident(entry)}" '
        f'aria-label="{html.escape(i18n.t("Explain"))} {html.escape(term)}">?</button>'
    )


def _ident(term: str) -> str:
    return "gl-" + "".join(c if c.isalnum() else "-" for c in term).lower()


def explanation(term: str) -> str:
    """The body of one term's popup, in the current language."""
    english, japanese, where = TERMS[term]
    body = japanese if i18n.language() == "ja" else english
    out = f"<b>{html.escape(term)}</b><p>{body}</p>"

    # The five justifications' requirements are the policy's, read from it. A
    # paraphrase here would be a second claim about a file that decides whether a
    # statement may be written at all.
    requirement = data.justification_requirement(term)
    if requirement:
        out += (
            "<p>"
            + i18n.t(
                "requirements <code>policy/evidence-requirements.yaml</code> lists, "
                "decidable by {who}:"
            ).format(who=html.escape(str(requirement.get("decidable_by"))))
            + "</p><ul>"
            + "".join(
                f"<li>{html.escape(name)}</li>"
                for name in requirement.get("requires") or []
            )
            + "</ul>"
        )
        snake = overlay_vex.JUSTIFICATIONS.get(term)
        if snake:
            out += f"<p>OpenVEX: <code>{html.escape(snake)}</code></p>"
    out += f"<p><small>{html.escape(where)}</small></p>"
    return out


def popovers() -> str:
    """One popover per term this request marked, and nothing for the rest."""
    return "".join(
        f'<div popover id="{_ident(term)}" class="gloss">{explanation(term)}'
        f'<p><button type=button popovertarget="{_ident(term)}" '
        f'popovertargetaction="hide">{html.escape(i18n.t("Close"))}</button></p></div>'
        for term in sorted(USED.get())
    )


def all_terms() -> list[str]:
    """Every term, the five justifications last: they are values, not vocabulary."""
    return sorted(TERMS, key=lambda name: (data.justification_requirement(name) is not None, name))
