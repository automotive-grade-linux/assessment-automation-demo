#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""文体の規約のうち suikou check が出さない指標を測る。

suikou check は上限側の指標しか出さない。一文の長さ、短い文の割合、指示詞の密度、
例示の比率、言い換えの密度は、check を通過しても規約を満たしているとは限らない。
基準値は ja-style の「規約の根拠」にある人間の技術文書の計測値から採った。

例示と言い換えの規約は、ja-style が design、decision、overview の型に限っている。
手順書と参照には当たらないため、型を読んで分けている。
"""

import os
import re
import statistics
import sys

FENCE = re.compile(r"```.*?```", re.S)
INLINE = re.compile(r"`[^`]*`")
LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
DEMONSTRATIVE = re.compile(r"この|その|これ|それ|当該|前者|後者")
EXAMPLE = re.compile(r"例えば|たとえば|具体的には")
PARAPHRASE = re.compile(r"つまり|すなわち|言い換える")
RELATION = re.compile(
    r"場合は|ために|によって|により|ためである|これにより|そのため|ただし|しかし"
    r"|一方|例えば|たとえば|具体的には|つまり|すなわち|したがって"
)

# ja-style「規約の根拠」の人間の技術文書の範囲。下回ると AI の文章に近づく。
# 人間の一文は中央で49字、AI は25字から27字である。40字をその境界に置いた。
MIN_SENTENCE_LEN = 40.0
MAX_SHORT_RATIO = 0.22
MIN_DEMONSTRATIVE_PER_1K = 4.5
MIN_EXAMPLE_RATIO = 0.085
MIN_PARAPHRASE_PER_1K = 0.06

REASONING_DOCTYPES = {"design", "decision", "overview"}
FRONTMATTER_DOCTYPE = re.compile(r'^doctype:\s*"?([a-z-]+)"?', re.M)

# 英語の規範は `suikou brief --lang en` が示す。日本語の規約とは測る量が違うため、
# 別の指標で測る。括弧の中は人間の技術文書と AI の文書の計測値である。
EN_EXAMPLE = re.compile(
    r"\b(?:for example|for instance|such as|e\.g\.|say,)\b", re.I
)
# 後続の文の冒頭に置く、関係を示す語と前を指す語
EN_OPENER = re.compile(
    r"^(?:However|Therefore|As a result|For example|For instance|Instead|In contrast"
    r"|Otherwise|Meanwhile|Conversely|By contrast|That is|In other words|Hence|Thus"
    r"|So|Because|Since|Although|While|If|When|Where|This|That|These|Those|It|They"
    r"|Such|Both|Each|Either|Neither|The same|The result|The reason)\b"
)
MIN_EN_EXAMPLES_PER_1K_WORDS = 1.2    # 人間 1.2 から 4.1、AI 0.7
MIN_EN_OPENER_RATIO = 0.19            # 人間の中央 19% から 47%、AI 13%
MAX_EN_SHORT_RATIO = 0.12             # 人間 8% から 9%、AI 17%。境界を 12% に置いた
EN_SHORT_WORDS = 8


def prose(text):
    """表、見出し、箇条書き、コードを除いた地の文を返す。"""
    text = FENCE.sub("", text)
    kept = [
        line
        for line in text.split("\n")
        if not line.lstrip().startswith(("|", "#", "-", "*", ">", "!", ":"))
    ]
    return INLINE.sub("X", LINK.sub(r"\1", "\n".join(kept)))


def doctype(path, text):
    """文書の型を返す。

    フロントマターを持たない文書は `.suikou/structure.toml` の `[paths]` で型を
    宣言しているため、そちらも読む。どちらにも無い文書は design として扱う。

    `[paths]` はディレクトリの宣言と個別のファイルの宣言が混在する。最初に一致した
    行を採ると、浅いディレクトリの宣言が深い宣言を覆い隠すため、最長の一致を採る。
    """
    match = FRONTMATTER_DOCTYPE.search(text[:400])
    if match:
        return match.group(1)
    absolute = os.path.abspath(path)
    root = absolute
    while root != os.path.dirname(root):
        root = os.path.dirname(root)
        config = os.path.join(root, ".suikou", "structure.toml")
        if not os.path.exists(config):
            continue
        relative = os.path.relpath(absolute, root)
        best = ("", "design")
        for line in open(config, encoding="utf-8"):
            entry = re.match(r'\s*"?([^"=\[]+?)"?\s*=\s*"([a-z-]+)"', line)
            if not entry:
                continue
            prefix = entry.group(1).strip().rstrip("*")
            if relative.startswith(prefix) and len(prefix) > len(best[0]):
                best = (prefix, entry.group(2))
        return best[1]
    return "design"


def is_english(path, text):
    """英語のページかどうかを返す。パスと、地の文に句点が無いことで判定する。"""
    name = os.path.basename(path)
    if name.endswith(".en.md") or f"{os.sep}en{os.sep}" in os.path.abspath(path):
        return True
    return "。" not in text


def measure_en(path, text, body):
    """英語の指標を返す。測る量は `suikou brief --lang en` が示すものである。"""
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", body) if s.strip()]
    sentences = [s for s in sentences if len(s.split()) >= 2]
    words = len(body.split())
    if not sentences or words < 150:
        return None
    # 段落の2文目以降だけを数える。段落の最初の文は前を指す必要がない
    later = []
    for paragraph in re.split(r"\n\s*\n", body):
        in_paragraph = [s.strip() for s in re.split(r"(?<=[.!?])\s+", paragraph) if s.strip()]
        later.extend(in_paragraph[1:])
    return {
        "english": True,
        "reasoning": doctype(path, text) in REASONING_DOCTYPES,
        "short_ratio": sum(1 for s in sentences if len(s.split()) <= EN_SHORT_WORDS)
        / len(sentences),
        "examples_per_1k_words": 1000 * len(EN_EXAMPLE.findall(body)) / words,
        "opener_ratio": (
            sum(1 for s in later if EN_OPENER.match(s)) / len(later) if later else 0.0
        ),
    }


def measure(path):
    text = open(path, encoding="utf-8").read()
    body = prose(text)
    if is_english(path, text):
        return measure_en(path, text, body)
    lengths = [len(s.strip()) for s in re.split(r"(?<=。)", body) if len(s.strip()) >= 4]
    chars = len(re.sub(r"\s", "", body))
    if not lengths or chars < 600:
        return None
    relations = len(RELATION.findall(body))
    return {
        "english": False,
        "reasoning": doctype(path, text) in REASONING_DOCTYPES,
        "mean_len": statistics.mean(lengths),
        "short_ratio": sum(1 for n in lengths if n <= 20) / len(lengths),
        "demonstrative_per_1k": 1000 * len(DEMONSTRATIVE.findall(body)) / chars,
        "example_ratio": len(EXAMPLE.findall(body)) / relations if relations else 0.0,
        "paraphrase_per_1k": 1000 * len(PARAPHRASE.findall(body)) / chars,
    }


def violations_en(m):
    out = []
    if m["short_ratio"] > MAX_EN_SHORT_RATIO:
        out.append(
            f"{EN_SHORT_WORDS}語以下の文 {100 * m['short_ratio']:.1f}%"
            f" > {100 * MAX_EN_SHORT_RATIO:.0f}%"
        )
    if m["opener_ratio"] < MIN_EN_OPENER_RATIO:
        out.append(
            f"関係を示す語で始まる後続の文 {100 * m['opener_ratio']:.1f}%"
            f" < {100 * MIN_EN_OPENER_RATIO:.0f}%"
        )
    if not m["reasoning"]:
        return out
    if m["examples_per_1k_words"] < MIN_EN_EXAMPLES_PER_1K_WORDS:
        out.append(
            f"例示 {m['examples_per_1k_words']:.2f}/千語"
            f" < {MIN_EN_EXAMPLES_PER_1K_WORDS}"
        )
    return out


def violations(m):
    if m["english"]:
        return violations_en(m)
    out = []
    if m["mean_len"] < MIN_SENTENCE_LEN:
        out.append(f"平均文長 {m['mean_len']:.1f}字 < {MIN_SENTENCE_LEN:.0f}字")
    if m["short_ratio"] > MAX_SHORT_RATIO:
        out.append(
            f"20字以下の文 {100 * m['short_ratio']:.1f}% > {100 * MAX_SHORT_RATIO:.0f}%"
        )
    if m["demonstrative_per_1k"] < MIN_DEMONSTRATIVE_PER_1K:
        out.append(
            f"指示詞 {m['demonstrative_per_1k']:.2f}/千字 < {MIN_DEMONSTRATIVE_PER_1K}"
        )
    if not m["reasoning"]:
        return out
    if m["example_ratio"] < MIN_EXAMPLE_RATIO:
        out.append(
            f"例示の比率 {100 * m['example_ratio']:.1f}% < {100 * MIN_EXAMPLE_RATIO:.1f}%"
        )
    if m["paraphrase_per_1k"] < MIN_PARAPHRASE_PER_1K:
        out.append(
            f"言い換え {m['paraphrase_per_1k']:.3f}/千字 < {MIN_PARAPHRASE_PER_1K}"
        )
    return out


def main(paths):
    failed = 0
    for path in paths:
        m = measure(path)
        if m is None:
            continue
        bad = violations(m)
        if bad:
            failed += 1
            print(path)
            for line in bad:
                print(f"  {line}")
    if failed:
        print(f"\n{failed}ファイルが文体の基準を外れている。")
        return 1
    print("文体の基準を満たしている。")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
