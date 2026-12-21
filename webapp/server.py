# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The HTTP half: routes in, bytes out, and nothing else.

Bound to loopback by default, and the default is the point. This reads a registry and it
writes: an approval, a correction routed to the artefact that produced a verdict, and what
a reviewer established by investigating. A
default of `0.0.0.0` would publish both - the material a build machine holds and the
ability to record a human act on somebody else's behalf. `--bind` takes an address for anyone who has decided otherwise
deliberately.

`python -m webapp.server`, or `just review`.

Usage:
    python -m webapp.server [--bind 127.0.0.1] [--port 8931]
      env: AAA_REGISTRY (default: registry), AAA_RUNS (default: runs)
"""

from __future__ import annotations

import argparse
import http.server
import re
import urllib.parse

from . import approve, compare, correct, data, finding, glossary, i18n, render

DEFAULT_BIND = "127.0.0.1"
DEFAULT_PORT = 8931

# The artefacts a page links to instead of pretty-printing. Named rather than
# derived from the URL: a route that served whatever filename it was handed would
# serve `manifest.json` of any run and, one traversal later, anything else.
SERVED = {
    "normalized.spdx.json": "application/json",
    "openvex.json": "application/json",
    "metrics.json": "application/json",
    "manifest.json": "application/json",
}

RUN = r"(?P<run_id>[A-Za-z0-9][A-Za-z0-9._-]*)"


def _index(query):
    entries = data.builds()
    known = {run_id for entry in entries for run_id in entry["runs"]}
    orphans = [run_id for run_id in data.run_ids() if run_id not in known]
    return 200, "text/html; charset=utf-8", render.index(entries, orphans)


def _sbom(query, run_id):
    current = data.run(run_id)
    return (
        200,
        "text/html; charset=utf-8",
        render.sbom(current, query.get("purpose", ["install"])[0]),
    )


def _vex(query, run_id):
    current = data.run(run_id)
    status = query.get("status", ["not_affected,under_investigation"])[0]
    return 200, "text/html; charset=utf-8", render.vex(current, status)


def _vex_conformance(query, run_id):
    return 200, "text/html; charset=utf-8", render.vex_conformance(data.run(run_id))


def _spdx_validation(query, run_id):
    return 200, "text/html; charset=utf-8", render.spdx_validation(data.run(run_id))


def _compare(query, run_id):
    """Read-only, so a GET. It shells `tools.sbom.compare`, which writes nothing."""
    current = data.run(run_id)
    pairs = compare.pairs(current)
    chosen = query.get("pair", [""])[0]
    result = (
        compare.run_comparison(pairs[chosen]["left"], pairs[chosen]["right"])
        if chosen in pairs
        else None
    )
    return (
        200,
        "text/html; charset=utf-8",
        render.compare_page(current, pairs, chosen, result),
    )


def _queue(query, run_id):
    return 200, "text/html; charset=utf-8", render.queue(data.run(run_id))


def _record(query, run_id, component, cve):
    current = data.run(run_id)
    return (
        200,
        "text/html; charset=utf-8",
        render.record(current, current.record(component, cve)),
    )


def _packages(query, run_id):
    current = data.run(run_id)
    return (
        200,
        "text/html; charset=utf-8",
        render.packages(current, query.get("component", [""])[0]),
    )


def _glossary(query):
    return 200, "text/html; charset=utf-8", render.glossary_page()


def _artefact(query, run_id, name):
    current = data.run(run_id)
    if name not in SERVED:
        raise data.NotFound(
            i18n.t("{name} is not one of the artefacts this route serves").format(
                name=name
            )
        )
    path = current.path / name
    if not path.exists():
        raise data.NotFound(i18n.t("{run} has no {name}").format(run=run_id, name=name))
    return 200, SERVED[name], path.read_bytes()


def _approve(form, run_id):
    current = data.run(run_id)
    claimed = {
        tuple(value.split("|", 1))
        for value in form.get("statement", [])
        if "|" in value
    }
    result = approve.approve(
        current, form.get("approved_by", [""])[0], claimed
    )
    # 200 either way: the page itself reports what happened, and a refusal is an
    # answer rather than a broken request. The status a caller cares about is in
    # `approved`, which the page states in words.
    return 200, "text/html; charset=utf-8", render.queue(current, result)


def _generations(query, run_id):
    return 200, "text/html; charset=utf-8", render.generations(data.run(run_id))


def _finding(form, run_id):
    """What a reviewer established, recorded as an input.

    Answered with the record page: a finding is evidence about that record, and the page is
    where the rest of the evidence already is.
    """
    current = data.run(run_id)
    justification, _, evidence_id = form.get("pair", [""])[0].partition("|")
    component = form.get("component", [""])[0]
    cve = form.get("cve", [""])[0]
    result = finding.record(
        current, component, cve, justification, evidence_id,
        form.get("confirmed", ["true"])[0] == "true",
        form.get("statement", [""])[0],
        form.get("looked_at", [""])[0],
        form.get("by", [""])[0],
    )
    item = current.record(component, cve)
    return 200, "text/html; charset=utf-8", render.record(current, item, finding=result)


def _correct(form, run_id):
    """A reviewer's disagreement, routed to the artefact that produced the verdict.

    Answered with the record page it came from: the outcome belongs beside the record it is
    about, and a reviewer reading "recorded, not applied" needs the evidence still in front
    of them.
    """
    current = data.run(run_id)
    result = correct.route(
        current,
        form.get("target", [""])[0],
        form.get("detail", [""])[0],
        form.get("by", [""])[0],
    )
    item = current.record(form.get("component", [""])[0], form.get("cve", [""])[0])
    # 200 either way, as for an approval: a refusal is an answer the page states in words.
    return 200, "text/html; charset=utf-8", render.record(current, item, result)


GET_ROUTES = [
    (re.compile(r"^/$"), _index),
    (re.compile(r"^/glossary$"), _glossary),
    (re.compile(rf"^/run/{RUN}/sbom$"), _sbom),
    (re.compile(rf"^/run/{RUN}/vex$"), _vex),
    (re.compile(rf"^/run/{RUN}/vex-conformance$"), _vex_conformance),
    (re.compile(rf"^/run/{RUN}/spdx-validation$"), _spdx_validation),
    (re.compile(rf"^/run/{RUN}/compare$"), _compare),
    (re.compile(rf"^/run/{RUN}/queue$"), _queue),
    (re.compile(rf"^/run/{RUN}/generations$"), _generations),
    (re.compile(rf"^/run/{RUN}/packages$"), _packages),
    (
        re.compile(rf"^/run/{RUN}/record/(?P<component>[^/]+)/(?P<cve>[^/]+)$"),
        _record,
    ),
    (re.compile(rf"^/run/{RUN}/(?P<name>[A-Za-z0-9._-]+\.json)$"), _artefact),
]

POST_ROUTES = [
    (re.compile(rf"^/run/{RUN}/approve$"), _approve),
    (re.compile(rf"^/run/{RUN}/correct$"), _correct),
    (re.compile(rf"^/run/{RUN}/finding$"), _finding),
]


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "aaa-review"
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802 - http.server's spelling
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        self._set_language(query)
        for pattern, view in GET_ROUTES:
            match = pattern.match(urllib.parse.unquote(parsed.path))
            if match:
                self._dispatch(view, query, match)
                return
        self._not_found(parsed.path)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        # The language of a POST comes from its URL or the cookie, never from the
        # form: the form carries what a reviewer approved or corrected, and nothing else.
        self._set_language(urllib.parse.parse_qs(parsed.query))
        for pattern, view in POST_ROUTES:
            match = pattern.match(urllib.parse.unquote(parsed.path))
            if match:
                self._dispatch(view, form, match)
                return
        self._not_found(parsed.path)

    def _not_found(self, path: str) -> None:
        self._send(
            404,
            "text/html; charset=utf-8",
            render.error(i18n.t("no route for {path}").format(path=path), 404),
        )

    def _set_language(self, query) -> None:
        """This request's language and path, for `i18n` and for the switch link.

        The glossary's used-terms set is reset here too. Both live in `ContextVar`s and
        a thread is reused between requests, so without this a term marked on one page
        would emit its popover on the next.
        """
        self.language = i18n.wanted(query, self.headers.get("Cookie"))
        self.explicit = (query.get("lang") or [""])[0] in i18n.LANGUAGES
        i18n.LANG.set(self.language)
        i18n.PATH.set(self.path)
        glossary.USED.set(frozenset())

    def _dispatch(self, view, query, match) -> None:
        try:
            status, kind, body = view(query, **match.groupdict())
        except data.NotFound as absent:
            status, kind, body = 404, "text/html; charset=utf-8", render.error(str(absent), 404)
        self._send(status, kind, body)

    def _send(self, status: int, kind: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        # Remembered only when a reader asked, so a shared link in one language does
        # not silently repaint the next visit. Loopback and same-site: this cookie
        # names a language and nothing else.
        if getattr(self, "explicit", False):
            self.send_header(
                "Set-Cookie",
                f"{i18n.COOKIE}={self.language}; Path=/; Max-Age=31536000; "
                "SameSite=Strict",
            )
        # Nothing here is loaded from anywhere else and nothing should embed it.
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)


def serve(bind: str, port: int) -> http.server.ThreadingHTTPServer:
    return http.server.ThreadingHTTPServer((bind, port), Handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bind",
        default=DEFAULT_BIND,
        help="loopback by default: this reads a registry and writes approvals, and "
        "publishing either was never asked for (default: %(default)s)",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args(argv)

    httpd = serve(args.bind, args.port)
    host, port = httpd.server_address[:2]
    print(f"review pages on http://{host}:{port}/")
    print(f"  registry {data.registry_dir()}")
    print(f"  runs     {data.runs_dir()}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
