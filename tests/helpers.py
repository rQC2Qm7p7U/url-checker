from __future__ import annotations

import atexit
import os
import shutil
import tempfile

# В модульных тестах отключаем фоновые сетевые запросы и изолируем DATA_DIR во временной папке
# (чтобы прогон тестов никогда не создавал секреты/БД внутри каталога проекта)
os.environ.setdefault("URL_CHECKER_DISABLE_AUTO_FEEDS", "1")
if "URL_CHECKER_DATA_DIR" not in os.environ:
    _TEST_DATA_DIR = tempfile.mkdtemp(prefix="urlchecker-unittest-")
    os.environ["URL_CHECKER_DATA_DIR"] = _TEST_DATA_DIR
    atexit.register(lambda: shutil.rmtree(_TEST_DATA_DIR, ignore_errors=True))

from backend.analyzers.dom_analyzer import analyze_dom
from backend.analyzers.js_analyzer import analyze_js
from backend.analyzers.scorer import compute_contextual_risk
from backend.analyzers.url_analyzer import analyze_url
from backend.analyzers.web3_analyzer import analyze_web3
from backend.unpacker import unpack_content


def run_static_pipeline(url: str, html: str, scripts: list[str] | None = None):
    scripts_list = scripts or []
    unpack_res = unpack_content(url, html, scripts_list)
    url_res = analyze_url(url, url, [url])
    dom_res = analyze_dom(
        url,
        html,
        unpack_res.unpacked_fragments,
        scripts_list,
        url_res.is_trusted_domain,
    )
    js_res = analyze_js(
        html,
        scripts_list,
        unpack_res.unpacked_fragments,
        url_res.is_trusted_domain,
    )
    web3_res = analyze_web3(
        html,
        scripts_list,
        unpack_res.unpacked_fragments,
        url_res.is_trusted_domain,
    )
    score, verdict, summary, findings = compute_contextual_risk(
        url_res=url_res,
        dom_res=dom_res,
        js_res=js_res,
        web3_res=web3_res,
        unpack_res=unpack_res,
        html_was_inspected=bool(html.strip() or scripts_list or unpack_res.unpacked_fragments),
    )
    return score, verdict, summary, {f.id for f in findings}
