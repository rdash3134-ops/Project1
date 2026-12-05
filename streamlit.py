"""Streamlit entrypoint for the Phishing Email & Header Analyser.

Serves the standalone client-side HTML/CSS/JS application inside Streamlit while
preserving 100% browser-local execution (no email data is ever sent to Python
or any server) and strict CSP hashes blocking outbound network requests.
"""

from __future__ import annotations

import base64
import hashlib
import re
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# Guard against self-shadowing when the entrypoint file is named streamlit.py
_self_dir = str(BASE_DIR)
_shadow_paths = [p for p in sys.path if p in ("", _self_dir)]
for _p in _shadow_paths:
    sys.path.remove(_p)
import streamlit as st  # noqa: E402
import streamlit.components.v1 as components  # noqa: E402
for _p in reversed(_shadow_paths):
    sys.path.insert(0, _p)

_SCRIPT_TAG_RE = re.compile(
    r'<script(?:\s+defer)?\s+src="([^"]+)"></script>',
    re.IGNORECASE,
)
_STYLE_LINK_RE = re.compile(
    r'<link\s+rel="stylesheet"\s+href="([^"]+)"\s*/?>',
    re.IGNORECASE,
)
_CSP_META_RE = re.compile(
    r'<meta\s+http-equiv="Content-Security-Policy"\s+content="[^"]*"\s*/?>',
    re.IGNORECASE,
)


def _sha256_csp_token(content: str) -> str:
    digest = hashlib.sha256(content.encode("utf-8")).digest()
    b64 = base64.b64encode(digest).decode("ascii")
    return f"'sha256-{b64}'"


def _escape_inline_script(js_source: str) -> str:
    # Prevent literal "</script" inside JS strings/regexes from closing the HTML tag.
    return re.sub(r"</script", r"<\/script", js_source, flags=re.IGNORECASE)


def build_bundled_html(base_dir: Path = BASE_DIR) -> str:
    """Bundle index.html, styles/app.css, and src/**/*.js into a single inert HTML string."""
    html = (base_dir / "index.html").read_text(encoding="utf-8")

    style_hashes: list[str] = []
    script_hashes: list[str] = []

    def replace_style(match: re.Match[str]) -> str:
        rel_path = match.group(1)
        css_path = (base_dir / rel_path).resolve()
        if not css_path.is_file() or base_dir not in css_path.parents:
            return match.group(0)
        css_text = css_path.read_text(encoding="utf-8")
        style_hashes.append(_sha256_csp_token(css_text))
        return f"<style>{css_text}</style>"

    def replace_script(match: re.Match[str]) -> str:
        rel_path = match.group(1)
        js_path = (base_dir / rel_path).resolve()
        if not js_path.is_file() or base_dir not in js_path.parents:
            return match.group(0)
        js_text = _escape_inline_script(js_path.read_text(encoding="utf-8"))
        script_hashes.append(_sha256_csp_token(js_text))
        return f"<script>{js_text}</script>"

    html = _STYLE_LINK_RE.sub(replace_style, html)
    html = _SCRIPT_TAG_RE.sub(replace_script, html)

    script_src = " ".join(script_hashes) if script_hashes else "'self'"
    style_src = " ".join(style_hashes) if style_hashes else "'self'"
    csp_directives = [
        "default-src 'none'",
        f"script-src {script_src}",
        f"style-src {style_src}",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'none'",
        "form-action 'none'",
        "base-uri 'none'",
        "object-src 'none'",
    ]
    csp_meta = f'<meta http-equiv="Content-Security-Policy" content="{"; ".join(csp_directives)};">'
    html = _CSP_META_RE.sub(lambda _m: csp_meta, html, count=1)
    return html


@st.cache_data(show_spinner=False)
def get_cached_bundle() -> str:
    return build_bundled_html(BASE_DIR)


def main() -> None:
    st.set_page_config(
        page_title="Phishing Email & Header Analyser",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="collapsed",
    )

    st.markdown(
        """
        <style>
        .block-container {
            padding-top: 0.75rem;
            padding-bottom: 0.5rem;
            padding-left: 1rem;
            padding-right: 1rem;
            max-width: 1280px;
        }
        header[data-testid="stHeader"] {
            height: 2.25rem;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

    bundled_html = get_cached_bundle()
    components.html(bundled_html, height=1180, scrolling=True)


if __name__ == "__main__":
    main()
