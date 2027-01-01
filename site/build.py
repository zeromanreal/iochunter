"""Build the GitHub Pages version: python site/build.py _site"""

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/zeromanreal/iochunter"
CSP = ("default-src 'self'; connect-src 'self' https://raw.githubusercontent.com; "
       "base-uri 'none'; form-action 'none'")
CHANGES = [
    ('<meta name="viewport"', f'<meta http-equiv="Content-Security-Policy" content="{CSP}">\n'
                              '<meta name="referrer" content="no-referrer">\n<meta name="viewport"'),
    ("Defanged forms such as hxxp://evil[.]com are understood.",
     "Defanged forms such as hxxp://evil[.]com are understood. Your text never leaves this browser."),
    ("Files stay on this computer and are not kept.", "Files never leave this browser."),
    ("Checks your feeds first, then asks each service you have a key for. "
     "Those services will see what you look up.",
     "Checks your feeds and list, then links to each service's page. "
     "A service sees the indicator only if you open its link."),
    ('    <h2>Services</h2>\n    <ul id="providers" class="rows"></ul>\n',
     '    <ul id="providers" hidden></ul>\n'),
    ("Public lists of malicious indicators. They refresh on their own while iochunter is running.",
     "Press Update to load a feed into this browser. "
     f'<a href="{REPO}">The version you install</a> has five more, and refreshes them on its own.'),
    ('<div class="bar"><button class="main" id="update-all" type="button">Update all</button></div>',
     '<div hidden><button id="update-all" type="button">Update all</button></div>'),
    ("matched just like a feed.", "matched just like a feed. They are saved in this browser only."),
    ('<script src="/static/app.js">',
     '<script src="extract.js"></script>\n<script src="browser.js"></script>\n<script src="app.js">'),
    ("/static/", ""),
]


def build(target: Path):
    shutil.copytree(ROOT / "iochunter/static", target, dirs_exist_ok=True)
    shutil.copy(ROOT / "iochunter/data/tlds.txt", target)
    for name in ("extract.js", "browser.js"):
        shutil.copy(ROOT / "site" / name, target)
    page = (target / "index.html").read_text("utf-8")
    for old, new in CHANGES:
        if old not in page:
            sys.exit(f"index.html changed, so this text was not found: {old!r}")
        page = page.replace(old, new)
    (target / "index.html").write_text(page, "utf-8")


if __name__ == "__main__":
    build(Path(sys.argv[1] if len(sys.argv) > 1 else "_site"))
