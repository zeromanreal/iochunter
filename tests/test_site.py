"""The browser version must find exactly what the Python version finds."""

import hashlib
import json
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from iochunter import extract

ROOT = Path(__file__).parent.parent
pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")

TOKENS = """evil.com hxxps://Evil[.]com/A?b=1#f http://evil.com/a_(b) hxxp[://]a[.]b.net:8080 http://evil.com:99999/
http://u:p@evil.com:80/x http://[2001:db8::1]:8080/x ftp://1.2.3.4 fxp://evil.com http://evil.com?q=1 http://localhost/a
1.2.3.4 01.2.3.4 999.1.1.1 1.2.3.4.5 8.8.8[.]8 10.0.0.0/8 1.2.3.4/99x 192.168.1.1 203.0.113.9 100.64.0.1 224.0.0.1
2606:4700::1111 2001:DB8:0:0:1:0:0:1 fe80::1 fd00::1 2002::1 12:34:56 std::vector 2001:::1
Joe[@]evil[.]com a.b+c@sub.evil.org x(at)evil(dot)com @evil.com a@b
44d88612fea8a8f36de82e1278abb02f DA39A3EE5E6B4B0D3255BFEF95601890AFD80709 00000000000000000000000000000000
CVE-2021-44228 cve-2024-1 setup.py update[.]zip a.b.py evil[dot]com evil\\.com bücher.de şirket.com.tr _dmarc.evil.com
-x-.com os.name( %20evil.com foo.invalid e.g. evil.com. ( ) [ ] { } , ; : ! ? . - _ / @ < > " ' ` | \\ ğ 🙂 x 7""".split()


def node(code, data):
    script = f"const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));{code}"
    r = subprocess.run(["node", "-e", script], input=json.dumps(data), cwd=ROOT,
                       capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_same_results_as_python():
    rng = random.Random(7)
    texts = TOKENS + ["".join(rng.choice(TOKENS) + rng.choice(["", " ", "\n"])
                              for _ in range(rng.randint(2, 7))) for _ in range(20_000)]

    def describe(text, strict):
        return [[text[m.start:m.end], m.type, m.value, extract.defang(m.value, m.type),
                 extract.candidates(m.type, m.value), extract.is_private(m.value)]
                for m in extract.find(text, strict)]
    actual = node("""
        const E = require('./site/extract.js');
        E.setTlds(require('fs').readFileSync('iochunter/data/tlds.txt', 'utf8'));
        const describe = (t, strict) => [...E.find(t, strict)].map((m) => [t.slice(m.start, m.end), m.type,
          m.value, E.defang(m.value, m.type), E.candidates(m.type, m.value), E.isPrivate(m.value)]);
        console.log(JSON.stringify(input.map((t) => [describe(t, true), describe(t, false)])));
    """, texts)
    for text, got in zip(texts, actual, strict=True):
        assert got == [describe(text, True), describe(text, False)], text


def test_md5():
    sizes = [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000]
    got = node("""
        const B = require('./site/browser.js');
        console.log(JSON.stringify(input.map((n) => B.md5(new Uint8Array(n).map((_, i) => i * 7)))));
    """, sizes)
    assert got == [hashlib.md5(bytes(i * 7 % 256 for i in range(n))).hexdigest() for n in sizes]


def test_build(tmp_path):
    subprocess.run([sys.executable, ROOT / "site/build.py", tmp_path / "out"], check=True)
    page = (tmp_path / "out/index.html").read_text("utf-8")
    assert "/static/" not in page and "browser.js" in page
    assert (tmp_path / "out/tlds.txt").is_file()
