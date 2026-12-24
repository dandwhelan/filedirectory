"""docs/patterns.js must match the Python rules, and the offline page must be sound."""
import base64
import hashlib
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class StaticPatternsTest(unittest.TestCase):
    def test_patterns_js_is_up_to_date(self):
        done = subprocess.run([sys.executable, str(ROOT / "tools" / "build_static.py"), "--check"],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_offline_page_allows_only_its_own_scripts(self):
        page = (ROOT / "web" / "offline.html").read_text(encoding="utf-8")
        policy = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page).group(1)
        rules = dict(part.strip().split(" ", 1) for part in policy.split(";"))

        def sha(text):
            return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"
        scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
        self.assertEqual(len(scripts), 6)  # look.js in the head, then the five at the end
        self.assertEqual(rules["script-src"].split(), [sha(s) for s in scripts])
        self.assertEqual(rules["style-src"], sha(re.search(r"<style>(.*?)</style>", page, re.S).group(1)))
        self.assertEqual((rules["default-src"], rules["connect-src"], rules["worker-src"]), ("'none'", "'none'", "blob:"))
        # The results go in one place, in an element the browser never runs.
        self.assertEqual(page.count("@@PACK@@"), 1)
        self.assertIn('<script type="application/octet-stream" id="pack">@@PACK@@</script>', page)
        # Nothing in the page points anywhere else.
        self.assertIsNone(re.search(r"<(link|img|iframe|script\s[^>]*src)\b", page, re.I))

    def test_every_version_has_the_same_index(self):
        sys.path.insert(0, str(ROOT))
        from backend import listings, pii
        index = listings.label_index(pii.BUILTIN_PATTERNS)
        self.assertEqual({row["severity"] for row in index}, {1, 2, 3})
        self.assertTrue(all(row.get("note") or row["keywords"] for row in index))
        # The offline page carries it whole. The website puts it together from its rules.
        page = (ROOT / "web" / "offline.html").read_text(encoding="utf-8")
        line = next(x for x in page.splitlines() if x.startswith('"index": '))
        self.assertEqual(json.loads(line[9:])["rows"], index)
        rules = dict(re.findall(r'^"(\w+)": (.*?),?$', (ROOT / "docs" / "patterns.js").read_text(encoding="utf-8"), re.M))
        site = [row for key in ("patterns", "detectors", "folderDetectors") for row in json.loads(rules[key])]
        self.assertEqual([{k: row[k] for k in row if k in ("label", "category", "severity", "region", "keywords", "note")} for row in site], index)

    def test_website_copy_of_the_offline_page_matches(self):
        page = (ROOT / "web" / "offline.html").read_text(encoding="utf-8")
        text = (ROOT / "docs" / "offline.js").read_text(encoding="utf-8")
        head, tail = json.loads(text[text.index("window.JEB_OFFLINE = ") + 21:].rstrip().rstrip(";"))
        self.assertEqual(head + "@@PACK@@" + tail, page)


if __name__ == "__main__":
    unittest.main()
