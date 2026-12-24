"""The dark shades: none is near black, each can be read, and look.js offers the same ones the style sheet has."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSS = (ROOT / "web" / "explorer.css").read_text(encoding="utf-8")
LOOK = (ROOT / "web" / "look.js").read_text(encoding="utf-8")


def variables(block: str) -> dict:
    return dict(re.findall(r"--([\w-]+):(#[0-9a-f]{6});", block))


def rule(selector: str) -> dict:
    return variables(re.search(re.escape(selector) + r" \{(.*?)\}", CSS, re.S)[1])


def light(colour: str) -> float:
    """Relative luminance, as WCAG counts it."""
    parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (p / 12.92 if p <= .04045 else ((p + .055) / 1.055) ** 2.4 for p in parts)
    return .2126 * r + .7152 * g + .0722 * b


def contrast(a: str, b: str) -> float:
    low, high = sorted((light(a), light(b)))
    return (high + .05) / (low + .05)


SHADES = {name: rule(f'[data-look="{name}"]') for name in re.findall(r'^\[data-look="(\w+)"\] \{', CSS, re.M)}
DARK = rule(":root[data-dark]")


class Shades(unittest.TestCase):
    def test_the_list_offers_each_shade(self):
        offered = re.findall(r'\["(\w+)", "\w+"\]', LOOK)
        self.assertEqual(sorted(offered), sorted(["light", *SHADES]))
        self.assertIn(re.search(r'DARK = "(\w+)"', LOOK)[1], SHADES)

    def test_pine_is_worn_until_something_is_picked(self):
        self.assertIn('DARK = "pine"', LOOK)
        self.assertIn('picked === "device" ? (night.matches ? shade : "light") : picked || DARK', LOOK)

    def test_every_shade_sets_every_colour(self):
        names = {frozenset(v) for v in SHADES.values()}
        self.assertEqual(len(names), 1)
        self.assertLessEqual(set(rule(':root, [data-look="light"]')), set(DARK) | next(iter(names)))

    def test_no_shade_is_near_black(self):
        for name, v in SHADES.items():
            for part in ("chrome", "side", "panel"):
                self.assertGreater(max(int(v[part][i:i + 2], 16) for i in (1, 3, 5)), 40, f"{name} {part}")

    def test_words_can_be_read(self):
        for name, v in SHADES.items():
            for words in ("ink", "soft", "accent"):
                for ground in ("chrome", "side", "panel", "raise", "hover", "pick"):
                    self.assertGreaterEqual(contrast(v[words], v[ground]), 4.5, f"{name}: {words} on {ground}")
            self.assertGreaterEqual(contrast(v["on-accent"], v["accent"]), 4.5, name)
            self.assertGreaterEqual(contrast("#ffffff", v["card"]), 7, name)
            self.assertGreaterEqual(contrast(DARK["high"], v["panel"]), 4.5, name)

    def test_marks_stand_out(self):
        for name, v in SHADES.items():
            for mark, colour in {**{k: DARK[k] for k in ("high", "medium", "low")}, "none": v["none"]}.items():
                for ground in ("panel", "side"):
                    self.assertGreaterEqual(contrast(colour, v[ground]), 3, f"{name}: {mark} on {ground}")

    def test_the_colours_are_set_before_anything_is_drawn(self):
        for page in ("docs/index.html", "web/review.html", "tools/offline/shell.html", "frontend/index.html"):
            head = (ROOT / page).read_text(encoding="utf-8").split("</head>")[0]
            self.assertRegex(head, r"look\.js|\{\{LOOK\}\}", page)

    def test_no_colour_waits_for_the_device_on_its_own(self):
        for name in ("explorer.css",):
            self.assertNotIn("prefers-color-scheme", (ROOT / "web" / name).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
