"""Check the launcher entries and their browser destinations."""

from pathlib import Path
import unittest
import xml.etree.ElementTree as ET


class ShortcutTest(unittest.TestCase):
    def test_launcher_pages(self):
        """Each launcher icon must open its own Claude page through the browser activity."""
        main = Path(__file__).resolve().parents[1] / "src/main"
        manifest = ET.parse(main / "AndroidManifest.xml")
        attr = "{http://schemas.android.com/apk/res/android}"
        pages = {}
        icons = set()
        for alias in manifest.findall("application/activity-alias"):
            self.assertEqual(alias.get(attr + "exported"), "true")
            self.assertEqual(alias.get(attr + "targetActivity"), ".OpenClaudeActivity")
            self.assertEqual(alias.find("intent-filter/action").get(attr + "name"), "android.intent.action.MAIN")
            self.assertEqual(alias.find("intent-filter/category").get(attr + "name"), "android.intent.category.LAUNCHER")
            page = alias.find(f"meta-data[@{attr}name='destination']")
            pages[alias.get(attr + "label")] = page.attrib[attr + "value"]
            icon = alias.attrib[attr + "icon"].removeprefix("@")
            self.assertTrue((main / "res" / f"{icon}.xml").is_file())
            icons.add(icon)

        self.assertEqual(len(icons), 3)
        self.assertEqual(pages, {
            "Claude New Chat": "https://claude.ai/new",
            "Claude Chats": "https://claude.ai/recents",
            "Claude Code": "https://claude.ai/code",
        })
