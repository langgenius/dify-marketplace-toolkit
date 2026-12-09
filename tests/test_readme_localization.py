import tempfile
import unittest
from pathlib import Path

from toolkit.checks.readme import validate_readme


class LocalizedReadmeGuidanceTest(unittest.TestCase):
    root_readme = (
        "# Example plugin\n\nSource: https://github.com/example/example-plugin\n\n"
        "Setup: install the plugin. Usage: fetch a result. "
        "Credentials: none. Connection: no network required.\n"
    )
    localized_name = "README_zh_Hans.md"
    documented_path = "readme/README_zh_Hans.md"

    def check_fixture(self, root_prose="", translation_path=None):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "README.md").write_text(self.root_readme + root_prose, encoding="utf-8")
            if translation_path:
                translation = root / translation_path
                translation.parent.mkdir(parents=True, exist_ok=True)
                translation.write_text("这是一个示例插件。\n", encoding="utf-8")
            return validate_readme(root)

    def test_documented_path_passes(self):
        self.assertEqual(self.check_fixture(translation_path=self.documented_path), ([], []))

    def test_non_english_root_prose_points_to_documented_path(self):
        errors, warnings = self.check_fixture("这是一个示例插件。\n")
        self.assertEqual(len(errors), 1)
        self.assertIn("primary content must be English", errors[0])
        self.assertIn(self.documented_path, errors[0])
        self.assertEqual(warnings, [])

    def test_existing_root_filename_warning_points_to_documented_path(self):
        errors, warnings = self.check_fixture(translation_path=self.localized_name)
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn(self.documented_path, warnings[0])
