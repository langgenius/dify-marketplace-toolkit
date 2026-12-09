"""README prose validation must not count sample data inside code fences."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from toolkit.checks.readme import validate_readme


class ReadmeFenceTests(unittest.TestCase):
    def assert_prose_errors(self, body: str, count: int) -> None:
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "README.md").write_text(
                "Source: https://github.com/example/plugin\n"
                "Setup: install the package. Usage: call the endpoint with an API key.\n\n"
                + body,
                encoding="utf-8",
            )
            errors, warnings = validate_readme(directory)
            if count:
                self.assertEqual(len(errors), 1)
                self.assertIn(f"found {count} CJK characters", errors[0])
            else:
                self.assertEqual(errors, [])
            self.assertEqual(warnings, [])

    def test_json_example_with_tilde_or_backtick_fences(self):
        for fence in ("~~~", "```"):
            with self.subTest(fence=fence):
                self.assert_prose_errors(f'{fence}json\n{{"message":"你好"}}\n{fence}\n', 0)

    def test_prose_after_fence_is_still_checked(self):
        self.assert_prose_errors("~~~\n样例\n~~~\n中文\n", 2)

    def test_shorter_fence_and_other_marker_do_not_close_block(self):
        self.assert_prose_errors("~~~~\n~~~\n````\n样例\n~~~~\n中文\n", 2)

    def test_indented_fence_with_longer_closing_run(self):
        self.assert_prose_errors("   ~~~json\n样例\n  ~~~~~  \n中文\n", 2)

    def test_inline_backticks_do_not_hide_prose(self):
        self.assert_prose_errors("Prose with ```中文``` inline.\n", 2)

    def test_unclosed_fence_extends_to_end_of_document(self):
        self.assert_prose_errors("~~~json\n样例\n", 0)
