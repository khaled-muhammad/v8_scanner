"""
Unit tests for text utilities (src/utils/text_utils.py).
These tests verify the correct handling of text encoding, emoji removal,
and safe text output functionality.
"""

import unittest

from src.utils.text_utils import (
    ensure_printable_ascii,
    format_safe_message,
    remove_emojis,
    safe_console_output,
)


class TestTextUtils(unittest.TestCase):
    """Test cases for text_utils module."""

    def test_ensure_printable_ascii(self):
        """Test conversion of text to printable ASCII."""
        # Test basic ASCII
        self.assertEqual(ensure_printable_ascii("Hello World"), "Hello World")

        # Test non-ASCII characters
        self.assertEqual(ensure_printable_ascii("Café"), "Caf?")

        # Test emojis
        self.assertEqual(ensure_printable_ascii("Hello 🌍"), "Hello ?")

        # Test None input
        self.assertEqual(ensure_printable_ascii(None), "")

    def test_remove_emojis(self):
        """Test removal of emoji characters from text."""
        # Test text with emojis
        self.assertEqual(
            remove_emojis("Hello 🌍! How are you? 😊"), "Hello ! How are you? "
        )

        # Test text without emojis
        self.assertEqual(remove_emojis("Hello World"), "Hello World")

        # Test emoji-only text
        self.assertEqual(remove_emojis("🌍😊🎉"), "")

        # Test None input
        self.assertEqual(remove_emojis(None), "")

    def test_format_safe_message(self):
        """Test safe formatting of messages."""
        # Test basic formatting
        self.assertEqual(format_safe_message("Hello %s", "World"), "Hello World")

        # Test with multiple args
        self.assertEqual(
            format_safe_message("%s %s!", "Hello", "World"), "Hello World!"
        )

        # Test with kwargs
        self.assertEqual(
            format_safe_message(
                "%(greeting)s %(target)s!", greeting="Hello", target="World"
            ),
            "Hello World!",
        )

        # Test with problematic content
        self.assertEqual(format_safe_message("Hello %s", "🌍"), "Hello ?")

    def test_safe_console_output(self):
        """Test safe console output function."""
        # This is primarily a functional test as the actual output depends on the console
        # We just verify it doesn't throw exceptions

        # Test with ASCII
        result = safe_console_output("Hello World")
        self.assertTrue(result)

        # Test with non-ASCII
        result = safe_console_output("Café")
        self.assertTrue(result)

        # Test with emojis
        result = safe_console_output("Hello 🌍")
        self.assertTrue(result)


if __name__ == "__main__":
    unittest.main()
