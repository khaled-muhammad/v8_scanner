"""
Text utilities for V8 Scanner.
This module contains functions for handling text encoding, emoji, and other text-related operations.
"""

import logging
import re
import sys

logger = logging.getLogger(__name__)


def ensure_printable_ascii(text):
    """
    Convert text to printable ASCII, removing or replacing problematic characters.

    Args:
        text (str): Input text that may contain non-ASCII characters

    Returns:
        str: ASCII-compatible version of the text
    """
    if text is None:
        return ""

    try:
        # Try to decode as UTF-8
        return text.encode('utf-8', errors='ignore').decode('utf-8')
    except (UnicodeDecodeError, AttributeError) as e:
        # Fallback to ASCII if UTF-8 fails
        logger.debug(f"Failed to ensure UTF-8: {e}. Falling back to ASCII.")
        try:
            return str(text).encode('ascii', errors='ignore').decode('ascii')
        except Exception as e:
            logger.warning(f"Failed to ensure printable text: {e}. Returning empty string.")
            return ""
    except Exception as e:
        logger.warning(f"Text encoding error: {e}")
        return re.sub(r"[^\x00-\x7F]+", "?", str(text))


def format_safe_message(message, *args, **kwargs):
    """
    Format a message with safe handling of encoding issues.

    Args:
        message (str): Message template
        *args, **kwargs: Arguments for string formatting

    Returns:
        str: Safely formatted message
    """
    try:
        # Try normal string formatting first
        if args or kwargs:
            if args:
                formatted = message % args
            else:
                formatted = message % kwargs
        else:
            formatted = message

        # Ensure the result is printable
        return ensure_printable_ascii(formatted)
    except Exception as e:
        logger.warning(f"Message formatting error: {e}")
        # Fall back to simple concatenation of all parts
        parts = [str(message)] + [str(arg) for arg in args]
        return " ".join(ensure_printable_ascii(part) for part in parts)


def safe_console_output(text):
    """
    Print text to console with safe handling for different terminal encodings.

    Args:
        text (str): Text to print

    Returns:
        bool: Success status
    """
    try:
        # Try direct print first
        print(text)
        return True
    except UnicodeEncodeError:
        # Try with the console's encoding
        try:
            encoding = sys.stdout.encoding or "utf-8"
            print(text.encode(encoding, errors="replace").decode(encoding))
            return True
        except Exception:
            # Last resort: ASCII only
            try:
                print(ensure_printable_ascii(text))
                return True
            except Exception as e2:
                logger.error(f"Failed to print to console: {e2}")
                return False


def remove_emojis(text):
    """
    Remove emoji characters from text.

    Args:
        text (str): Input text that may contain emojis

    Returns:
        str: Text with emojis removed
    """
    if not text:
        return ""

    try:
        # Unicode ranges for emojis
        emoji_pattern = re.compile(
            "["
            "\U0001f600-\U0001f64f"  # emoticons
            "\U0001f300-\U0001f5ff"  # symbols & pictographs
            "\U0001f680-\U0001f6ff"  # transport & map symbols
            "\U0001f700-\U0001f77f"  # alchemical symbols
            "\U0001f780-\U0001f7ff"  # geometric shapes
            "\U0001f800-\U0001f8ff"  # supplemental arrows
            "\U0001f900-\U0001f9ff"  # supplemental symbols
            "\U0001fa00-\U0001fa6f"  # chess symbols
            "\U0001fa70-\U0001faff"  # symbols and pictographs extended-A
            "\U00002702-\U000027b0"  # dingbats
            "\U000024c2-\U0001f251"
            "]+",
            flags=re.UNICODE,
        )
        return emoji_pattern.sub(r"", text)
    except Exception as e:
        logger.warning(f"Error removing emojis: {e}")
        return ensure_printable_ascii(text)


def safe_log(logger, level, msg, *args, **kwargs):
    """
    Log a message with safe encoding handling.

    Args:
        logger: Logger instance
        level: Log level (e.g., logging.INFO)
        msg: Message to log
        *args, **kwargs: Arguments for message formatting
    """
    try:
        safe_msg = format_safe_message(msg, *args, **kwargs)
        logger.log(level, safe_msg)
    except Exception as e:
        fallback_msg = f"LOGGING ERROR: Failed to log message safely: {e}"
        try:
            logger.error(fallback_msg)
        except Exception as e:  # noqa: BLE001
            print(ensure_printable_ascii(fallback_msg))

