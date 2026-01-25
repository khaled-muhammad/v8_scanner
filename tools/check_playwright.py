"""Small smoke-test to verify that Playwright and browsers are installed.

Usage: python tools/check_playwright.py
"""
import sys
import traceback

def main():
    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:
        print("Playwright package not importable:", e)
        return 2

    try:
        with sync_playwright() as p:
            print("Playwright installed. Available browsers:", list(p.browsers.keys()) if hasattr(p, 'browsers') else "unknown")
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto("https://example.com", timeout=15000)
            title = page.title()
            print("Launched chromium headless, page title:", title)
            browser.close()
        return 0
    except Exception:
        traceback.print_exc()
        return 3

if __name__ == '__main__':
    sys.exit(main())
