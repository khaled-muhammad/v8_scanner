"""
V-8 Scanner Entry Point
"""
import sys
import asyncio

# Load .env before anything else (HACKCLUB_API_KEY, etc.)
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from src.CLI import main

if __name__ == "__main__":
    asyncio.run(main())
