"""
V-8 Scanner Entry Point
"""
import sys
import asyncio
import warnings

# Suppress ResourceWarning on shutdown
warnings.filterwarnings("ignore", category=ResourceWarning)

if sys.platform == "win32":
    try:
        from asyncio.proactor_events import _ProactorBasePipeTransport
        from asyncio.base_subprocess import BaseSubprocessTransport
        from asyncio.windows_utils import PipeHandle

        _orig_fileno = PipeHandle.fileno
        def _safe_fileno(self):
            try:
                return _orig_fileno(self)
            except ValueError:
                return -1
        PipeHandle.fileno = _safe_fileno

        def _silence_transport_del(cls):
            orig_del = getattr(cls, "__del__", None)
            if orig_del:
                def safe_del(self, *args, **kwargs):
                    try:
                        orig_del(self, *args, **kwargs)
                    except Exception:
                        pass
                cls.__del__ = safe_del

        _silence_transport_del(_ProactorBasePipeTransport)
        _silence_transport_del(BaseSubprocessTransport)
    except Exception:
        pass

# Load .env before anything else 
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from src.CLI import main

if __name__ == "__main__":
    asyncio.run(main())

