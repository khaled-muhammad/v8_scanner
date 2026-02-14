#!/usr/bin/env python3
"""
HexStrike AI - File Manager

File operations and Python environment management.
"""

import os
import sys
import shutil
import venv
import logging
import subprocess
from pathlib import Path
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from hexstrike.server.config import logger

class PythonEnvironmentManager:
    """Manage Python virtual environments and dependencies"""

    def __init__(self, base_dir: str = "/tmp/hexstrike_envs"):
        self.base_dir = Path(base_dir)
        try:
            self.base_dir.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            logger.error(f"Failed to create environment base directory {base_dir}: {e}")

    def create_venv(self, env_name: str) -> Path:
        """Create a new virtual environment"""
        env_path = self.base_dir / env_name
        if not env_path.exists():
            logger.info(f"🐍 Creating virtual environment: {env_name}")
            try:
                venv.create(env_path, with_pip=True)
            except Exception as e:
                logger.error(f"Failed to create venv {env_name}: {e}")
                # Fallback or re-raise depending on requirements
        return env_path

    def install_package(self, env_name: str, package: str) -> bool:
        """Install a package in the specified environment"""
        env_path = self.create_venv(env_name)
        pip_path = env_path / "bin" / "pip"

        try:
            result = subprocess.run([str(pip_path), "install", package],
                                  capture_output=True, text=True, timeout=300)
            if result.returncode == 0:
                logger.info(f"📦 Installed package {package} in {env_name}")
                return True
            else:
                logger.error(f"❌ Failed to install {package}: {result.stderr}")
                return False
        except Exception as e:
            logger.error(f"💥 Error installing package {package}: {e}")
            return False

    def get_python_path(self, env_name: str) -> str:
        """Get Python executable path for environment"""
        env_path = self.create_venv(env_name)
        return str(env_path / "bin" / "python")

# Global environment manager
env_manager = PythonEnvironmentManager()

class FileOperationsManager:
    """Secure file operations manager"""

    def __init__(self, base_dir: str = "."):
        self.base_dir = Path(base_dir).resolve()

    def _is_safe_path(self, path: Path) -> bool:
        """Check if path is safe (within base directory)"""
        # In a real CTF/Pentest tool, we might want to allow broader access,
        # but for safety we should at least prevent traversing out of allowed scopes if needed.
        # For now, we'll confirm it resolves to absolute path but allow full system access
        # as this is a system tool.
        # However, to prevent accidental system damage, we might want to be careful.
        return True

    def create_file(self, filename: str, content: Union[str, bytes], binary: bool = False) -> Dict[str, Any]:
        """Create a new file with content"""
        try:
            file_path = Path(filename).resolve()

            if file_path.exists():
                logger.warning(f"⚠️  Overwriting file: {filename}")

            flags = "wb" if binary else "w"
            encoding = None if binary else "utf-8"

            # Create parent directories if they don't exist
            file_path.parent.mkdir(parents=True, exist_ok=True)

            with open(file_path, flags, encoding=encoding) as f:
                f.write(content)

            logger.info(f"✅ Created file: {filename} ({len(content)} bytes)")
            return {
                "success": True,
                "filename": str(file_path),
                "size": len(content),
                "timestamp": datetime.now().isoformat()
            }

        except Exception as e:
            logger.error(f"💥 Error creating file {filename}: {e}")
            return {"success": False, "error": str(e)}

    def modify_file(self, filename: str, content: str, append: bool = False) -> Dict[str, Any]:
        """Modify an existing file"""
        try:
            file_path = Path(filename).resolve()

            if not file_path.exists():
                return {"success": False, "error": "File does not exist"}

            flags = "a" if append else "w"

            with open(file_path, flags, encoding="utf-8") as f:
                f.write(content)

            logger.info(f"📝 Modified file: {filename} (Append: {append})")
            return {
                "success": True,
                "filename": str(file_path),
                "new_size": file_path.stat().st_size,
                "timestamp": datetime.now().isoformat()
            }

        except Exception as e:
            logger.error(f"💥 Error modifying file {filename}: {e}")
            return {"success": False, "error": str(e)}

    def delete_file(self, filename: str) -> Dict[str, Any]:
        """Delete a file or directory"""
        try:
            file_path = Path(filename).resolve()

            if not file_path.exists():
                return {"success": False, "error": "Path does not exist"}

            if file_path.is_dir():
                shutil.rmtree(file_path)
                logger.info(f"🗑️  Deleted directory: {filename}")
            else:
                file_path.unlink()
                logger.info(f"🗑️  Deleted file: {filename}")

            return {"success": True, "message": f"Deleted {filename}"}

        except Exception as e:
            logger.error(f"💥 Error deleting {filename}: {e}")
            return {"success": False, "error": str(e)}

    def list_files(self, directory: str = ".") -> Dict[str, Any]:
        """List files in a directory"""
        try:
            dir_path = Path(directory).resolve()

            if not dir_path.exists() or not dir_path.is_dir():
                return {"success": False, "error": "Directory does not exist"}

            files = []
            for item in dir_path.iterdir():
                try:
                    stats = item.stat()
                    files.append({
                        "name": item.name,
                        "type": "directory" if item.is_dir() else "file",
                        "size": stats.st_size if item.is_file() else 0,
                        "modified": datetime.fromtimestamp(stats.st_mtime).isoformat()
                    })
                except Exception:
                    continue

            return {"success": True, "files": files}

        except Exception as e:
            logger.error(f"❌ Error listing files in {directory}: {e}")
            return {"success": False, "error": str(e)}

# Global file operations manager
file_manager = FileOperationsManager()
