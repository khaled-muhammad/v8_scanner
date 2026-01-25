"""
Build driver that runs PyInstaller programmatically via subprocess and packages the dist into a zip.
Run with the project's venv python:
  "C:/path/to/.venv/Scripts/python.exe" tools/build_pyinstaller.py
"""
import subprocess
import sys
from pathlib import Path
import shutil
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PYINSTALLER_ARGS = [
    sys.executable, '-m', 'PyInstaller',
    '--onefile', '--noconfirm', '--clean',
    '--name', 'V8-Scanner',
    '--hidden-import=bs4',
    '--hidden-import=requests',
    '--hidden-import=yara',
    # Exclude deprecated CLI modules
    '--exclude-module', 'src.cli.commands.scan',
    '--exclude-module', 'src.cli.commands.config',
    '--exclude-module', 'src.cli.commands.results',
    '--exclude-module', 'src.cli.commands.batch',
    '--exclude-module', 'src.cli.commands.template',
]

# Add data files only if present to avoid PyInstaller errors
config_example = ROOT / 'src' / 'config.example.json'
reports_dir = ROOT / 'reports'
if config_example.exists():
    PYINSTALLER_ARGS += ['--add-data', f"{config_example};src"]
else:
    print('[BUILD] Warning: src/config.example.json not found; skipping add-data for it')

if reports_dir.exists():
    PYINSTALLER_ARGS += ['--add-data', f"{reports_dir};reports"]
else:
    print('[BUILD] Notice: reports/ directory not found; skipping add-data for it')

PYINSTALLER_ARGS += [str(ROOT / 'run_cli.py')]

print('[BUILD] Running PyInstaller with:')
print(' '.join(arg for arg in PYINSTALLER_ARGS))

proc = subprocess.run(PYINSTALLER_ARGS, cwd=str(ROOT))
if proc.returncode != 0:
    print(f'[BUILD] PyInstaller failed with exit code {proc.returncode}')
    sys.exit(proc.returncode)

# After successful build, package
dist_exe = ROOT / 'dist' / 'V8-Scanner.exe'
if not dist_exe.exists():
    print('[BUILD] Expected EXE not found in dist/. Build may have failed')
    sys.exit(2)

pkg_dir = ROOT / 'dist' / 'package-8'
if pkg_dir.exists():
    shutil.rmtree(pkg_dir)
pkg_dir.mkdir(parents=True, exist_ok=True)
shutil.copy(dist_exe, pkg_dir / dist_exe.name)
# Copy readme and example config if present
if (ROOT / 'INSTALLER_README.md').exists():
    shutil.copy(ROOT / 'INSTALLER_README.md', pkg_dir)
if (ROOT / 'src' / 'config.example.json').exists():
    shutil.copy(ROOT / 'src' / 'config.example.json', pkg_dir)

zip_path = ROOT / 'dist' / f'V8-Scanner-8.zip'
if zip_path.exists():
    zip_path.unlink()

with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zf:
    for file in pkg_dir.rglob('*'):
        zf.write(file, file.relative_to(pkg_dir))

print('[BUILD] Package created at', zip_path)
print('[BUILD] Done')
