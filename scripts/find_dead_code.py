#!/usr/bin/env python3
"""
Dead Code Detector — Safe verification before deletion.
"""
import os
import re
from pathlib import Path

def find_imports(file_path: Path, target_module: str) -> list:
    """Find all imports of a module."""
    imports = []
    # Match 'from ... import target_module' or 'import target_module'
    patterns = [
        rf'from\s+[.\w]*{target_module}[.\w]*\s+import',
        rf'import\s+[.\w]*{target_module}',
    ]
    
    try:
        content = file_path.read_text()
        for pattern in patterns:
            matches = re.findall(pattern, content)
            imports.extend(matches)
    except:
        pass
    
    return imports

def analyze_module(module_name: str, src_dir: Path) -> dict:
    """Analyze a module for usage."""
    results = {
        'module': module_name,
        'importers': [],
        'total_imports': 0,
        'status': 'UNKNOWN'
    }
    
    # Also check the archive to see if we've already moved it
    # Search in src
    for py_file in src_dir.rglob('*.py'):
        if '__pycache__' in str(py_file):
            continue
        if module_name in str(py_file):
            continue  # Skip self
        
        imports = find_imports(py_file, module_name)
        if imports:
            results['importers'].append(str(py_file))
            results['total_imports'] += len(imports)
    
    if results['total_imports'] == 0:
        results['status'] = 'DEAD'
    elif results['total_imports'] <= 1:
        results['status'] = 'NEAR_DEAD'
    else:
        results['status'] = 'ALIVE'
    
    return results

if __name__ == '__main__':
    src_dir = Path('src')
    # List includes both suspected dead and recently integrated to see difference
    suspected_dead = [
        'auto_recovery', 'baseline_comparator', 'context_utils',
        'deprecated_utils', 'dom_differ', 'interactsh_client',
        'waf_detector', 'cve_enrichment', 'advanced_web_scanner',
        'cve_auto_update', 'network_scanner'
    ]
    
    print("=" * 60)
    print("DEAD CODE ANALYSIS REPORT")
    print("=" * 60)
    
    for module in suspected_dead:
        result = analyze_module(module, src_dir)
        status_icon = {
            'DEAD': '💀',
            'NEAR_DEAD': '⚠️',
            'ALIVE': '✅'
        }.get(result['status'], '?')
        
        print(f"\n{status_icon} {module}")
        print(f"   Status: {result['status']}")
        print(f"   Imports: {result['total_imports']}")
        if result['importers']:
            print(f"   Used by: {', '.join(result['importers'][:3])}")
