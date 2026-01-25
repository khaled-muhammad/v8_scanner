"""
Profile Management Module
"""

import os
import json
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class ProfileManager:
    def __init__(self, base_dir: str):
        self.profiles_dir = os.path.join(base_dir, "profiles")
        os.makedirs(self.profiles_dir, exist_ok=True)

    def save(self, name: str, config_data: Dict[str, Any]):
        path = os.path.join(self.profiles_dir, f"{name}.json")
        with open(path, 'w') as f:
            json.dump(config_data, f, indent=2)
        return path

    def load(self, name: str) -> Dict[str, Any]:
        path = os.path.join(self.profiles_dir, f"{name}.json")
        if not os.path.exists(path):
            return {}
        with open(path, 'r') as f:
            return json.load(f)

    def list_all(self) -> List[str]:
        return [f[:-5] for f in os.listdir(self.profiles_dir) if f.endswith(".json")]

    def delete(self, name: str):
        path = os.path.join(self.profiles_dir, f"{name}.json")
        if os.path.exists(path):
            os.remove(path)
            return True
        return False
