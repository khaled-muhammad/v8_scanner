"""
Request Fragmenter Configuration and Models
"""
from enum import Enum
from dataclasses import dataclass, field
from typing import List, Dict, Any

class FragmentationStrategy(Enum):
    PARAMETER_CHAINING = "parameter"
    COOKIE_BASED = "cookie"
    HEADER_SMUGGLING = "header"

@dataclass
class FragmentationConfig:
    fragment_size: int = 4
    max_fragments: int = 10
    use_encoding: bool = True

@dataclass
class FragmentationResult:
    fragments: List[str]
    metadata: Dict[str, Any]
    reconstruction_code: str = ""
