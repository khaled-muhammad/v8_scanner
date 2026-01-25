"""
Smuggling Detectors Package.

Individual detection modules for each smuggling technique.

Author: V-8 Security Research Team
"""

from .cl_te import CLTEDetector
from .te_cl import TECLDetector

__all__ = ['CLTEDetector', 'TECLDetector']
