"""
The benchmarks validate the models against the published results that the unit tests use: this puts the folder of
``tests/unit/cipher_modules/published_results.py`` on the path, so that they import it as ``published_results``.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unit" / "cipher_modules"))
