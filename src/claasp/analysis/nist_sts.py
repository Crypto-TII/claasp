# ****************************************************************************
# Copyright 2023 Technology Innovation Institute
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
# ****************************************************************************


"""
Pure Python implementation of NIST Statistical Test Suite (STS)

This module implements the 15 statistical tests from the NIST Special Publication 800-22
for testing randomness of binary sequences.

Reference:
    A Statistical Test Suite for Random and Pseudorandom Number Generators for Cryptographic Applications
    NIST Special Publication 800-22 Revision 1a (April 2010)
    https://csrc.nist.gov/publications/detail/sp/800-22/rev-1a/final

EXAMPLES::

    >>> from claasp.analysis.nist_sts import NISTTests
    >>> import numpy as np
    >>> np.random.seed(42)
    >>> random_bytes = np.random.randint(0, 256, size=1000, dtype=np.uint8)
    >>> result = NISTTests.frequency_test(random_bytes)
    >>> bool(0.0 <= result['p_value'] <= 1.0)
    True
    >>> ascii_bits = "10110010" * 1000
    >>> binary_array = np.array([int(b) for b in ascii_bits], dtype=np.uint8)
    >>> result = NISTTests.block_frequency_test(binary_array, block_size=64)
    >>> bool(0.0 <= result['p_value'] <= 1.0)
    True
    >>> sequences = [np.random.randint(0, 2, 1000, dtype=np.uint8) for _ in range(5)]
    >>> results = NISTTests.run_all_tests(sequences, test_names=['frequency', 'runs'])
    >>> len(results['tests']) >= 2
    True

Summary of input format support:

1. **Byte-oriented (packed binary)**: Most efficient format

   - bytes, bytearray: ``b'\\xA5\\x3F...'``
   - numpy array of uint8 (0-255): ``np.array([165, 63, ...], dtype=np.uint8)``
   - Bits extracted in big-endian order (MSB first)
   - **Important**: For testing, use cryptographic-quality random data or actual
     primitive output. numpy.random.randint() is deterministic and may produce
     sequences with detectable patterns for large sample sizes (>100KB).

2. **ASCII format (one bit per byte)**:

   - String of '0' and '1' characters: ``"10110010..."``
   - Convert to binary array: ``np.array([int(b) for b in string], dtype=np.uint8)``
   - Or list comprehension: ``np.array(list(map(int, string)), dtype=np.uint8)``

3. **Binary array (preprocessed)**:

   - numpy array of 0s and 1s: ``np.array([1,0,1,1,0,0,1,0], dtype=np.uint8)``
   - This format is used internally and passed through unchanged

**Note on sample size**: NIST recommends testing sequences of at least 100,000 bits.
Larger samples (1 million+ bits) provide more statistical power but require
higher-quality random sources to avoid false failures.
"""

from __future__ import annotations

import math
from concurrent.futures import ProcessPoolExecutor
from importlib import import_module
from typing import Any, ClassVar, Optional


class _ScientificDependency:
    """Defer optional imports while leaving the legacy calculations intact."""

    def __init__(self, module: str, attribute: str | None = None):
        self.module = module
        self.attribute = attribute

    def _load(self) -> Any:
        module = import_module(self.module)
        return module if self.attribute is None else getattr(module, self.attribute)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._load(), name)

    def __call__(self, *args, **kwargs) -> Any:
        return self._load()(*args, **kwargs)


np = _ScientificDependency("numpy")
spc = _ScientificDependency("scipy.special")
fft = _ScientificDependency("scipy.fft", "fft")
norm = _ScientificDependency("scipy.stats", "norm")

__all__ = ["NISTTests", "parse_nist_stats", "parse_final_analysis_report"]

# Per-process copy of the sequences and options used by parallel test families.
_WORKER_STATE: dict[str, Any] = {}


def _init_nist_worker(sequences, options):
    """Share the input once per worker process instead of once per test family."""
    _WORKER_STATE["sequences"] = sequences
    _WORKER_STATE["options"] = options


def _run_nist_test_family(test_name):
    """Run one test family serially inside a worker process."""
    return NISTTests.run_all_tests(
        _WORKER_STATE["sequences"], test_names=[test_name], **_WORKER_STATE["options"]
    )


def _validate_max_workers(max_workers):
    """Reject worker counts that are not positive integers."""
    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1:
        raise ValueError("max_workers must be a positive integer")


def _run_test_families_in_parallel(sequences, test_names, options, max_workers):
    """Run independent test families in worker processes and merge them in input order."""
    results = {
        "tests": [],
        "num_sequences": len(sequences),
        "alpha": options["alpha"],
        "detailed_results": {},
    }
    with ProcessPoolExecutor(
        max_workers=max_workers, initializer=_init_nist_worker, initargs=(sequences, options)
    ) as executor:
        for family_result in executor.map(_run_nist_test_family, test_names):
            results["tests"].extend(family_result["tests"])
            results["detailed_results"].update(family_result["detailed_results"])
    return results


class NISTTests:
    """
    Implementation of NIST Statistical Test Suite in pure Python.

    This class provides all 15 statistical tests specified in NIST SP 800-22rev1a.

    All test methods support two input formats:
    1. Binary array: numpy array of 0s and 1s (uint8)
    2. Packed bytes: bytes, bytearray, or list of integers (0-255)

    For packed bytes, bits are extracted in big-endian order (MSB first).

    EXAMPLES::

        >>> result = NISTTests.frequency_test(bytes([0b10101010] * 128))
        >>> float(result["p_value"]), result["passed"]
        (1.0, True)
    """

    _TEMPLATE_CACHE: ClassVar[dict[int, list]] = {}

    @staticmethod
    def _normalize_test_option_list(tests, strict=False):
        """
        Validate and normalize the 15-character test-selection mask.

        INPUT:

        - ``tests`` -- **str**; string of '0' and '1'. Should be 15 characters for strict mode, but can be shorter (padded with '0') or longer (truncated) if strict=False.
        - ``strict`` -- **bool**; when ``True``, require exactly 15 characters.

        OUTPUT:

        - **str**; validated test mask (exactly 15 characters).
        """
        if tests is None:
            return "111111111111111"
        option = str(tests)
        if any(ch not in "01" for ch in option):
            raise ValueError("tests parameter must contain only '0' or '1' characters")
        if strict:
            if len(option) != 15:
                raise ValueError(
                    "tests parameter must be exactly 15 characters (e.g., '111111111111111')"
                )
            return option
        if len(option) < 15:
            return option.ljust(15, "0")
        return option[:15]

    @staticmethod
    def _build_report_row(test_entry, test_id, display_name):
        """
        Build a report-row dict from a run_all_tests test entry.

        INPUT:

        - ``test_entry`` -- **dict**; entry from ``results['tests']``.
        - ``test_id`` -- **int**; numeric identifier used in report output.
        - ``display_name`` -- **str**; NIST-style test name for reporting.

        OUTPUT:

        - **dict**; row with report fields used by higher-level wrappers.
        """
        row = {
            "test_id": test_id,
            "test_name": display_name,
            "passed": bool(test_entry.get("passed", False)),
            "p-value": float(test_entry.get("uniformity_p_value", 0.0))
            if test_entry.get("uniformity_p_value") is not None
            else 0.0,
            "passed_seqs": int(test_entry.get("passed_sequences", 0)),
            "total_seqs": int(test_entry.get("total_sequences", 0)),
            "passed_proportion": float(test_entry.get("proportion", 0.0)),
        }
        for i in range(10):
            row[f"C{i + 1}"] = "0"
        return row

    @staticmethod
    def _test_name_map():
        """Return the canonical test name ordering used by the option mask."""
        return [
            "frequency",
            "block_frequency",
            "cumulative_sums",
            "runs",
            "longest_run",
            "rank",
            "dft",
            "non_overlapping_template",
            "overlapping_template",
            "universal",
            "approximate_entropy",
            "random_excursions",
            "random_excursions_variant",
            "serial",
            "linear_complexity",
        ]

    @staticmethod
    def _format_test_name(raw_name):
        """Map a raw test name to the NIST STS display name."""
        if raw_name.startswith("random_excursions_variant_"):
            return "RandomExcursionsVariant"
        if raw_name.startswith("random_excursions_"):
            return "RandomExcursions"
        if raw_name.startswith("cumulative_sums_"):
            return "CumulativeSums"
        if raw_name.startswith("serial_"):
            return "Serial"
        if raw_name.startswith("non_overlapping_template_"):
            return "NonOverlappingTemplate"

        mapping = {
            "frequency": "Frequency",
            "block_frequency": "BlockFrequency",
            "cumulative_sums": "CumulativeSums",
            "runs": "Runs",
            "longest_run": "LongestRun",
            "rank": "Rank",
            "dft": "FFT",
            "non_overlapping_template": "NonOverlappingTemplate",
            "overlapping_template": "OverlappingTemplate",
            "universal": "Universal",
            "approximate_entropy": "ApproximateEntropy",
            "random_excursions": "RandomExcursions",
            "random_excursions_variant": "RandomExcursionsVariant",
            "serial": "Serial",
            "linear_complexity": "LinearComplexity",
        }
        return mapping.get(raw_name, raw_name)

    @staticmethod
    def _build_report_from_results(results, test_id_table):
        """
        Build a report-style dict from NIST STS JSON results.

        INPUT:

        - ``results`` -- **dict**; output from ``NISTTests.run_all_tests``.
        - ``test_id_table`` -- **dict**; mapping from display names to test IDs.

        OUTPUT:

        - **dict**; a report-like structure that mirrors the NIST final report.
        """
        test_list = []
        counts_by_base: dict[str, int] = {}
        for test in results.get("tests", []):
            raw_name = test.get("test_name", "")
            base_name = NISTTests._format_test_name(raw_name)
            counts_by_base.setdefault(base_name, 0)
            test_id = test_id_table.get(base_name, 0) + counts_by_base[base_name]
            counts_by_base[base_name] += 1
            test_list.append(NISTTests._build_report_row(test, test_id, base_name))

        passed_tests = sum(1 for test in test_list if test["passed"])

        n = results.get("num_sequences", 0) or 0
        alpha = results.get("alpha", 0.01)
        thresholds = []
        if n > 0:
            p_hat = 1.0 - alpha
            threshold = int((p_hat - 3.0 * math.sqrt((p_hat * alpha) / n)) * n)
            thresholds.append({"total": n, "passed": threshold})

        re_sample = None
        for test in results.get("tests", []):
            if (
                "random_excursions" in test.get("test_name", "")
                and test.get("total_sequences", 0) > 0
            ):
                re_sample = int(test.get("total_sequences", 0))
                break
        if re_sample:
            p_hat = 1.0 - alpha
            threshold = int((p_hat - 3.0 * math.sqrt((p_hat * alpha) / re_sample)) * re_sample)
            thresholds.append({"total": re_sample, "passed": threshold})

        return {
            "passed_tests": passed_tests,
            "number_of_sequences_threshold": thresholds,
            "randomness_test": test_list,
        }

    @staticmethod
    def _format_test_result(test_name, result, test_id, total_seqs):
        """Format a single test result into the report schema."""
        formatted = {
            "test_id": test_id,
            "test_name": test_name,
            "passed": result.get("passed", False),
        }
        if "p_value" in result:
            formatted["p-value"] = result["p_value"]
        elif "p_value1" in result:
            formatted["p-value"] = result["p_value1"]
        elif "p_values" in result:
            formatted["p-value"] = float(np.mean(result["p_values"]))
        else:
            formatted["p-value"] = 0.0

        formatted["passed_seqs"] = 1 if result.get("passed", False) else 0
        formatted["total_seqs"] = 1
        formatted["passed_proportion"] = 1.0 if result.get("passed", False) else 0.0
        for i in range(10):
            formatted[f"C{i + 1}"] = "0"
        return formatted

    @staticmethod
    def _find_template_file(m):
        from pathlib import Path

        template_dir = Path(__file__).resolve().parent / "nist_sts_templates"
        template_path = template_dir / f"template{m}"
        if template_path.exists():
            return template_path
        return None

    @staticmethod
    def _load_nonoverlap_templates(m):
        if m in NISTTests._TEMPLATE_CACHE:
            return NISTTests._TEMPLATE_CACHE[m]

        template_file = NISTTests._find_template_file(m)
        if template_file is None:
            raise FileNotFoundError(f"Template file for m={m} not found")

        templates = []
        with open(template_file, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                bits = [int(x) for x in line.split()]
                templates.append(np.array(bits, dtype=np.uint8))

        NISTTests._TEMPLATE_CACHE[m] = templates
        return templates

    @staticmethod
    def _ensure_binary_array(data):
        """
        Convert input data to binary array format if needed.

        INPUT:

        - ``data`` -- **numpy array**, **bytes**, **bytearray**, or **list**; input data

        OUTPUT:

        - **numpy array**; binary array of 0s and 1s (uint8)

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> # From packed bytes
            >>> binary = NISTTests._ensure_binary_array(bytes([165]))
            >>> binary.tolist()
            [1, 0, 1, 0, 0, 1, 0, 1]
            >>> # From binary array (pass-through)
            >>> arr = np.array([1, 0, 1, 0], dtype=np.uint8)
            >>> result = NISTTests._ensure_binary_array(arr)
            >>> np.array_equal(arr, result)
            True
        """
        # If already a numpy array with only 0s and 1s, return as-is (fast path)
        if isinstance(data, np.ndarray):
            if data.dtype == np.uint8 and len(data) > 0 and data.max() <= 1 and data.min() >= 0:
                return data

        # Convert bytes/bytearray to binary array using numpy.unpackbits (very fast)
        if isinstance(data, (bytes, bytearray)):
            return np.unpackbits(np.frombuffer(data, dtype=np.uint8))

        # Convert list of integers to binary array
        if isinstance(data, list):
            # Assume it's a list of bytes (0-255)
            if all(isinstance(x, int) and 0 <= x <= 255 for x in data):
                return np.unpackbits(np.array(data, dtype=np.uint8))
            # Otherwise assume it's already binary
            else:
                return np.array(data, dtype=np.uint8)

        # If numpy array but not validated, check if it needs conversion
        if isinstance(data, np.ndarray):
            # If values are > 1, assume they're bytes
            if data.max() > 1:
                return np.unpackbits(data.astype(np.uint8))
            else:
                return data.astype(np.uint8)

        raise ValueError(f"Unsupported input type: {type(data)}")

    @staticmethod
    def frequency_test(binary_data):
        """
        Run the frequency (monobit) test.

        The focus of the test is the proportion of zeroes and ones for the entire sequence.
        The purpose of this test is to determine whether the number of ones and zeros in a
        sequence are approximately the same as would be expected for a truly random sequence.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s

        OUTPUT:

        - **dict**; contains 'p_value', 'passed', and 'computational_information'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 1000, dtype=np.uint8)
            >>> result = NISTTests.frequency_test(binary_data)
            >>> bool(0.0 <= result['p_value'] <= 1.0)
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)
        # Convert to +1 and -1 (use float to avoid uint8 overflow)
        sn = np.sum(2.0 * binary_data - 1.0)
        s_obs = np.abs(sn) / np.sqrt(n)
        p_value = spc.erfc(s_obs / np.sqrt(2))

        return {
            "p_value": p_value,
            "passed": bool(p_value >= 0.01),
            "computational_information": {"sn": float(sn), "sn_over_n": float(sn) / n},
        }

    @staticmethod
    def block_frequency_test(binary_data, block_size=128):
        """
        Frequency Test within a Block.

        The focus of the test is the proportion of ones within M-bit blocks.
        The purpose of this test is to determine whether the frequency of ones in an M-bit
        block is approximately M/2, as would be expected under an assumption of randomness.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s
        - ``block_size`` -- **integer** (default: `128`); length of each block

        OUTPUT:

        - **dict**; contains 'p_value', 'passed', and 'computational_information'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 1000, dtype=np.uint8)
            >>> result = NISTTests.block_frequency_test(binary_data)
            >>> bool(0.0 <= result['p_value'] <= 1.0)
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)
        num_blocks = n // block_size

        if num_blocks < 1:
            return {
                "p_value": np.nan,
                "passed": None,
                "computational_information": {
                    "block_size": np.nan,
                    "num_blocks": np.nan,
                    "chi_squared": np.nan,
                    "discarded_bits": np.nan,
                },
            }

        used_bits = num_blocks * block_size
        discarded_bits = n - used_bits
        block_data = binary_data[:used_bits].reshape((num_blocks, block_size))
        proportions = np.mean(block_data, axis=1)
        chi_squared = 4 * block_size * np.sum((proportions - 0.5) ** 2)
        p_value = spc.gammaincc(num_blocks / 2, chi_squared / 2)

        return {
            "p_value": p_value,
            "passed": bool(p_value >= 0.01),
            "computational_information": {
                "block_size": int(block_size),
                "num_blocks": int(num_blocks),
                "chi_squared": float(chi_squared),
                "discarded_bits": int(discarded_bits),
            },
        }

    @staticmethod
    def cumulative_sums_test(binary_data, mode=0):
        """
        Cumulative Sums (Cusum) Test.

        The focus of this test is the maximal excursion (from zero) of the random walk defined
        by the cumulative sum of adjusted (-1, +1) digits in the sequence.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s
        - ``mode`` -- **integer** (default: `0`); 0 for forward, 1 for backward

        OUTPUT:

        - **dict**; contains 'p_value' and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 1000, dtype=np.uint8)
            >>> result = NISTTests.cumulative_sums_test(binary_data)
            >>> bool(0.0 <= result['p_value'] <= 1.0)
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)
        # Convert to +1 and -1 (use float to avoid uint8 overflow)
        x = 2.0 * binary_data - 1.0

        if mode == 1:  # backward
            x = x[::-1]

        cumsum = np.cumsum(x)
        z = np.max(np.abs(cumsum))

        # Compute p-value
        sum_a = 0.0
        start = int(np.floor((-n / z + 1) / 4))
        end = int(np.floor((n / z - 1) / 4))

        for k in range(start, end + 1):
            sum_a += norm.cdf((4 * k + 1) * z / np.sqrt(n)) - norm.cdf((4 * k - 1) * z / np.sqrt(n))

        sum_b = 0.0
        start = int(np.floor((-n / z - 3) / 4))
        end = int(np.floor((n / z - 1) / 4))

        for k in range(start, end + 1):
            sum_b += norm.cdf((4 * k + 3) * z / np.sqrt(n)) - norm.cdf((4 * k + 1) * z / np.sqrt(n))

        p_value = 1.0 - sum_a + sum_b

        return {
            "p_value": p_value,
            "passed": bool(p_value >= 0.01),
            "computational_information": {
                "mode": int(mode),
                "n": int(n),
                "z": float(z),
                "max_partial_sum": float(z),
                "sum_a": float(sum_a),
                "sum_b": float(sum_b),
            },
        }

    @staticmethod
    def runs_test(binary_data):
        """
        Run the runs test.

        The focus of this test is the total number of runs in the sequence, where a run is an
        uninterrupted sequence of identical bits. A run of length k consists of exactly k
        identical bits and is bounded before and after with a bit of the opposite value.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s

        OUTPUT:

        - **dict**; contains 'p_value' and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 1000, dtype=np.uint8)
            >>> result = NISTTests.runs_test(binary_data)
            >>> result['passed'] in (True, False, None)
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)
        pi = np.mean(binary_data)

        # Pre-test: if pi not approximately 1/2, then the runs test is not applicable
        tau = 2 / np.sqrt(n)
        if np.abs(pi - 0.5) >= tau:
            return {
                "p_value": np.nan,
                "passed": None,
                "computational_information": {
                    "n": np.nan,
                    "pi": np.nan,
                    "tau": np.nan,
                    "runs": np.nan,
                },
            }

        # Count runs
        runs = np.sum(binary_data[1:] != binary_data[:-1]) + 1

        p_value = spc.erfc(
            np.abs(runs - 2 * n * pi * (1 - pi)) / (2 * np.sqrt(2 * n) * pi * (1 - pi))
        )

        return {
            "p_value": p_value,
            "passed": bool(p_value >= 0.01),
            "computational_information": {
                "n": int(n),
                "pi": float(pi),
                "tau": float(tau),
                "runs": int(runs),
            },
        }

    @staticmethod
    def longest_run_test(binary_data):
        """
        Test for the Longest Run of Ones in a Block.

        The focus of the test is the longest run of ones within M-bit blocks.
        The purpose of this test is to determine whether the length of the longest run of ones
        within the tested sequence is consistent with the length of the longest run of ones
        that would be expected in a random sequence.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s

        OUTPUT:

        - **dict**; contains 'p_value' and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 1000, dtype=np.uint8)
            >>> result = NISTTests.longest_run_test(binary_data)
            >>> bool(0.0 <= result['p_value'] <= 1.0)
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)

        # Determine block size and parameters based on sequence length
        if n < 128:
            return {
                "p_value": np.nan,
                "passed": None,
                "computational_information": {
                    "n": np.nan,
                    "block_size": np.nan,
                    "num_blocks": np.nan,
                    "chi_squared": np.nan,
                    "frequencies": [],
                },
            }
        elif n < 6272:
            m = 8
            v_values = [1, 2, 3, 4]
            pi_values = [0.21484375, 0.3671875, 0.23046875, 0.1875]
        elif n < 750000:
            m = 128
            v_values = [4, 5, 6, 7, 8, 9]
            pi_values = [
                0.1174035788,
                0.242955959,
                0.249363483,
                0.17517706,
                0.102701071,
                0.112398847,
            ]
        else:
            m = 10000
            v_values = [10, 11, 12, 13, 14, 15, 16]
            pi_values = [0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0727]

        num_blocks = n // m
        frequencies = np.zeros(len(pi_values))

        for i in range(num_blocks):
            block = binary_data[i * m : (i + 1) * m]
            zero_idx = np.flatnonzero(block == 0)
            if zero_idx.size == 0:
                longest_run = m
            else:
                indices = np.concatenate(([-1], zero_idx, [m]))
                longest_run = int(np.max(np.diff(indices) - 1))

            # Categorize the longest run
            if longest_run <= v_values[0]:
                frequencies[0] += 1
            elif longest_run >= v_values[-1]:
                frequencies[-1] += 1
            else:
                for j in range(1, len(v_values) - 1):
                    if v_values[j - 1] < longest_run <= v_values[j]:
                        frequencies[j] += 1
                        break

        # Calculate chi-squared statistic
        chi_squared = 0
        for i in range(len(frequencies)):
            pi = pi_values[i] if i < len(pi_values) else 0

            if pi > 0:
                chi_squared += (frequencies[i] - num_blocks * pi) ** 2 / (num_blocks * pi)

        p_value = spc.gammaincc((len(frequencies) - 1) / 2, chi_squared / 2)

        return {
            "p_value": p_value,
            "passed": bool(p_value >= 0.01),
            "computational_information": {
                "n": int(n),
                "block_size": int(m),
                "num_blocks": int(num_blocks),
                "chi_squared": float(chi_squared),
                "frequencies": frequencies.tolist(),
            },
        }

    @staticmethod
    def rank_test(binary_data):
        """
        Binary Matrix Rank Test.

        The focus of the test is the rank of disjoint sub-matrices of the entire sequence.
        The purpose of this test is to check for linear dependence among fixed length
        substrings of the original sequence.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s

        OUTPUT:

        - **dict**; contains 'p_value' and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 10000, dtype=np.uint8)
            >>> result = NISTTests.rank_test(binary_data)
            >>> bool(0.0 <= result['p_value'] <= 1.0)
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)
        m = q = 32  # Matrix dimensions
        num_matrices = n // (m * q)

        if num_matrices == 0:
            return {
                "p_value": 0.0,
                "passed": None,
                "computational_information": {
                    "m": int(m),
                    "q": int(q),
                    "num_matrices": 0,
                    "P_32": 0.288788,
                    "P_31": 0.577576,
                    "P_30": 0.133636,
                    "F_32": 0,
                    "F_31": 0,
                    "F_30": 0,
                    "chi_squared": 0.0,
                    "discarded_bits": int(n),
                },
            }

        def gf2_rank(rows):
            """Eliminate 32-bit rows using integer XOR over GF(2)."""
            basis = [0] * 32
            rank = 0
            for row in rows:
                value = int(row)
                while value:
                    pivot = value.bit_length() - 1
                    if basis[pivot]:
                        value ^= basis[pivot]
                    else:
                        basis[pivot] = value
                        rank += 1
                        break
            return rank

        # Count matrices by rank
        fm = 0  # full rank
        fm1 = 0  # rank m-1
        remainder = 0  # remaining

        blocks = binary_data[: num_matrices * m * q].reshape((num_matrices, m, q))
        powers = 1 << np.arange(q - 1, -1, -1, dtype=np.uint32)
        packed_rows = (blocks * powers).sum(axis=2, dtype=np.uint32)

        for rows in packed_rows:
            rank = gf2_rank(rows)

            if rank == m:
                fm += 1
            elif rank == m - 1:
                fm1 += 1
            else:
                remainder += 1

        # Calculate chi-squared
        pi_m = 0.288788
        pi_m1 = 0.577576
        pi_remainder = 0.133636

        chi_squared = (
            (fm - num_matrices * pi_m) ** 2 / (num_matrices * pi_m)
            + (fm1 - num_matrices * pi_m1) ** 2 / (num_matrices * pi_m1)
            + (remainder - num_matrices * pi_remainder) ** 2 / (num_matrices * pi_remainder)
        )

        p_value = np.exp(-chi_squared / 2)

        discarded_bits = n - num_matrices * m * q

        return {
            "p_value": p_value,
            "passed": bool(p_value >= 0.01),
            "computational_information": {
                "m": int(m),
                "q": int(q),
                "num_matrices": int(num_matrices),
                "P_32": float(pi_m),
                "P_31": float(pi_m1),
                "P_30": float(pi_remainder),
                "F_32": int(fm),
                "F_31": int(fm1),
                "F_30": int(remainder),
                "chi_squared": float(chi_squared),
                "discarded_bits": int(discarded_bits),
            },
        }

    @staticmethod
    def dft_test(binary_data):
        """
        Discrete Fourier Transform (Spectral) Test.

        The focus of this test is the peak heights in the Discrete Fourier Transform of the sequence.
        The purpose of this test is to detect periodic features (i.e., repetitive patterns that are
        near each other) in the tested sequence that would indicate a deviation from the assumption
        of randomness.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s

        OUTPUT:

        - **dict**; contains 'p_value' and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 1000, dtype=np.uint8)
            >>> result = NISTTests.dft_test(binary_data)
            >>> bool(0.0 <= result['p_value'] <= 1.0)
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)
        # Convert to +1 and -1 (use float to avoid uint8 overflow)
        x = 2.0 * binary_data - 1.0

        # Apply DFT
        s = fft(x)
        modulus = np.abs(s[: n // 2])

        # Calculate threshold
        tau = np.sqrt(np.log(1 / 0.05) * n)

        # Theoretical number of peaks
        n0 = 0.95 * n / 2

        # Actual number of peaks below threshold
        n1 = np.sum(modulus < tau)

        # Calculate p-value
        d = (n1 - n0) / np.sqrt(n * 0.95 * 0.05 / 4)
        p_value = spc.erfc(np.abs(d) / np.sqrt(2))

        return {
            "p_value": p_value,
            "passed": bool(p_value >= 0.01),
            "computational_information": {
                "n": int(n),
                "tau": float(tau),
                "n0": float(n0),
                "n1": float(n1),
                "d": float(d),
            },
        }

    @staticmethod
    def non_overlapping_template_test(binary_data, template=None, block_size=968):
        """
        Non-overlapping Template Matching Test.

        The focus of this test is the number of occurrences of pre-specified target strings.
        The purpose of this test is to detect generators that produce too many occurrences of
        a given non-periodic (aperiodic) pattern.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s
        - ``template`` -- **numpy array** (default: `None`); template to search for (if None, uses [0,0,0,0,0,0,0,0,1])
        - ``block_size`` -- **integer** (default: `968`); size of each block

        OUTPUT:

        - **dict**; contains 'p_value' and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 10000, dtype=np.uint8)
            >>> result = NISTTests.non_overlapping_template_test(binary_data)
            >>> bool(0.0 <= result['p_value'] <= 1.0)
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)

        # If template is None and block_size is a valid template length, use NIST template set
        if template is None and block_size <= 21:
            m = block_size
            templates = NISTTests._load_nonoverlap_templates(m)

            if n < 8 * m:
                return [
                    {
                        "p_value": np.nan,
                        "passed": None,
                        "template_index": template_idx,
                        "computational_information": {
                            "LAMBDA": np.nan,
                            "M": np.nan,
                            "N": np.nan,
                            "m": np.nan,
                            "n": np.nan,
                            "Index": np.nan,
                            "Template": "not_applicable",
                            "W": [],
                            "Chi^2": np.nan,
                            "P_value": np.nan,
                        },
                    }
                    for template_idx, tmpl in enumerate(templates)
                ]

            return NISTTests._non_overlapping_template_test_all(binary_data, templates)

        if template is None:
            template = np.array([0, 0, 0, 0, 0, 0, 0, 0, 1], dtype=np.uint8)

        # Single template path (legacy behavior)
        if isinstance(template, list):
            template = np.array(template, dtype=np.uint8)

        return NISTTests.non_overlapping_template_test_given_template(
            binary_data=binary_data,
            template=template,
            block_size=block_size,
        )

    @staticmethod
    def _non_overlapping_template_test_all(binary_data, templates):
        """Evaluate a set of equal-length templates using shared window counts.

        A template with no matching proper prefix and suffix cannot overlap
        itself. Its non-overlapping count is therefore its ordinary window count.
        Other templates use the existing single-template implementation.
        """
        if not templates:
            return []

        n = len(binary_data)
        num_blocks = 8
        block_len = n // num_blocks
        m = len(templates[0])
        template_codes = np.array(
            [
                sum(int(bit) << (m - 1 - i) for i, bit in enumerate(template))
                for template in templates
            ],
            dtype=np.int64,
        )
        counts = np.empty((num_blocks, len(templates)), dtype=np.int64)

        for block_index in range(num_blocks):
            block = binary_data[block_index * block_len : (block_index + 1) * block_len]
            window_count = block_len - m + 1
            codes = np.zeros(window_count, dtype=np.int64)
            for offset in range(m):
                codes = (codes << 1) | block[offset : offset + window_count]
            counts[block_index] = np.bincount(codes, minlength=1 << m)[template_codes]

        lambda_val = (block_len - m + 1) / (2**m)
        var_wj = block_len * ((1 / (2**m)) - ((2 * m - 1) / (2 ** (2 * m))))
        results = []
        for template_index, template in enumerate(templates):
            if any(np.array_equal(template[:length], template[-length:]) for length in range(1, m)):
                result = NISTTests.non_overlapping_template_test_given_template(
                    binary_data, template, num_blocks=num_blocks, template_index=template_index
                )
                result["template_index"] = template_index
                results.append(result)
                continue

            wj = counts[:, template_index].tolist()
            chi_squared = np.sum(((np.array(wj) - lambda_val) / np.sqrt(var_wj)) ** 2)
            p_value = spc.gammaincc(num_blocks / 2, chi_squared / 2)
            results.append(
                {
                    "p_value": p_value,
                    "passed": bool(p_value >= 0.01),
                    "template_index": template_index,
                    "computational_information": {
                        "LAMBDA": float(lambda_val),
                        "M": int(block_len),
                        "N": int(num_blocks),
                        "m": int(m),
                        "n": int(n),
                        "Index": int(template_index),
                        "Template": "".join(str(bit) for bit in template.tolist()),
                        "W": wj,
                        "Chi^2": float(chi_squared),
                        "P_value": float(p_value),
                    },
                }
            )
        return results

    @staticmethod
    def non_overlapping_template_test_given_template(
        binary_data, template, block_size=None, num_blocks=8, template_index=None
    ):
        """
        Non-overlapping Template Matching Test for a single fixed template.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s
        - ``template`` -- **numpy array**; template to search for
        - ``block_size`` -- **integer** (optional); size of each block (M). If None, uses n//num_blocks.
        - ``num_blocks`` -- **integer** (default: `8`); number of blocks (N) when block_size is None.
        - ``template_index`` -- **integer** (optional); index of the template in the NIST template list

        OUTPUT:

        - **dict**; contains 'p_value', 'passed', and 'computational_information'
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)

        if isinstance(template, list):
            template = np.array(template, dtype=np.uint8)

        m = len(template)
        template = template.astype(np.uint8, copy=False)
        template_code = int(
            (template * (1 << np.arange(m - 1, -1, -1, dtype=np.uint64))).sum(dtype=np.uint64)
        )
        powers = 1 << np.arange(m - 1, -1, -1, dtype=np.uint64)
        if block_size is None:
            block_len = n // num_blocks if num_blocks > 0 else 0
        else:
            block_len = int(block_size)
            num_blocks = n // block_len if block_len > 0 else 0

        if num_blocks == 0 or block_len == 0 or block_len < m:
            return {
                "p_value": np.nan,
                "passed": None,
                "computational_information": {
                    "LAMBDA": np.nan,
                    "M": np.nan,
                    "N": np.nan,
                    "m": np.nan,
                    "n": np.nan,
                    "Index": np.nan,
                    "Template": "not_applicable",
                    "W": [],
                    "Chi^2": np.nan,
                    "P_value": np.nan,
                },
            }

        lambda_val = (block_len - m + 1) / (2**m)
        var_wj = block_len * ((1 / (2**m)) - ((2 * m - 1) / (2 ** (2 * m))))

        if lambda_val <= 0 or var_wj <= 0:
            return {
                "p_value": np.nan,
                "passed": None,
                "computational_information": {
                    "LAMBDA": np.nan,
                    "M": np.nan,
                    "N": np.nan,
                    "m": np.nan,
                    "n": np.nan,
                    "Index": np.nan,
                    "Template": "not_applicable",
                    "W": [],
                    "Chi^2": np.nan,
                    "P_value": np.nan,
                },
            }

        wj = []
        for i in range(num_blocks):
            block = binary_data[i * block_len : (i + 1) * block_len]
            num_windows = block_len - m + 1
            if num_windows <= 0:
                wj.append(0)
                continue

            stride = block.strides[0]
            windows = np.lib.stride_tricks.as_strided(
                block,
                shape=(num_windows, m),
                strides=(stride, stride),
                writeable=False,
            )
            codes = (windows * powers).sum(axis=1, dtype=np.uint64)
            matches = np.flatnonzero(codes == template_code)

            count = 0
            current_pos = 0
            while True:
                idx = np.searchsorted(matches, current_pos)
                if idx >= len(matches):
                    break
                count += 1
                current_pos = matches[idx] + m
            wj.append(count)

        chi_squared = np.sum(((np.array(wj) - lambda_val) / np.sqrt(var_wj)) ** 2)
        p_value = spc.gammaincc(num_blocks / 2, chi_squared / 2)

        return {
            "p_value": p_value,
            "passed": bool(p_value >= 0.01),
            "computational_information": {
                "LAMBDA": float(lambda_val),
                "M": int(block_len),
                "N": int(num_blocks),
                "m": int(m),
                "n": int(n),
                "Index": int(template_index) if template_index is not None else -1,
                "Template": "".join(str(x) for x in template.tolist()),
                "W": wj,
                "Chi^2": float(chi_squared),
                "P_value": float(p_value),
            },
        }

    @staticmethod
    def overlapping_template_test(binary_data, template=None, block_size=1032):
        """
        Overlapping Template Matching Test.

        The focus of the test is the number of occurrences of pre-specified target strings.
        The purpose of this test is to detect generators that produce too many occurrences of
        a given non-periodic (aperiodic) pattern. This test uses overlapping matching.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s
        - ``template`` -- **numpy array** (default: `None`); template to search for (if None, uses [1,1,1,1,1,1,1,1,1])
        - ``block_size`` -- **integer** (default: `1032`); size of each block

        OUTPUT:

        - **dict**; contains 'p_value' and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 10000, dtype=np.uint8)
            >>> result = NISTTests.overlapping_template_test(binary_data)
            >>> bool(0.0 <= result['p_value'] <= 1.0)
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        if template is None and block_size <= 21:
            template = np.ones(block_size, dtype=np.uint8)
            block_size = 1032
        elif template is None:
            template = np.array([1, 1, 1, 1, 1, 1, 1, 1, 1], dtype=np.uint8)

        n = len(binary_data)
        m = len(template)
        template = template.astype(np.uint8, copy=False)
        template_code = int(
            (template * (1 << np.arange(m - 1, -1, -1, dtype=np.uint64))).sum(dtype=np.uint64)
        )
        powers = 1 << np.arange(m - 1, -1, -1, dtype=np.uint64)
        num_blocks = n // block_size

        # Theoretical values for m=9
        lambda_val = (block_size - m + 1) / (2**m)
        eta = lambda_val / 2

        if num_blocks == 0:
            return {
                "p_value": np.nan,
                "passed": None,
                "computational_information": {
                    "n": int(n),
                    "m": int(m),
                    "M": int(block_size),
                    "N": int(num_blocks),
                    "LAMBDA": float(lambda_val),
                    "eta": float(eta),
                    "FREQUENCY_0_1_2_3_4_>=5": [0, 0, 0, 0, 0, 0],
                    "Chi^2": np.nan,
                    "P_value": np.nan,
                },
            }

        def _overlap_pr(u, eta_val):
            if u == 0:
                return math.exp(-eta_val)
            sum_val = 0.0
            for l in range(1, u + 1):
                sum_val += math.exp(
                    -eta_val
                    - u * math.log(2)
                    + l * math.log(eta_val)
                    - math.lgamma(l + 1)
                    + math.lgamma(u)
                    - math.lgamma(l)
                    - math.lgamma(u - l + 1)
                )
            return sum_val

        # Probabilities for different occurrence counts (for m=9)
        pi = [_overlap_pr(i, eta) for i in range(5)]
        pi.append(1.0 - sum(pi))

        v_counts = [0] * 6

        for i in range(num_blocks):
            block = binary_data[i * block_size : (i + 1) * block_size]
            num_windows = block_size - m + 1
            if num_windows <= 0:
                count = 0
            else:
                stride = block.strides[0]
                windows = np.lib.stride_tricks.as_strided(
                    block,
                    shape=(num_windows, m),
                    strides=(stride, stride),
                    writeable=False,
                )
                codes = (windows * powers).sum(axis=1, dtype=np.uint64)
                count = int(np.count_nonzero(codes == template_code))

            if count <= 4:
                v_counts[count] += 1
            else:
                v_counts[5] += 1

        # Calculate chi-squared
        chi_squared = 0
        for i in range(6):
            chi_squared += (v_counts[i] - num_blocks * pi[i]) ** 2 / (num_blocks * pi[i])

        p_value = spc.gammaincc(5 / 2, chi_squared / 2)

        return {
            "p_value": p_value,
            "passed": bool(p_value >= 0.01),
            "computational_information": {
                "n": int(n),
                "m": int(m),
                "M": int(block_size),
                "N": int(num_blocks),
                "LAMBDA": float(lambda_val),
                "eta": float(eta),
                "FREQUENCY_0_1_2_3_4_>=5": v_counts,
                "Chi^2": float(chi_squared),
                "P_value": float(p_value),
            },
        }

    @staticmethod
    def universal_test(binary_data):
        """
        Maurer's Universal Statistical Test.

        The focus of this test is the number of bits between matching patterns.
        The purpose of the test is to detect whether or not the sequence can be significantly
        compressed without loss of information.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s

        OUTPUT:

        - **dict**; contains 'p_value' and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 100000, dtype=np.uint8)
            >>> result = NISTTests.universal_test(binary_data)
            >>> bool(0.0 <= result['p_value'] <= 1.0)
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)

        # Set L and Q based on n
        if n < 387840:
            not_applicable = float("nan")
            return {
                "p_value": not_applicable,
                "passed": None,
                "computational_information": {
                    "n": not_applicable,
                    "L": not_applicable,
                    "Q": not_applicable,
                    "K": not_applicable,
                    "fn": not_applicable,
                    "expected_value": not_applicable,
                    "sigma": not_applicable,
                },
            }
        elif n < 904960:
            L, Q = 6, 640
        elif n < 2068480:
            L, Q = 7, 1280
        elif n < 4654080:
            L, Q = 8, 2560
        elif n < 10342400:
            L, Q = 9, 5120
        elif n < 22753280:
            L, Q = 10, 10240
        elif n < 49643520:
            L, Q = 11, 20480
        elif n < 107560960:
            L, Q = 12, 40960
        elif n < 231669760:
            L, Q = 13, 81920
        elif n < 496435200:
            L, Q = 14, 163840
        else:
            L, Q = 15, 327680

        K = n // L - Q

        total_blocks = Q + K
        bits = binary_data[: total_blocks * L]
        powers = 1 << np.arange(L - 1, -1, -1, dtype=np.uint64)
        blocks = bits.reshape((-1, L))
        patterns = (blocks * powers).sum(axis=1, dtype=np.uint64).astype(np.int64, copy=False)

        T = np.zeros(1 << L, dtype=np.int64)

        for i in range(Q):
            T[patterns[i]] = i + 1

        sum_log = 0.0
        for i in range(Q, Q + K):
            pattern = patterns[i]
            last = T[pattern]
            distance = (i + 1 - last) if last else (i + 1)
            sum_log += np.log2(distance)
            T[pattern] = i + 1

        fn = sum_log / K

        # Expected value and variance (from NIST tables)
        expected_value = {
            6: (5.2177052, 2.954),
            7: (6.1962507, 3.125),
            8: (7.1836656, 3.238),
            9: (8.1764248, 3.311),
            10: (9.1723243, 3.356),
            11: (10.170032, 3.384),
            12: (11.168765, 3.401),
            13: (12.168070, 3.410),
            14: (13.167693, 3.416),
            15: (14.167488, 3.419),
        }

        exp_val, variance = expected_value[L]

        c = 0.7 - 0.8 / L + (4 + 32 / L) * (K ** (-3 / L)) / 15
        sigma = c * np.sqrt(variance / K)

        p_value = spc.erfc(np.abs(fn - exp_val) / (np.sqrt(2) * sigma))

        return {
            "p_value": p_value,
            "passed": bool(p_value >= 0.01),
            "computational_information": {
                "n": int(n),
                "L": int(L),
                "Q": int(Q),
                "K": int(K),
                "fn": float(fn),
                "expected_value": float(exp_val),
                "sigma": float(sigma),
            },
        }

    @staticmethod
    def approximate_entropy_test(binary_data, m=10):
        """
        Run the approximate entropy test.

        The focus of this test is the frequency of all possible overlapping m-bit patterns
        across the entire sequence. The purpose of the test is to compare the frequency of
        overlapping blocks of two consecutive/adjacent lengths (m and m+1) against the expected
        result for a random sequence.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s
        - ``m`` -- **integer** (default: `10`); length of each block

        OUTPUT:

        - **dict**; contains 'p_value' and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 1000, dtype=np.uint8)
            >>> result = NISTTests.approximate_entropy_test(binary_data, m=2)
            >>> bool(0.0 <= result['p_value'] <= 1.0)
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)

        # Augment the sequence
        augmented = np.concatenate([binary_data, binary_data[:m]])

        def calculate_phi(m_val):
            if m_val <= 0:
                return np.nan

            powers = 1 << np.arange(m_val - 1, -1, -1, dtype=np.uint64)
            stride = augmented.strides[0]
            windows = np.lib.stride_tricks.as_strided(
                augmented, shape=(n, m_val), strides=(stride, stride), writeable=False
            )
            patterns = (windows * powers).sum(axis=1, dtype=np.uint64).astype(np.int64, copy=False)
            counts = np.bincount(patterns, minlength=1 << m_val)
            nonzero = counts[counts > 0]
            phi = np.sum(nonzero * np.log(nonzero / n))
            return phi / n

        phi_m = calculate_phi(m)
        phi_m_plus_1 = calculate_phi(m + 1)

        apen = phi_m - phi_m_plus_1
        chi_squared = 2 * n * (np.log(2) - apen)

        p_value = spc.gammaincc(2 ** (m - 1), chi_squared / 2)

        return {
            "p_value": p_value,
            "passed": bool(p_value >= 0.01),
            "computational_information": {
                "m": int(m),
                "apen": float(apen),
                "chi_squared": float(chi_squared),
            },
        }

    @staticmethod
    def random_excursions_test(binary_data):
        """
        Run the random excursions test.

        The focus of this test is the number of cycles having exactly K visits in a cumulative
        sum random walk. The cumulative sum random walk is derived from partial sums after the
        (0,1) sequence is transferred to the appropriate (-1, +1) sequence.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s

        OUTPUT:

        - **dict**; contains 'p_values' (list for each state) and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 10000, dtype=np.uint8)
            >>> result = NISTTests.random_excursions_test(binary_data)
            >>> len(result['p_values']) == 8
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        # Convert to +1 and -1 (use float to avoid uint8 overflow)
        x = 2.0 * binary_data - 1.0

        # Calculate cumulative sum
        cumsum = np.concatenate(([0], np.cumsum(x), [0]))

        # Find cycles (returns to zero)
        zero_crossings = np.where(cumsum == 0)[0]
        num_cycles = len(zero_crossings) - 1

        if num_cycles < 500:
            return {
                "p_values": [np.nan] * 8,
                "passed": None,
                "num_cycles": num_cycles,
                "testable": False,
                "computational_information": {
                    "num_cycles": np.nan,
                    "testable": np.nan,
                },
            }

        states = [-4, -3, -2, -1, 1, 2, 3, 4]
        p_values = []

        for x_val in states:
            positions = np.where(cumsum == x_val)[0]
            if positions.size == 0:
                visits = np.zeros(num_cycles, dtype=np.int64)
            else:
                idx = np.searchsorted(positions, zero_crossings)
                visits = np.diff(idx)

            visits = np.clip(visits, 0, 5)
            v = np.bincount(visits, minlength=6).astype(float)

            # Theoretical probabilities (match sts-2.1.2-modified table)
            pi_values = {
                1: [0.5, 0.25, 0.125, 0.0625, 0.03125, 0.03125],
                2: [0.75, 0.0625, 0.046875, 0.03515625, 0.0263671875, 0.0791015625],
                3: [
                    0.8333333333,
                    0.02777777778,
                    0.02314814815,
                    0.01929012346,
                    0.01607510288,
                    0.0803755143,
                ],
                4: [0.875, 0.015625, 0.013671875, 0.01196289063, 0.01046752930, 0.0732727051],
            }

            pi = np.array(pi_values[abs(x_val)])

            # Calculate chi-squared
            chi_squared = 0.0
            for k in range(6):
                if pi[k] > 0:
                    chi_squared += (v[k] - num_cycles * pi[k]) ** 2 / (num_cycles * pi[k])

            p_value = spc.gammaincc(5 / 2, chi_squared / 2)
            p_values.append(p_value)

        # Test passes if all p-values >= 0.01
        passed = all(p >= 0.01 for p in p_values)

        return {
            "p_values": p_values,
            "passed": passed,
            "num_cycles": num_cycles,
            "testable": True,
            "computational_information": {"num_cycles": int(num_cycles), "testable": True},
        }

    @staticmethod
    def random_excursions_variant_test(binary_data):
        """
        Random Excursions Variant Test.

        The focus of this test is the total number of times that a particular state is visited
        (i.e., occurs) in a cumulative sum random walk.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s

        OUTPUT:

        - **dict**; contains 'p_values' (list for each state) and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 10000, dtype=np.uint8)
            >>> result = NISTTests.random_excursions_variant_test(binary_data)
            >>> len(result['p_values']) == 18
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)
        # Convert to +1 and -1 (avoid uint8 overflow)
        x = binary_data.astype(np.int64) * 2 - 1

        # Calculate cumulative sum (NIST STS style)
        s_k = np.cumsum(x, dtype=np.int64)
        num_cycles = int(np.count_nonzero(s_k == 0))
        if s_k[-1] != 0:
            num_cycles += 1

        constraint = max(0.005 * math.sqrt(n), 500)
        if num_cycles < constraint:
            return {
                "p_values": [np.nan] * 18,
                "passed": None,
                "num_cycles": num_cycles,
                "testable": False,
                "computational_information": {
                    "num_cycles": np.nan,
                    "testable": np.nan,
                },
            }

        states = list(range(-9, 0)) + list(range(1, 10))
        p_values = []

        for x_val in states:
            # Count total occurrences of state x_val
            count = int(np.sum(s_k == x_val))

            # Calculate p-value
            p_value = spc.erfc(
                np.abs(count - num_cycles) / np.sqrt(2 * num_cycles * (4 * abs(x_val) - 2))
            )
            p_values.append(p_value)

        # Test passes if all p-values >= 0.01
        passed = all(p >= 0.01 for p in p_values)

        return {
            "p_values": p_values,
            "passed": passed,
            "num_cycles": num_cycles,
            "testable": True,
            "computational_information": {"num_cycles": int(num_cycles), "testable": True},
        }

    @staticmethod
    def serial_test(binary_data, m=16):
        """
        Run the serial test.

        The focus of this test is the frequency of all possible overlapping m-bit patterns
        across the entire sequence. The purpose of this test is to determine whether the number
        of occurrences of the 2^m m-bit overlapping patterns is approximately the same as would
        be expected for a random sequence.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s
        - ``m`` -- **integer** (default: `16`); length of each block

        OUTPUT:

        - **dict**; contains 'p_value1', 'p_value2', and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 1000, dtype=np.uint8)
            >>> result = NISTTests.serial_test(binary_data, m=2)
            >>> bool(0.0 <= result['p_value1'] <= 1.0)
            True
            >>> bool((0.0 <= result['p_value2'] <= 1.0) or np.isnan(result['p_value2']))
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)

        if m < 2:
            return {
                "p_value1": np.nan,
                "p_value2": np.nan,
                "passed": False,
                "computational_information": {
                    "n": int(n),
                    "m": int(m),
                    "psi_m": np.nan,
                    "psi_m_minus_1": np.nan,
                    "psi_m_minus_2": np.nan,
                    "delta1": np.nan,
                    "delta2": np.nan,
                },
            }

        # Augment the sequence
        augmented = np.concatenate([binary_data, binary_data[: m - 1]])

        def calculate_psi_squared(m_val):
            if m_val <= 0:
                return np.nan

            powers = 1 << np.arange(m_val - 1, -1, -1, dtype=np.uint64)
            stride = augmented.strides[0]
            windows = np.lib.stride_tricks.as_strided(
                augmented, shape=(n, m_val), strides=(stride, stride), writeable=False
            )
            patterns = (windows * powers).sum(axis=1, dtype=np.uint64).astype(np.int64, copy=False)
            counts = np.bincount(patterns, minlength=1 << m_val)
            psi_squared = (np.square(counts).sum() * (2**m_val) / n) - n
            return psi_squared

        psi_m = calculate_psi_squared(m)
        psi_m_minus_1 = calculate_psi_squared(m - 1)
        psi_m_minus_2 = calculate_psi_squared(m - 2)

        delta1 = psi_m - psi_m_minus_1
        delta2 = psi_m - 2 * psi_m_minus_1 + psi_m_minus_2

        p_value1 = spc.gammaincc(2 ** (m - 1) / 2, delta1 / 2)
        p_value2 = spc.gammaincc(2 ** (m - 2) / 2, delta2 / 2)

        passed = p_value1 >= 0.01 and p_value2 >= 0.01

        return {
            "p_value1": p_value1,
            "p_value2": p_value2,
            "passed": passed,
            "computational_information": {
                "n": int(n),
                "m": int(m),
                "psi_m": float(psi_m),
                "psi_m_minus_1": float(psi_m_minus_1),
                "psi_m_minus_2": float(psi_m_minus_2),
                "delta1": float(delta1),
                "delta2": float(delta2),
            },
        }

    @staticmethod
    def linear_complexity_test(binary_data, block_size=500):
        """
        Run the linear complexity test.

        The focus of this test is the length of a linear feedback shift register (LFSR).
        The purpose of this test is to determine whether or not the sequence is complex enough
        to be considered random.

        INPUT:

        - ``binary_data`` -- **numpy array**; binary sequence as numpy array of 0s and 1s
        - ``block_size`` -- **integer** (default: `500`); size of each block (M)

        OUTPUT:

        - **dict**; contains 'p_value' and 'passed'

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> binary_data = np.array([1, 0, 1, 1, 0, 1, 0, 1] * 10000, dtype=np.uint8)
            >>> result = NISTTests.linear_complexity_test(binary_data)
            >>> bool(0.0 <= result['p_value'] <= 1.0)
            True
        """
        binary_data = NISTTests._ensure_binary_array(binary_data)
        n = len(binary_data)
        num_blocks = n // block_size

        if num_blocks < 1:
            discarded_bits = int(n)
            return {
                "p_value": np.nan,
                "passed": None,
                "computational_information": {
                    "block_size": np.nan,
                    "num_blocks": np.nan,
                    "mu": np.nan,
                    "chi_squared": np.nan,
                    "t_values": [],
                    "M": int(block_size),
                    "N": int(num_blocks),
                    "frequency": [0, 0, 0, 0, 0, 0, 0],
                    "discarded_bits": discarded_bits,
                    "chi_square": np.nan,
                    "p_value": np.nan,
                },
            }

        def berlekamp_massey(sequence):
            """Compute linear complexity using a bitset-optimized Berlekamp-Massey algorithm."""
            n_seq = len(sequence)
            if n_seq == 0:
                return 0

            popcount = int.bit_count if hasattr(int, "bit_count") else lambda x: bin(x).count("1")

            c = 1  # connection polynomial
            b = 1  # copy of previous c
            l = 0
            m = -1

            window = 0  # bit 0 holds s[N-1], bit 1 holds s[N-2], ...
            max_mask = (1 << n_seq) - 1

            for i in range(n_seq):
                if l:
                    d = sequence[i] ^ (popcount((c >> 1) & window) & 1)
                else:
                    d = sequence[i]

                if d:
                    t = c
                    c ^= b << (i - m)
                    if l <= i // 2:
                        l = i + 1 - l
                        m = i
                        b = t

                window = ((window << 1) | sequence[i]) & max_mask

            return l

        # Expected mean
        mu = (
            block_size / 2
            + (9 + (-1) ** (block_size + 1)) / 36
            - (block_size / 3 + 2 / 9) / (2**block_size)
        )

        # Calculate linear complexity for each block
        t_values = np.zeros(7)  # Categories: v < -2.5, -2.5 to -1.5, ..., > 2.5

        for i in range(num_blocks):
            block = binary_data[i * block_size : (i + 1) * block_size]
            lc = berlekamp_massey(block.tolist())

            # Calculate T statistic
            t = (-1) ** block_size * (lc - mu) + 2 / 9

            # Categorize
            if t <= -2.5:
                t_values[0] += 1
            elif t <= -1.5:
                t_values[1] += 1
            elif t <= -0.5:
                t_values[2] += 1
            elif t <= 0.5:
                t_values[3] += 1
            elif t <= 1.5:
                t_values[4] += 1
            elif t <= 2.5:
                t_values[5] += 1
            else:
                t_values[6] += 1

        # Theoretical probabilities
        pi_values = [0.01047, 0.03125, 0.125, 0.5, 0.25, 0.0625, 0.020833]

        # Calculate chi-squared
        chi_squared = 0.0
        for i in range(7):
            chi_squared += (t_values[i] - num_blocks * pi_values[i]) ** 2 / (
                num_blocks * pi_values[i]
            )

        p_value = spc.gammaincc(6 / 2, chi_squared / 2)
        discarded_bits = int(n - num_blocks * block_size)

        return {
            "p_value": p_value,
            "passed": bool(p_value >= 0.01),
            "computational_information": {
                "block_size": int(block_size),
                "num_blocks": int(num_blocks),
                "mu": float(mu),
                "chi_squared": float(chi_squared),
                "t_values": t_values.tolist(),
                "M": int(block_size),
                "N": int(num_blocks),
                "frequency": t_values.tolist(),
                "discarded_bits": discarded_bits,
                "chi_square": float(chi_squared),
                "p_value": float(p_value),
            },
        }

    @staticmethod
    def uniformity_test(p_values):
        """
        Perform uniformity test on a list of p-values using chi-square test.

        This test checks if the p-values are uniformly distributed across 10 bins
        [0, 0.1), [0.1, 0.2), ..., [0.9, 1.0]. This is used to validate that the
        statistical test is working correctly - p-values from a truly random source
        should be uniformly distributed.

        INPUT:

        - ``p_values`` -- **list** or **numpy array**; list of p-values from test sequences

        OUTPUT:

        - **dict**; containing:
          - 'bin_counts': Array of 10 integers showing how many p-values fell in each bin
          - 'chi_squared': Chi-squared statistic
          - 'uniformity_p_value': P-value of the uniformity test
          - 'passed': Boolean indicating if uniformity test passed (p-value >= 0.0001)

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> # Uniformly distributed p-values should pass
            >>> uniform_pvalues = np.linspace(0.05, 0.95, 100)
            >>> result = NISTTests.uniformity_test(uniform_pvalues)
            >>> result['passed']
            True
        """
        filtered = []
        for value in p_values:
            try:
                fval = float(value)
            except (TypeError, ValueError):
                continue
            if math.isnan(fval):
                continue
            filtered.append(fval)

        p_values = np.array(filtered, dtype=float)
        num_sequences = len(p_values)

        if num_sequences == 0:
            return {
                "bin_counts": np.zeros(10, dtype=int),
                "chi_squared": 0.0,
                "uniformity_p_value": 0.0,
                "passed": False,
            }

        # Count p-values in each bin [0, 0.1), [0.1, 0.2), ..., [0.9, 1.0]
        bin_counts = np.zeros(10, dtype=int)
        for p_val in p_values:
            bin_idx = int(np.floor(p_val * 10))
            if bin_idx == 10:  # Handle edge case where p_val == 1.0
                bin_idx = 9
            bin_counts[bin_idx] += 1

        # Expected count in each bin (uniform distribution)
        expected_count = num_sequences / 10.0

        if expected_count == 0:
            uniformity_p_value = 0.0
        else:
            # Chi-squared statistic
            chi_squared = np.sum((bin_counts - expected_count) ** 2 / expected_count)

            # P-value using chi-squared distribution with 9 degrees of freedom
            # Using incomplete gamma function: igamc(df/2, chi2/2)
            uniformity_p_value = spc.gammaincc(9.0 / 2.0, chi_squared / 2.0)

        return {
            "bin_counts": bin_counts,
            "chi_squared": chi_squared if expected_count > 0 else 0.0,
            "uniformity_p_value": uniformity_p_value,
            "passed": bool(uniformity_p_value >= 0.0001),
        }

    @staticmethod
    def run_all_tests(
        sequences,
        test_names=None,
        alpha=0.01,
        block_frequency_block_size=128,
        non_overlapping_template_block_size=9,
        overlapping_template_block_size=9,
        approximate_entropy_block_size=10,
        serial_block_size=16,
        linear_complexity_block_size=500,
        *,
        max_workers=1,
    ):
        """
        Run NIST statistical tests on multiple sequences and return comprehensive results.

        This method mimics the NIST-STS tool behavior by:
        1. Running each test on all sequences
        2. Collecting p-values from each sequence
        3. Computing uniformity test (p-value distribution in 10 bins)
        4. Computing proportion of sequences that passed

        INPUT:

            - ``sequences`` -- **list of numpy arrays**; list of binary sequences to test
            - ``test_names`` -- **list** (optional); names of tests to run. If None, runs all tests.
            Valid names: 'frequency', 'block_frequency', 'cumulative_sums', 'runs', 'longest_run',
            'rank', 'dft', 'non_overlapping_template', 'overlapping_template', 'universal',
            'approximate_entropy', 'random_excursions', 'random_excursions_variant',
            'serial', 'linear_complexity'
            - ``alpha`` -- **float** (default: 0.01); significance level for individual test pass/fail
            - ``block_frequency_block_size`` -- **integer** (default: 128); block size for Block Frequency Test
            - ``non_overlapping_template_block_size`` -- **integer** (default: 968); block size for Non-overlapping Template Test
            - ``overlapping_template_block_size`` -- **integer** (default: 1032); block size for Overlapping Template Test
            - ``approximate_entropy_block_size`` -- **integer** (default: 10); m parameter for Approximate Entropy Test
            - ``serial_block_size`` -- **integer** (default: 16); m parameter for Serial Test
            - ``linear_complexity_block_size`` -- **integer** (default: 500); block size for Linear Complexity Test
            - ``max_workers`` -- **integer** (default: 1, keyword-only); number of worker
              processes running independent test families. ``1`` runs serially in the
              calling process. Results are identical for every worker count: families
              are merged in ``test_names`` order.

        OUTPUT:

            - **dict**; dictionary with test results in NIST-STS format:
            - For each test, includes:
            - 'test_name': Name of the test
            - 'p_values': List of p-values from all sequences
            - 'bin_counts': C1-C10 counts for uniformity test
            - 'uniformity_p_value': P-value of uniformity test
            - 'passed_sequences': Number of sequences that passed
            - 'total_sequences': Total number of sequences tested
            - 'proportion': Proportion of sequences that passed
            - 'passed': Boolean indicating overall test success
                    - 'detailed_results': Per-test raw outputs aggregated by test name.

        RAISES:

            - ``ValueError`` -- if ``max_workers`` is not a positive integer.

        SIDE EFFECTS:

            - With ``max_workers > 1`` and more than one selected test family, starts a
              ``concurrent.futures.ProcessPoolExecutor`` that receives one copy of the
              sequences per worker process.

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> # Generate a few short random sequences
            >>> sequences = [np.random.randint(0, 2, 1000, dtype=np.uint8) for _ in range(3)]
            >>> results = NISTTests.run_all_tests(sequences, test_names=['frequency', 'runs'])
            >>> len(results['tests']) >= 2
            True
            >>> # Independent test families can run in worker processes
            >>> parallel = NISTTests.run_all_tests(
            ...     sequences, test_names=['frequency', 'runs'], max_workers=2)
            >>> parallel['tests'] == results['tests']
            True
            >>> # Run with custom block sizes (like assess --blockfreq 64 --serial 32)
            >>> results = NISTTests.run_all_tests(
            ...     sequences,
            ...     test_names=['block_frequency', 'serial'],
            ...     block_frequency_block_size=64,
            ...     serial_block_size=4)
            >>> len(results['tests']) >= 2
            True
        """
        _validate_max_workers(max_workers)
        if test_names is None:
            # Run all tests
            test_names = [
                "frequency",
                "block_frequency",
                "cumulative_sums",
                "runs",
                "longest_run",
                "rank",
                "dft",
                "non_overlapping_template",
                "overlapping_template",
                "universal",
                "approximate_entropy",
                "random_excursions",
                "random_excursions_variant",
                "serial",
                "linear_complexity",
            ]

        if max_workers > 1 and len(test_names) > 1:
            options = {
                "alpha": alpha,
                "block_frequency_block_size": block_frequency_block_size,
                "non_overlapping_template_block_size": non_overlapping_template_block_size,
                "overlapping_template_block_size": overlapping_template_block_size,
                "approximate_entropy_block_size": approximate_entropy_block_size,
                "serial_block_size": serial_block_size,
                "linear_complexity_block_size": linear_complexity_block_size,
            }
            return _run_test_families_in_parallel(sequences, test_names, options, max_workers)

        def _run_non_overlapping_templates(seq):
            if non_overlapping_template_block_size <= 21:
                return NISTTests.non_overlapping_template_test(
                    seq, block_size=non_overlapping_template_block_size
                )

            templates = NISTTests._load_nonoverlap_templates(9)
            results = []
            for template_idx, tmpl in enumerate(templates):
                result = NISTTests.non_overlapping_template_test_given_template(
                    binary_data=seq,
                    template=tmpl,
                    block_size=non_overlapping_template_block_size,
                    template_index=template_idx,
                )
                result["template_index"] = template_idx
                results.append(result)
            return results

        # Map test names to methods with custom block sizes
        test_methods = {
            "frequency": NISTTests.frequency_test,
            "block_frequency": lambda seq: NISTTests.block_frequency_test(
                seq, block_size=block_frequency_block_size
            ),
            "cumulative_sums": lambda seq: [
                NISTTests.cumulative_sums_test(seq, mode=0),
                NISTTests.cumulative_sums_test(seq, mode=1),
            ],
            "runs": NISTTests.runs_test,
            "longest_run": NISTTests.longest_run_test,
            "rank": NISTTests.rank_test,
            "dft": NISTTests.dft_test,
            "non_overlapping_template": _run_non_overlapping_templates,
            "overlapping_template": lambda seq: NISTTests.overlapping_template_test(
                seq, block_size=overlapping_template_block_size
            ),
            "universal": NISTTests.universal_test,
            "approximate_entropy": lambda seq: NISTTests.approximate_entropy_test(
                seq, m=approximate_entropy_block_size
            ),
            "random_excursions": NISTTests.random_excursions_test,
            "random_excursions_variant": NISTTests.random_excursions_variant_test,
            "serial": lambda seq: NISTTests.serial_test(seq, m=serial_block_size),
            "linear_complexity": lambda seq: NISTTests.linear_complexity_test(
                seq, block_size=linear_complexity_block_size
            ),
        }

        results = {
            "tests": [],
            "num_sequences": len(sequences),
            "alpha": alpha,
            "detailed_results": {},
        }

        for test_name in test_names:
            if test_name not in test_methods:
                continue

            test_method = test_methods[test_name]
            all_p_values = []  # noqa: F841 - preserve the legacy computational body
            test_results = []

            # Run test on each sequence
            for seq in sequences:
                try:
                    result = test_method(seq)
                    if (
                        test_name == "serial"
                        and isinstance(result, dict)
                        and "p_value1" in result
                        and "p_value2" in result
                    ):
                        test_results.append(
                            [
                                {
                                    "p_value": result["p_value1"],
                                    "passed": bool(result["p_value1"] >= alpha),
                                },
                                {
                                    "p_value": result["p_value2"],
                                    "passed": bool(result["p_value2"] >= alpha),
                                },
                            ]
                        )
                    elif isinstance(result, list):
                        # Multiple results (e.g., cumulative sums, serial)
                        test_results.append(result)
                    else:
                        test_results.append([result])
                except Exception as e:
                    # Test failed
                    test_results.append([{"p_value": 0.0, "passed": False, "error": str(e)}])

            # Special handling for random excursion tests
            if test_name in ["random_excursions", "random_excursions_variant"]:
                # These tests return multiple p-values per sequence (one per state)
                # and not all sequences may be testable (need num_cycles >= 500)

                # Determine number of states
                num_states = 8 if test_name == "random_excursions" else 18
                state_names = (
                    [-4, -3, -2, -1, 1, 2, 3, 4]
                    if test_name == "random_excursions"
                    else list(range(-9, 0)) + list(range(1, 10))
                )

                # Process each state separately
                for state_idx in range(num_states):
                    state_p_values = []
                    testable_count = 0
                    per_sequence_details = []

                    for seq_results in test_results:
                        res = seq_results[0]
                        if res.get("testable", False):
                            # This sequence was testable for random excursion
                            p_vals = res.get("p_values", [])
                            if state_idx < len(p_vals):
                                p_value = p_vals[state_idx]
                                # Match NIST assess behavior: values are written with 6 decimal places
                                # and parsed as floats for final report metrics.
                                if p_value is not None and not np.isnan(p_value):
                                    p_value = float(f"{p_value:.6f}")
                                state_p_values.append(p_value)
                                testable_count += 1
                                per_sequence_details.append(
                                    [
                                        {
                                            "p_value": p_value,
                                            "passed": bool(p_value >= alpha),
                                            "testable": True,
                                            "num_cycles": res.get("num_cycles"),
                                            "computational_information": res.get(
                                                "computational_information", {}
                                            ),
                                        }
                                    ]
                                )
                            else:
                                per_sequence_details.append(
                                    [
                                        {
                                            "p_value": np.nan,
                                            "passed": None,
                                            "testable": True,
                                            "num_cycles": res.get("num_cycles"),
                                            "computational_information": res.get(
                                                "computational_information", {}
                                            ),
                                        }
                                    ]
                                )
                        else:
                            per_sequence_details.append(
                                [
                                    {
                                        "p_value": np.nan,
                                        "passed": None,
                                        "testable": False,
                                        "num_cycles": res.get("num_cycles"),
                                        "computational_information": res.get(
                                            "computational_information", {}
                                        ),
                                    }
                                ]
                            )

                    # Compute uniformity and proportion using only strictly positive p-values
                    # (aligns with NIST assess final report behavior for random excursions)
                    positive_p_values = [
                        p for p in state_p_values if p is not None and not np.isnan(p) and p > 0.0
                    ]
                    sample_size = len(positive_p_values)
                    if sample_size > 0:
                        uniformity_result = NISTTests.uniformity_test(positive_p_values)
                        passed_count = sum(1 for p in positive_p_values if p >= alpha)

                        # Minimum pass rate calculation (96% of eligible sequences)
                        threshold = int(0.96 * sample_size)

                        results["tests"].append(
                            {
                                "test_name": f"{test_name}_{state_names[state_idx]}",
                                "p_values": positive_p_values,
                                "bin_counts": uniformity_result["bin_counts"].tolist(),
                                "uniformity_p_value": uniformity_result["uniformity_p_value"],
                                "passed_sequences": passed_count,
                                "total_sequences": sample_size,
                                "proportion": passed_count / sample_size,
                                "passed": bool(
                                    uniformity_result["passed"] and passed_count >= threshold
                                ),
                            }
                        )

                        results["detailed_results"][f"{test_name}_{state_names[state_idx]}"] = (
                            per_sequence_details
                        )
                    else:
                        # Not applicable for any sequence; emit placeholder entry
                        results["tests"].append(
                            {
                                "test_name": f"{test_name}_{state_names[state_idx]}",
                                "p_values": [],
                                "bin_counts": [0] * 10,
                                "uniformity_p_value": 0.0,
                                "passed_sequences": 0,
                                "total_sequences": 0,
                                "proportion": 0.0,
                                "passed": False,
                            }
                        )

                        results["detailed_results"][f"{test_name}_{state_names[state_idx]}"] = (
                            per_sequence_details
                        )
                continue

            # Process results for regular tests
            # Determine if this test returns multiple sub-results
            if (
                len(test_results) > 0
                and isinstance(test_results[0], list)
                and len(test_results[0]) > 1
            ):
                # Multiple sub-tests (e.g., cumulative sums has forward and backward)
                num_subtests = len(test_results[0])
                for subtest_idx in range(num_subtests):
                    subtest_p_values = []
                    per_sequence_details = []
                    for seq_results in test_results:
                        if subtest_idx < len(seq_results):
                            res = seq_results[subtest_idx]
                            p_val = res.get("p_value", res.get("p_value1", 0.0))
                            subtest_p_values.append(p_val)
                            per_sequence_details.append([res])

                    # Compute uniformity and proportion
                    uniformity_result = NISTTests.uniformity_test(subtest_p_values)
                    passed_count = sum(1 for p in subtest_p_values if p >= alpha)

                    # Determine subtest name
                    subtest_name = test_name
                    if test_name == "cumulative_sums":
                        subtest_name = (
                            f"{test_name}_{'forward' if subtest_idx == 0 else 'backward'}"
                        )
                    elif test_name == "serial":
                        subtest_name = f"{test_name}_{subtest_idx + 1}"
                    elif test_name == "non_overlapping_template":
                        subtest_name = f"{test_name}_{subtest_idx}"

                    results["tests"].append(
                        {
                            "test_name": subtest_name,
                            "p_values": subtest_p_values,
                            "bin_counts": uniformity_result["bin_counts"].tolist(),
                            "uniformity_p_value": uniformity_result["uniformity_p_value"],
                            "passed_sequences": passed_count,
                            "total_sequences": len(subtest_p_values),
                            "proportion": passed_count / len(subtest_p_values)
                            if len(subtest_p_values) > 0
                            else 0.0,
                            "passed": bool(
                                uniformity_result["passed"]
                                and passed_count >= 0.96 * len(subtest_p_values)
                            ),
                        }
                    )

                    results["detailed_results"][subtest_name] = per_sequence_details
            else:
                # Single result per sequence
                single_p_values = []
                per_sequence_details = []
                for seq_results in test_results:
                    if isinstance(seq_results, list):
                        res = seq_results[0]
                    else:
                        res = seq_results
                    p_val = res.get("p_value", res.get("p_value1", 0.0))
                    single_p_values.append(p_val)
                    per_sequence_details.append([res])

                # Compute uniformity and proportion
                uniformity_result = NISTTests.uniformity_test(single_p_values)
                passed_count = sum(1 for p in single_p_values if p >= alpha)

                results["tests"].append(
                    {
                        "test_name": test_name,
                        "p_values": single_p_values,
                        "bin_counts": uniformity_result["bin_counts"].tolist(),
                        "uniformity_p_value": uniformity_result["uniformity_p_value"],
                        "passed_sequences": passed_count,
                        "total_sequences": len(single_p_values),
                        "proportion": passed_count / len(single_p_values)
                        if len(single_p_values) > 0
                        else 0.0,
                        "passed": bool(
                            uniformity_result["passed"]
                            and passed_count >= 0.96 * len(single_p_values)
                        ),
                    }
                )

                results["detailed_results"][test_name] = per_sequence_details

        return results

    @staticmethod
    def format_results_nist_style(results):
        """
        Format test results in NIST-STS output style.

        INPUT:

        - ``results`` -- **dict**; results from run_all_tests

        OUTPUT:

        - **str**; formatted string matching NIST-STS output format

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> sequences = [np.random.randint(0, 2, 10000, dtype=np.uint8) for _ in range(10)]
            >>> results = NISTTests.run_all_tests(sequences, test_names=['frequency'])
            >>> output = NISTTests.format_results_nist_style(results)
            >>> 'C1' in output and 'P-VALUE' in output
            True
        """
        base_name_map = {
            "frequency": "Frequency",
            "block_frequency": "BlockFrequency",
            "cumulative_sums": "CumulativeSums",
            "runs": "Runs",
            "longest_run": "LongestRun",
            "rank": "Rank",
            "dft": "FFT",
            "non_overlapping_template": "NonOverlappingTemplate",
            "overlapping_template": "OverlappingTemplate",
            "universal": "Universal",
            "approximate_entropy": "ApproximateEntropy",
            "random_excursions": "RandomExcursions",
            "random_excursions_variant": "RandomExcursionsVariant",
            "serial": "Serial",
            "linear_complexity": "LinearComplexity",
        }

        def _template_from_details(raw_name):
            details = results.get("detailed_results", {}).get(raw_name, [])
            for seq_details in details:
                if not seq_details:
                    continue
                info = seq_details[0].get("computational_information", {})
                template = info.get("Template")
                if template and template != "not_applicable":
                    return template
            return None

        def _format_test_name(raw_name):
            if raw_name.startswith("random_excursions_variant_"):
                state = raw_name.split("_", 3)[-1]
                return f"{base_name_map['random_excursions_variant']}[{state}]"
            if raw_name.startswith("random_excursions_"):
                state = raw_name.split("_", 2)[-1]
                return f"{base_name_map['random_excursions']}[{state}]"
            if raw_name.startswith("cumulative_sums_"):
                suffix = raw_name.split("_", 2)[-1]
                label = "Forward" if suffix == "forward" else "Backward"
                return f"{base_name_map['cumulative_sums']}[{label}]"
            if raw_name.startswith("serial_"):
                idx = raw_name.split("_", 1)[-1]
                return f"{base_name_map['serial']}[{idx}]"
            if raw_name.startswith("non_overlapping_template_"):
                template = _template_from_details(raw_name)
                label = template if template is not None else raw_name.split("_", 3)[-1]
                return f"{base_name_map['non_overlapping_template']}[{label}]"
            base = base_name_map.get(raw_name)
            if base:
                return base
            return raw_name.replace("_", "")

        lines = []
        lines.append("-" * 78)
        lines.append(
            "RESULTS FOR THE UNIFORMITY OF P-VALUES AND THE PROPORTION OF PASSING SEQUENCES"
        )
        lines.append("-" * 78)
        if results.get("input_file"):
            lines.append(f"generator is {results['input_file']}")
            lines.append("-" * 78)
        lines.append(
            " C1  C2  C3  C4  C5  C6  C7  C8  C9 C10  P-VALUE  PROPORTION  STATISTICAL TEST"
        )
        lines.append("-" * 78)

        for test in results["tests"]:
            # Format bin counts (C1-C10)
            bin_str = "".join(f"{count:3d} " for count in test["bin_counts"])

            # Format uniformity p-value / proportion (handle not-testable cases)
            p_values = test.get("p_values", [])
            all_nan = len(p_values) > 0 and all(
                (p is None) or (isinstance(p, float) and np.isnan(p)) for p in p_values
            )
            if test["total_sequences"] == 0 or all_nan:
                p_val_str = "    ---- "
                prop_str = "  ------"
            else:
                p_val = test["uniformity_p_value"]
                if p_val < 0.0001:
                    p_val_str = f"{p_val:8.6f} *"
                else:
                    p_val_str = f"{p_val:8.6f}  "

                # Format proportion
                prop_str = f"{test['passed_sequences']:4d}/{test['total_sequences']:<4d}"

            # Determine if proportion is within acceptable range (96% ± 3σ)
            p_hat = 1.0 - results["alpha"]
            n = test["total_sequences"]
            if n > 0:
                threshold = 3.0 * np.sqrt((p_hat * results["alpha"]) / n)
                prop_min = (p_hat - threshold) * n
                prop_max = (p_hat + threshold) * n

                if test["passed_sequences"] < prop_min or test["passed_sequences"] > prop_max:
                    prop_str += " *"
                else:
                    prop_str += "  "
            else:
                prop_str += "  "

            # Format test name (NIST report style)
            test_name_raw = test["test_name"]
            test_name = _format_test_name(test_name_raw)

            line = f"{bin_str} {p_val_str} {prop_str}  {test_name}"
            lines.append(line)

        lines.append("-" * 78)

        # Add threshold information
        # Calculate thresholds for regular tests and random excursion tests
        n = results["num_sequences"]
        p_hat = 1.0 - results["alpha"]
        threshold = int((p_hat - 3.0 * np.sqrt((p_hat * results["alpha"]) / n)) * n)

        # Check if there are random excursion tests and find their sample size
        re_sample_size = None
        re_threshold = None
        for test in results["tests"]:
            if "random_excursion" in test["test_name"]:
                if re_sample_size is None or test["total_sequences"] > 0:
                    re_sample_size = test["total_sequences"]
                    if re_sample_size > 0:
                        re_threshold = int(
                            (p_hat - 3.0 * np.sqrt((p_hat * results["alpha"]) / re_sample_size))
                            * re_sample_size
                        )
                    else:
                        re_threshold = None
                break

        lines.append("The minimum pass rate for each statistical test with the exception of the")
        lines.append(
            "random excursion (variant) test is approximately = {} for a".format(threshold)
        )
        lines.append("sample size = {} binary sequences.".format(n))

        if re_sample_size is not None and re_sample_size != n:
            lines.append("")
            lines.append("The minimum pass rate for the random excursion (variant) test")
            if re_threshold is None:
                lines.append("is undefined.")
            else:
                lines.append("is approximately = {} for a".format(re_threshold))
                lines.append("sample size = {} binary sequences.".format(re_sample_size))

        lines.append("-" * 78)

        return "\n".join(lines)

    @staticmethod
    def assess(
        file_path,
        bit_length,
        num_sequences,
        input_format="binary",
        tests="111111111111111",
        alpha=0.01,
        block_frequency_block_size=128,
        non_overlapping_template_block_size=9,
        overlapping_template_block_size=9,
        approximate_entropy_block_size=10,
        serial_block_size=16,
        linear_complexity_block_size=500,
        verbose=False,
        *,
        max_workers=1,
    ):
        """
        Run NIST statistical tests on a dataset file (mimics the original sts-2.1.2 assess binary interface).

        This method provides a command-line compatible interface similar to the NIST STS assess binary.
        It reads a file, splits it into sequences, and runs the specified tests.

        INPUT:

        - ``file_path`` -- **str**; path to input file containing binary data
        - ``bit_length`` -- **int**; number of bits per sequence (like -l/--length flag)
        - ``num_sequences`` -- **int**; number of sequences to test (like -n/--numseq flag)
        - ``input_format`` -- **str** (default: 'binary'); file format:
          * 'binary' or 0: packed binary format (8 bits per byte)
          * 'ascii' or 1: ASCII format (one '0' or '1' character per bit)
        - ``tests`` -- **str** (default: '111111111111111'); 15-character string specifying which tests to run.
          Each position corresponds to a test (1=run, 0=skip):
          Position 1: Frequency, 2: Block Frequency, 3: Cumulative Sums, 4: Runs,
          Position 5: Longest Run, 6: Rank, 7: DFT, 8: Non-overlapping Template,
          Position 9: Overlapping Template, 10: Universal, 11: Approximate Entropy,
          Position 12: Random Excursions, 13: Random Excursions Variant,
          Position 14: Serial, 15: Linear Complexity
        - ``alpha`` -- **float** (default: 0.01); significance level
        - ``block_frequency_block_size`` -- **int** (default: 128); like --blockfreq flag
        - ``non_overlapping_template_block_size`` -- **int** (default: 968); like --nonoverlap flag
        - ``overlapping_template_block_size`` -- **int** (default: 1032); like --overlap flag
        - ``approximate_entropy_block_size`` -- **int** (default: 10); like --entropy flag
        - ``serial_block_size`` -- **int** (default: 16); like --serial flag
        - ``linear_complexity_block_size`` -- **int** (default: 500); like --complexity flag
        - ``verbose`` -- **bool** (default: False); print configuration and test selection output
        - ``max_workers`` -- **int** (default: 1, keyword-only); worker processes for
          independent test families, passed to :meth:`run_all_tests`. Results do not
          depend on the worker count.

        OUTPUT:

        - **dict**; test results from run_all_tests()

        EXAMPLES::

            >>> from claasp.analysis.nist_sts import NISTTests
            >>> import numpy as np
            >>> import tempfile
            >>> import os
            >>> # Create a test file with deterministic random binary data
            >>> np.random.seed(12345)
            >>> with tempfile.NamedTemporaryFile(mode='wb', delete=False, suffix='.bin') as f:
            ...     test_data = np.random.randint(0, 256, size=12500, dtype=np.uint8)  # 100,000 bits
            ...     _ = f.write(test_data.tobytes())
            ...     temp_file = f.name
            >>> # Run assess like: ./assess -l 10000 -n 10 -i 1 -f data.bin -g 0 -t 111111111111111
            >>> results = NISTTests.assess(
            ...     file_path=temp_file,
            ...     bit_length=10000,
            ...     num_sequences=10,
            ...     input_format='binary',
            ...     tests='111110000000001', # first 5 and last tests enabled
            ...     verbose=True
            ... )  # doctest: +ELLIPSIS, +NORMALIZE_WHITESPACE
            <BLANKLINE>
            ------------------------------------------------------------------------------
            NIST Statistical Test Suite - Python Implementation
            ------------------------------------------------------------------------------
            Configuration:
                            Bitstream length      : 10000
                            Number of bitstreams  : 10
                            Input format          : Binary
                            Input file            : ...
                            Test selection        : 111110000000001
            <BLANKLINE>
            Test Parameters:
                            Block Frequency block length       : 128
                            NonOverlapping Template block len  : 9
                            Overlapping Template block length  : 9
                            Approximate Entropy block length   : 10
                            Serial block length                : 16
                            Linear Complexity sequence length  : 500
            <BLANKLINE>
            Selected Tests:
                            [01] Frequency
                            [02] BlockFrequency
                            [03] CumulativeSums
                            [04] Runs
                            [05] LongestRun
                            [15] LinearComplexity
            ------------------------------------------------------------------------------
            <BLANKLINE>
            ------------------------------------------------------------------------------
            RESULTS FOR THE UNIFORMITY OF P-VALUES AND THE PROPORTION OF PASSING SEQUENCES
            ------------------------------------------------------------------------------
                        generator is ...
            ------------------------------------------------------------------------------
            C1  C2  C3  C4  C5  C6  C7  C8  C9 C10  P-VALUE  PROPORTION  STATISTICAL TEST
            ------------------------------------------------------------------------------
                        ...
            ------------------------------------------------------------------------------
            The minimum pass rate for each statistical test with the exception of the
            random excursion (variant) test is approximately = 8 for a
            sample size = 10 binary sequences.
            ------------------------------------------------------------------------------
            <BLANKLINE>
            Tests completed successfully.
            >>> [results['tests'][i]['test_name'] for i in range(len(results['tests']))]  # doctest: +NORMALIZE_WHITESPACE
            ['frequency',
            'block_frequency',
            'cumulative_sums_forward',
            'cumulative_sums_backward',
            'runs',
            'longest_run',
            'linear_complexity']
            >>> results['tests'][0]['test_name']
            'frequency'
            >>> expected_p_values = [0.44725458487519887, 0.5891970324313961,
            ...     0.5092538293426723, 0.9362372559720252, 0.9044831479588323,
            ...     0.8258711547035709, 0.49650446090714107, 0.08913092551708612,
            ...     0.920344325445942, 0.5485062355001471]
            >>> len(results['tests'][0]['p_values']) == len(expected_p_values) and all(
            ...     abs(actual - expected) < 1e-15
            ...     for actual, expected in zip(results['tests'][0]['p_values'], expected_p_values))
            True
            >>> results['tests'][0]['bin_counts']
            [1, 0, 0, 0, 2, 3, 0, 0, 1, 3]
            >>> bool(abs(results['tests'][0]['uniformity_p_value'] - 0.1223252280386625) < 1e-15)
            True
            >>> results['tests'][0]['passed_sequences']
            10
            >>> results['tests'][0]['total_sequences']
            10
            >>> results['tests'][0]['proportion']
            1.0
            >>> results['num_sequences']
            10
            >>> results['alpha']
            0.01
            >>> float(results['detailed_results']['frequency'][0][0]['p_value'])
            0.44725458487519887
            >>> results['detailed_results']['frequency'][0][0]['passed']
            True
            >>> results['detailed_results']['frequency'][0][0]['computational_information']
            {'sn': -76.0, 'sn_over_n': -0.0076}
            >>> # Run with custom block sizes: ./assess ... --blockfreq 64 --serial 32
            >>> results = NISTTests.assess(
            ...     file_path=temp_file,
            ...     bit_length=10000,
            ...     num_sequences=10,
            ...     input_format='binary',
            ...     tests='110000000000000',  # Only Frequency and Block Frequency
            ...     block_frequency_block_size=64
            ... )
            >>> len(results['tests']) >= 2
            True
            >>> # Cleanup
            >>> os.unlink(temp_file)
        """
        import numpy as np

        # Validate tests string
        tests = NISTTests._normalize_test_option_list(tests, strict=True)

        # Map test positions to test names
        test_map = [
            "frequency",  # Position 1
            "block_frequency",  # Position 2
            "cumulative_sums",  # Position 3
            "runs",  # Position 4
            "longest_run",  # Position 5
            "rank",  # Position 6
            "dft",  # Position 7
            "non_overlapping_template",  # Position 8
            "overlapping_template",  # Position 9
            "universal",  # Position 10
            "approximate_entropy",  # Position 11
            "random_excursions",  # Position 12
            "random_excursions_variant",  # Position 13
            "serial",  # Position 14
            "linear_complexity",  # Position 15
        ]

        # Select tests based on the tests string
        selected_tests = [test_map[i] for i, bit in enumerate(tests) if bit == "1"]

        if not selected_tests:
            raise ValueError(
                "At least one test must be selected (tests string must contain at least one '1')"
            )

        # Normalize input_format
        if input_format in [0, "0", "ascii", "ASCII"]:
            input_format_display = "ASCII"
            input_format = "ascii"
        elif input_format in [1, "1", "binary", "BINARY", "bin"]:
            input_format_display = "Binary"
            input_format = "binary"
        else:
            raise ValueError(
                f"input_format must be 'ascii' (0) or 'binary' (1), got: {input_format}"
            )

        if verbose:
            # Print configuration summary (matching NIST STS assess binary output)
            print()
            print("-" * 78)
            print("NIST Statistical Test Suite - Python Implementation")
            print("-" * 78)
            print("Configuration:")
            print(f"  Bitstream length      : {bit_length}")
            print(f"  Number of bitstreams  : {num_sequences}")
            print(f"  Input format          : {input_format_display}")
            print(f"  Input file            : {file_path}")
            print(f"  Test selection        : {tests}")
            print()
            print("Test Parameters:")
            print(f"  Block Frequency block length       : {block_frequency_block_size}")
            print(f"  NonOverlapping Template block len  : {non_overlapping_template_block_size}")
            print(f"  Overlapping Template block length  : {overlapping_template_block_size}")
            print(f"  Approximate Entropy block length   : {approximate_entropy_block_size}")
            print(f"  Serial block length                : {serial_block_size}")
            print(f"  Linear Complexity sequence length  : {linear_complexity_block_size}")
            print()
            print("Selected Tests:")
            test_names_display = [
                "Frequency",
                "BlockFrequency",
                "CumulativeSums",
                "Runs",
                "LongestRun",
                "Rank",
                "FFT",
                "NonOverlappingTemplate",
                "OverlappingTemplate",
                "Universal",
                "ApproximateEntropy",
                "RandomExcursions",
                "RandomExcursionsVariant",
                "Serial",
                "LinearComplexity",
            ]
            for i, test_name in enumerate(test_names_display):
                if tests[i] == "1":
                    print(f"  [{i + 1:02d}] {test_name}")
            print("-" * 78)
            print()

        # Calculate total bits needed
        total_bits = bit_length * num_sequences

        # Read the file
        if input_format == "ascii":
            # ASCII format: read as text, each '0' or '1' is one bit
            with open(file_path, "r") as f:
                ascii_data = f.read().replace("\n", "").replace(" ", "")
                if len(ascii_data) < total_bits:
                    raise ValueError(
                        f"File contains {len(ascii_data)} bits, but {total_bits} bits required "
                        f"({bit_length} bits/sequence × {num_sequences} sequences)"
                    )
                # Take only what we need
                ascii_data = ascii_data[:total_bits]
                # Convert to binary array
                full_binary = np.array([int(b) for b in ascii_data], dtype=np.uint8)
        else:
            # Binary format: read as bytes, unpack bits
            with open(file_path, "rb") as f:
                byte_data = f.read()

            bytes_per_sequence = (bit_length + 7) // 8
            padded_bytes_per_sequence = ((bit_length + 31) // 32) * 4
            expected_bytes = bytes_per_sequence * num_sequences
            padded_expected_bytes = padded_bytes_per_sequence * num_sequences

            if len(byte_data) < expected_bytes:
                raise ValueError(
                    f"File contains {len(byte_data) * 8} bits, but {total_bits} bits required "
                    f"({bit_length} bits/sequence × {num_sequences} sequences)"
                )

            sequences = []
            if (
                padded_bytes_per_sequence > bytes_per_sequence
                and len(byte_data) == padded_expected_bytes
            ):
                for i in range(num_sequences):
                    start = i * padded_bytes_per_sequence
                    end = start + padded_bytes_per_sequence
                    chunk = byte_data[start:end]
                    bits = np.unpackbits(np.frombuffer(chunk, dtype=np.uint8))
                    sequences.append(bits[:bit_length])
            else:
                # Unpack to bits
                full_binary = np.unpackbits(np.frombuffer(byte_data, dtype=np.uint8))
                if len(full_binary) < total_bits:
                    raise ValueError(
                        f"File contains {len(full_binary)} bits, but {total_bits} bits required "
                        f"({bit_length} bits/sequence × {num_sequences} sequences)"
                    )
                # Take only what we need
                full_binary = full_binary[:total_bits]
                for i in range(num_sequences):
                    start_idx = i * bit_length
                    end_idx = start_idx + bit_length
                    sequences.append(full_binary[start_idx:end_idx])

        if input_format == "ascii":
            # Split into sequences for ASCII format
            sequences = []
            for i in range(num_sequences):
                start_idx = i * bit_length
                end_idx = start_idx + bit_length
                sequences.append(full_binary[start_idx:end_idx])

        # Run tests with specified parameters
        results = NISTTests.run_all_tests(
            sequences=sequences,
            test_names=selected_tests,
            alpha=alpha,
            block_frequency_block_size=block_frequency_block_size,
            non_overlapping_template_block_size=non_overlapping_template_block_size,
            overlapping_template_block_size=overlapping_template_block_size,
            approximate_entropy_block_size=approximate_entropy_block_size,
            serial_block_size=serial_block_size,
            linear_complexity_block_size=linear_complexity_block_size,
            max_workers=max_workers,
        )
        results["input_file"] = file_path

        # Format and print results in NIST-STS style
        formatted_output = NISTTests.format_results_nist_style(results)
        if verbose:
            print(formatted_output)
            print("\nTests completed successfully.")

        return results


_COMP_INFO_KEY_MAP = {
    "the_nth_partial_sum": "sn",
    "s_n_n": "sn_over_n",
    "chi_2": "chi_squared",
    "chi_squared": "chi_squared",
    "of_substrings": "num_blocks",
    "number_of_substrings": "num_blocks",
    "block_length": "block_size",
    "block_length_m": "m",
    "sequence_length_n": "n",
    "n_sequence_length": "n",
    "m_block_length_of_1s": "m",
    "block_length_of_1s": "m",
    "length_of_substring": "M",
    "m_length_of_substring": "M",
    "n_number_of_substrings": "N",
    "lambda": "LAMBDA",
    "lambda_m_m_1_2_m": "LAMBDA",
    "eta": "eta",
    "the_maximum_partial_sum": "max_partial_sum",
    "maximum_partial_sum": "max_partial_sum",
    "del_1": "delta1",
    "del_2": "delta2",
    "psi_m_1": "psi_m_minus_1",
    "psi_m_2": "psi_m_minus_2",
    "probability_p_32": "P_32",
    "probability_p_31": "P_31",
    "probability_p_30": "P_30",
    "p_32": "P_32",
    "p_31": "P_31",
    "p_30": "P_30",
    "frequency_f_32": "F_32",
    "frequency_f_31": "F_31",
    "frequency_f_30": "F_30",
    "f_32": "F_32",
    "f_31": "F_31",
    "f_30": "F_30",
    "number_of_matrices": "num_matrices",
    "of_matrices": "num_matrices",
    "_of_matrices": "num_matrices",
    "matrices": "num_matrices",
}


# Parsing utilities for tokenizing and normalizing NIST STS output.
def _normalize_key(text: str) -> str:
    text = text.strip().lower()
    normalized = []
    last_sep = False
    for ch in text:
        if ch.isalnum():
            normalized.append(ch)
            last_sep = False
        elif not last_sep:
            normalized.append("_")
            last_sep = True
    return "".join(normalized).strip("_")


def _parse_value(val: str) -> Any:
    val = val.strip()
    try:
        if "." in val or "e" in val.lower():
            return float(val)
        return int(val)
    except ValueError:
        return val


def _parse_number_token(text: str) -> Optional[float]:
    text = text.strip()
    if not text:
        return None
    token = ""
    for ch in text:
        if ch in "0123456789+-eE.":
            token += ch
        else:
            break
    if not token or token in {"+", "-", "."}:
        return None
    try:
        return float(token)
    except ValueError:
        return None


def _parse_int_token(text: str) -> Optional[int]:
    text = text.strip()
    if not text:
        return None
    token = ""
    for ch in text:
        if ch in "0123456789+-":
            token += ch
        else:
            break
    if not token or token in {"+", "-"}:
        return None
    try:
        return int(token)
    except ValueError:
        return None


def _parse_int_after_phrase(line_lower: str, phrase: str) -> Optional[int]:
    idx = line_lower.find(phrase)
    if idx == -1:
        return None
    after = line_lower[idx + len(phrase) :]
    eq_idx = after.find("=")
    if eq_idx != -1:
        after = after[eq_idx + 1 :]
    return _parse_int_token(after)


def _parse_float_after_phrase(line_lower: str, phrase: str) -> Optional[float]:
    idx = line_lower.find(phrase)
    if idx == -1:
        return None
    after = line_lower[idx + len(phrase) :]
    eq_idx = after.find("=")
    if eq_idx != -1:
        after = after[eq_idx + 1 :]
    return _parse_number_token(after)


def _parse_int_before_phrase(line_lower: str, phrase: str) -> Optional[int]:
    idx = line_lower.find(phrase)
    if idx == -1:
        return None
    before = line_lower[:idx].strip()
    if not before:
        return None
    for token in reversed(before.split()):
        value = _parse_int_token(token)
        if value is not None:
            return value
    return None


def _parse_comp_info_line(line: str) -> Optional[tuple]:
    if not line.startswith("("):
        return None
    close_idx = line.find(")")
    eq_idx = line.find("=")
    if close_idx == -1 or eq_idx == -1 or close_idx > eq_idx:
        return None
    key = line[close_idx + 1 : eq_idx].strip()
    if not key:
        return None
    value = _parse_value(line[eq_idx + 1 :].strip())
    return key, value


def _parse_header_info(line: str) -> Optional[dict[str, Any]]:
    tokens = line.replace("=", " = ").split()
    mapping: dict[str, str] = {}
    i = 0
    while i + 2 < len(tokens):
        key = tokens[i]
        if tokens[i + 1] == "=":
            mapping[key] = tokens[i + 2]
            i += 3
        else:
            i += 1
    required = {"LAMBDA", "M", "N", "m", "n"}
    if not required.issubset(mapping.keys()):
        return None
    try:
        return {
            "LAMBDA": float(mapping["LAMBDA"]),
            "M": int(mapping["M"]),
            "N": int(mapping["N"]),
            "m": int(mapping["m"]),
            "n": int(mapping["n"]),
        }
    except ValueError:
        return None


def _is_pvalue_label_prefix(line_lower: str, value_idx: int) -> bool:
    j = value_idx - 1
    while j >= 0 and line_lower[j] in "-_ ":
        j -= 1
    return j >= 0 and line_lower[j] == "p"


def _parse_pvalue_label(line: str) -> Optional[str]:
    line_lower = line.lower()
    value_idx = line_lower.find("value")
    if value_idx == -1 or not _is_pvalue_label_prefix(line_lower, value_idx):
        return None
    digits = ""
    for ch in line_lower[value_idx + len("value") :]:
        if ch.isdigit():
            digits += ch
        else:
            break
    if digits:
        return f"p_value{digits}"
    return None


def _parse_pvalue_from_line(line: str) -> Optional[float]:
    line_lower = line.lower()
    value_idx = line_lower.find("value")
    if value_idx == -1 or not _is_pvalue_label_prefix(line_lower, value_idx):
        return None
    eq_idx = line_lower.find("=", value_idx + len("value"))
    if eq_idx == -1:
        return None
    return _parse_number_token(line_lower[eq_idx + 1 :])


def _extract_label(line: str, default_label: str | None = None) -> str | None:
    pvalue_label = _parse_pvalue_label(line)
    if pvalue_label:
        return pvalue_label

    line_lower = line.lower()
    state_value = _parse_int_after_phrase(line_lower, "state")
    if state_value is not None:
        return str(state_value)

    template_value = _parse_int_after_phrase(line_lower, "template")
    if template_value is not None:
        return f"template_{template_value}"

    if "forward" in line_lower:
        return "forward"
    if "backward" in line_lower:
        return "backward"

    return default_label


# Parsers for specific NIST STS stats outputs (cumulative sums, linear complexity, templates).
def _parse_cumulative_sums_stats(
    path: str, alpha: float = 0.01, direction: str | None = None
) -> list[dict]:
    comp_info: Any
    results: list[dict] = []
    current_seq = -1
    current_dir = None
    in_comp_info = False
    by_seq: dict[int, dict[str, dict[str, Any]]] = {}

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue

            if "cumulative sums (forward)" in line.lower():
                current_dir = "forward"
                current_seq += 1
                by_seq.setdefault(current_seq, {}).setdefault(current_dir, {})
                in_comp_info = False
                continue
            if (
                "cumulative sums (backward)" in line.lower()
                or "cumulative sums (reverse)" in line.lower()
            ):
                current_dir = "backward"
                by_seq.setdefault(current_seq, {}).setdefault(current_dir, {})
                in_comp_info = False
                continue

            if line.lower().startswith("computational information"):
                in_comp_info = True
                continue
            if in_comp_info and line.startswith("-"):
                continue

            if in_comp_info and current_dir is not None:
                comp_info = _parse_comp_info_line(line)
                if comp_info:
                    key, value = comp_info
                    key = _normalize_key(key)
                    key = _COMP_INFO_KEY_MAP.get(key, key)
                    by_seq[current_seq][current_dir][key] = value
                    continue

            if current_dir is not None:
                p_value = _parse_pvalue_from_line(line)
                if p_value is not None:
                    by_seq[current_seq][current_dir]["p_value"] = float(p_value)
                    continue

    directions = [direction] if direction in {"forward", "backward"} else ["forward", "backward"]

    for seq_index in sorted(by_seq.keys()):
        for dir_name in directions:
            data = by_seq[seq_index].get(dir_name, {})
            p_value = data.get("p_value")
            passed = p_value is not None and p_value >= alpha
            comp_info = {
                "max_partial_sum": data.get("max_partial_sum"),
            }

            results.append(
                {
                    "p_value": float(p_value) if p_value is not None else float("nan"),
                    "passed": passed,
                    "computational_information": comp_info,
                    "sequence_index": seq_index,
                    "label": "main",
                }
            )

    return results


def _parse_linear_complexity_stats(path: str, alpha: float = 0.01) -> list[dict]:
    results: list[dict] = []
    current_m = None
    current_n = None
    discarded_bits = None

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue

            line_lower = line.lower()
            m_value = _parse_int_after_phrase(line_lower, "m (substring length)")
            if m_value is not None:
                current_m = m_value
                continue

            n_value = _parse_int_after_phrase(line_lower, "n (number of substrings)")
            if n_value is not None:
                current_n = n_value
                continue

            discarded_value = _parse_int_before_phrase(line_lower, "bits were discarded")
            if discarded_value is not None:
                discarded_bits = discarded_value
                continue

            parts = line.split()
            if len(parts) >= 9:
                try:
                    frequency = [int(parts[i]) for i in range(7)]
                    chi_square = (
                        float(parts[7]) if parts[7].lower() not in {"nan", "-nan"} else float("nan")
                    )
                    p_value = (
                        float(parts[8]) if parts[8].lower() not in {"nan", "-nan"} else float("nan")
                    )
                except ValueError:
                    frequency = None
                if frequency is not None:
                    comp_info = {
                        "M": current_m,
                        "N": current_n,
                        "frequency": frequency,
                        "discarded_bits": discarded_bits if discarded_bits is not None else 0,
                        "chi_square": chi_square,
                        "p_value": p_value,
                    }
                    results.append(
                        {
                            "p_value": p_value,
                            "passed": p_value >= alpha,
                            "computational_information": comp_info,
                            "sequence_index": len(results),
                            "label": "main",
                        }
                    )
                    continue

    return results


def _parse_non_overlapping_template_stats(path: str, alpha: float = 0.01) -> list[dict]:
    results: list[dict] = []
    current_seq = -1
    header_info: dict[str, Any] = {}

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue

            if "nonperiodic templates test" in line.lower():
                current_seq += 1
                header_info = {}
                continue

            header = _parse_header_info(line)
            if header:
                header_info = header
                continue

            parts = line.split()
            if len(parts) >= 13 and all(ch in "01" for ch in parts[0]):
                try:
                    w_values = [int(x) for x in parts[1:9]]
                    chi_squared = float(parts[9])
                    p_value = float(parts[10])
                    assignment = parts[11]
                    index = int(parts[12])
                except ValueError:
                    continue
                if assignment not in {"SUCCESS", "FAILURE"}:
                    continue
                template = parts[0]

                comp_info = {
                    **header_info,
                    "Index": index,
                    "Template": template,
                    "W": w_values,
                    "Chi^2": chi_squared,
                    "P_value": p_value,
                }

                results.append(
                    {
                        "p_value": p_value,
                        "passed": p_value >= alpha,
                        "computational_information": comp_info,
                        "sequence_index": max(current_seq, 0),
                        "label": f"template_{index}",
                    }
                )

    return results


def parse_nist_stats(path: str, test_config: dict[str, Any], alpha: float = 0.01) -> list[dict]:
    """Parse per-sequence statistics from a NIST test's text artifact.

    EXAMPLES::

        >>> from pathlib import Path
        >>> from tempfile import TemporaryDirectory
        >>> with TemporaryDirectory() as directory:
        ...     path = Path(directory) / "stats.txt"
        ...     _ = path.write_text("p_value = 0.5\\n")
        ...     rows = parse_nist_stats(str(path), {"name": "frequency", "per_sequence": 1})
        >>> rows[0]["p_value"], rows[0]["passed"]
        (0.5, True)
    """
    if test_config.get("table_parser") == "non_overlapping_template":
        return _parse_non_overlapping_template_stats(path, alpha)
    if test_config.get("table_parser") == "cumulative_sums":
        return _parse_cumulative_sums_stats(path, alpha, direction=test_config.get("direction"))
    if test_config.get("table_parser") == "linear_complexity":
        return _parse_linear_complexity_stats(path, alpha)

    p_value: Any
    results: list[dict] = []
    comp_info: dict[str, Any] = {}
    in_comp_info = False
    table_parser = test_config.get("table_parser")

    per_sequence = test_config.get("per_sequence")
    if per_sequence is None:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                line_lower = raw.lower()
                value = _parse_int_after_phrase(line_lower, "number of templates")
                if value is not None:
                    per_sequence = value
                    break
    if per_sequence is None:
        per_sequence = 1

    p_index = 0
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            if line.lower().startswith("computational information"):
                in_comp_info = True
                comp_info = {}
                continue
            if in_comp_info and line.startswith("-"):
                continue
            if in_comp_info:
                line_lower = line.lower()
                discarded_value = _parse_int_before_phrase(line_lower, "bits were discarded")
                if discarded_value is not None:
                    comp_info["discarded_bits"] = discarded_value
                    continue
                comp_info_item = _parse_comp_info_line(line)
                if comp_info_item:
                    key, value = comp_info_item
                    key = _normalize_key(key)
                    key = _COMP_INFO_KEY_MAP.get(key, key)
                    comp_info[key] = value
                    continue

            p_value = _parse_pvalue_from_line(line)
            if p_value is not None:
                p_value = float(p_value)
                label = _extract_label(line)
                sequence_index = p_index // per_sequence
                sub_index = p_index % per_sequence
                if label is None:
                    labels = test_config.get("labels")
                    if labels and sub_index < len(labels):
                        label = str(labels[sub_index])
                results.append(
                    {
                        "p_value": p_value,
                        "passed": p_value >= alpha,
                        "computational_information": comp_info or {},
                        "sequence_index": sequence_index,
                        "label": label or "main",
                    }
                )
                in_comp_info = False
                if test_config.get("name") == "serial" and per_sequence > 1:
                    if sub_index == per_sequence - 1:
                        comp_info = {}
                else:
                    comp_info = {}
                p_index += 1
                continue

            if table_parser == "linear_complexity":
                parts = line.split()
                if len(parts) >= 9:
                    try:
                        p_value = (
                            float(parts[8])
                            if parts[8].lower() not in {"nan", "-nan"}
                            else float("nan")
                        )
                    except ValueError:
                        p_value = float("nan")
                    sequence_index = p_index // per_sequence
                    results.append(
                        {
                            "p_value": p_value,
                            "passed": p_value >= alpha,
                            "computational_information": comp_info or {},
                            "sequence_index": sequence_index,
                            "label": "main",
                        }
                    )
                    in_comp_info = False
                    comp_info = {}
                    p_index += 1
                    continue

            if table_parser == "overlapping_template":
                parts = line.split()
                if len(parts) >= 9:
                    try:
                        freq = [int(parts[i]) for i in range(6)]
                        chi_squared = (
                            float(parts[6])
                            if parts[6].lower() not in {"nan", "-nan"}
                            else float("nan")
                        )
                        p_value = (
                            float(parts[7])
                            if parts[7].lower() not in {"nan", "-nan"}
                            else float("nan")
                        )
                    except ValueError:
                        freq = None
                    if freq is None:
                        continue
                    comp_info = {
                        **(comp_info or {}),
                        "FREQUENCY_0_1_2_3_4_>=5": freq,
                        "Chi^2": chi_squared,
                        "P_value": p_value,
                    }
                    if "num_blocks" in comp_info and "N" not in comp_info:
                        comp_info["N"] = comp_info["num_blocks"]
                    sequence_index = p_index // per_sequence
                    results.append(
                        {
                            "p_value": p_value,
                            "passed": p_value >= alpha,
                            "computational_information": comp_info or {},
                            "sequence_index": sequence_index,
                            "label": "main",
                        }
                    )
                    in_comp_info = False
                    comp_info = {}
                    p_index += 1
                    continue

    if test_config.get("name") == "serial" and results:
        by_seq: dict[int, dict[str, Any]] = {}
        for record in results:
            seq_index = record.get("sequence_index", 0)
            comp_info = record.get("computational_information") or {}
            if comp_info:
                by_seq.setdefault(seq_index, comp_info)
        for record in results:
            seq_index = record.get("sequence_index", 0)
            if not record.get("computational_information") and seq_index in by_seq:
                record["computational_information"] = by_seq[seq_index]

    return results


# Diagnostics for identifying missing or not-applicable stats output.
def _detect_nist_skip_reason(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read().lower()
    except OSError:
        return "stats.txt not readable"

    if "error:" in content or "unable to allocate" in content:
        return "test error in NIST output"
    if "not applicable" in content:
        return "test not applicable for this dataset"
    if "aborted" in content:
        return "test aborted by NIST STS"
    if "nan" in content and "p-value" in content:
        return "p-value undefined in NIST output"
    return "no p-values found in stats.txt"


def _stats_indicates_not_applicable(path: str) -> bool:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read().lower()
    except OSError:
        return True

    if "number of substrings" in content and "= 0" in content:
        return True
    if "error:" in content or "unable to allocate" in content:
        return True
    if "p-value" in content and "nan" in content:
        return True
    return False


# Report-name normalization for matching final analysis entries to test ids.
def _normalize_test_name(name: str) -> str:
    normalized = "".join(ch for ch in name.lower() if ch.isalnum())
    if normalized in {"dft", "fft", "fouriertransform"}:
        return "fft"
    if normalized.startswith("cumulativesums"):
        return "cumulativesums"
    if normalized.startswith("nonoverlappingtemplate"):
        return "nonoverlappingtemplate"
    if normalized.startswith("overlappingtemplate"):
        return "overlappingtemplate"
    if normalized.startswith("randomexcursionsvariant"):
        return "randomexcursionsvariant"
    if normalized.startswith("randomexcursions"):
        return "randomexcursions"
    if normalized.startswith("serial"):
        return "serial"
    return normalized


# Parsers for NIST final report formats.
def parse_final_analysis_report(path: str) -> list[dict[str, Any]]:
    """Parse NIST summary rows, retaining undefined values and subtest names.

    EXAMPLES::

        >>> from pathlib import Path
        >>> from tempfile import TemporaryDirectory
        >>> with TemporaryDirectory() as directory:
        ...     path = Path(directory) / "finalAnalysisReport.txt"
        ...     _ = path.write_text("0 0 0 0 0 0 0 0 0 1 0.5 1/1 Frequency\\n")
        ...     rows = parse_final_analysis_report(str(path))
        >>> rows[0]["test_name"], rows[0]["passed_sequences"]
        ('Frequency', 1)
    """
    rows: list[dict[str, Any]] = []

    def _next_value(parts: list[str], start: int) -> Optional[tuple]:
        idx = start
        while idx < len(parts):
            token = parts[idx].strip("*")
            if token:
                return token, idx + 1
            idx += 1
        return None

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 12:
                continue
            try:
                counts = [int(x) for x in parts[:10]]
            except ValueError:
                continue

            idx = 10
            next_value = _next_value(parts, idx)
            if next_value is None:
                continue
            p_value_raw, idx = next_value

            next_value = _next_value(parts, idx)
            if next_value is None:
                continue
            proportion_raw, idx = next_value
            test_name = " ".join(parts[idx:]).strip()
            if not test_name:
                continue

            uniformity_defined = p_value_raw != "----"
            if uniformity_defined:
                p_value = float(p_value_raw)
            else:
                p_value = float("nan")

            if proportion_raw == "------":
                passed = 0
                total = 0
            elif "/" in proportion_raw:
                passed_str, total_str = proportion_raw.split("/", 1)
                passed = int(passed_str)
                total = int(total_str)
            else:
                continue

            rows.append(
                {
                    "test_name": test_name,
                    "normalized_name": _normalize_test_name(test_name),
                    "bin_counts": counts,
                    "uniformity_p_value": p_value,
                    "uniformity_defined": uniformity_defined,
                    "passed_sequences": passed,
                    "total_sequences": total,
                    "proportion": (passed / total) if total else 0.0,
                }
            )
    return rows
