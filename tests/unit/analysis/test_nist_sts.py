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


import pytest

from claasp.analysis.nist_sts import NISTTests

np = pytest.importorskip("numpy")
pytest.importorskip("scipy")


class TestNISTTests:
    """Test suite for NIST Statistical Test Suite (SP 800-22) implementation."""

    @pytest.fixture
    def random_binary_sequence(self):
        """Generate a random binary sequence for testing."""
        np.random.seed(42)
        return np.random.randint(0, 2, 10000, dtype=np.uint8)

    @pytest.fixture
    def random_packed_bytes(self):
        """Generate random data in packed bytes format."""
        np.random.seed(42)
        # Generate 1250 bytes (which will expand to 10000 bits)
        return bytes(np.random.randint(0, 256, 1250, dtype=np.uint8))

    @pytest.fixture
    def alternating_sequence(self):
        """Generate an alternating binary sequence (010101...)."""
        return np.array([i % 2 for i in range(10000)], dtype=np.uint8)

    @pytest.fixture
    def all_zeros(self):
        """Generate a sequence of all zeros."""
        return np.zeros(10000, dtype=np.uint8)

    @pytest.fixture
    def all_ones(self):
        """Generate a sequence of all ones."""
        return np.ones(10000, dtype=np.uint8)

    @staticmethod
    def _assert_not_applicable_or_failed(result):
        assert isinstance(result, dict)
        assert "passed" in result
        assert result["passed"] in (False, None)
        if "p_value" in result and result["p_value"] is not None:
            p_value = result["p_value"]
            if isinstance(p_value, (float, np.floating)) and np.isnan(p_value):
                return
            assert 0 <= p_value <= 1

    def test_frequency_test_random(self, random_binary_sequence):
        """Test frequency (monobit) test with random data."""
        result = NISTTests.frequency_test(random_binary_sequence)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert isinstance(result["p_value"], (float, np.floating))
        assert isinstance(result["passed"], (bool, np.bool_))
        assert 0 <= result["p_value"] <= 1

    def test_frequency_test_biased(self, all_zeros):
        """Test frequency test with biased data (should fail)."""
        result = NISTTests.frequency_test(all_zeros)

        assert result["passed"] is False
        assert result["p_value"] < 0.01

    def test_block_frequency_test_random(self, random_binary_sequence):
        """Test block frequency test with random data."""
        result = NISTTests.block_frequency_test(random_binary_sequence, block_size=100)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert 0 <= result["p_value"] <= 1

    def test_block_frequency_test_alternating(self, alternating_sequence):
        """Test block frequency test with alternating sequence."""
        result = NISTTests.block_frequency_test(alternating_sequence, block_size=100)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert 0 <= result["p_value"] <= 1

    def test_cumulative_sums_test_forward(self, random_binary_sequence):
        """Test cumulative sums test in forward mode."""
        result = NISTTests.cumulative_sums_test(random_binary_sequence, mode=0)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert 0 <= result["p_value"] <= 1

    def test_cumulative_sums_test_backward(self, random_binary_sequence):
        """Test cumulative sums test in backward mode."""
        result = NISTTests.cumulative_sums_test(random_binary_sequence, mode=1)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert 0 <= result["p_value"] <= 1

    def test_runs_test_random(self, random_binary_sequence):
        """Test runs test with random data."""
        result = NISTTests.runs_test(random_binary_sequence)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert 0 <= result["p_value"] <= 1

    def test_runs_test_alternating(self, alternating_sequence):
        """Test runs test with alternating sequence (should have many runs)."""
        result = NISTTests.runs_test(alternating_sequence)

        assert isinstance(result, dict)
        assert "p_value" in result

    def test_longest_run_test_random(self, random_binary_sequence):
        """Test longest run of ones test with random data."""
        result = NISTTests.longest_run_test(random_binary_sequence)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert 0 <= result["p_value"] <= 1

    def test_rank_test_random(self, random_binary_sequence):
        """Test binary matrix rank test with random data."""
        result = NISTTests.rank_test(random_binary_sequence)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert 0 <= result["p_value"] <= 1

    def test_dft_test_random(self, random_binary_sequence):
        """Test discrete Fourier transform (spectral) test with random data."""
        result = NISTTests.dft_test(random_binary_sequence)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert 0 <= result["p_value"] <= 1

    def test_dft_test_periodic(self):
        """Test DFT test with periodic sequence (should fail)."""
        # Create a periodic sequence with period 100
        periodic = np.tile([1, 0] * 50, 100)
        result = NISTTests.dft_test(periodic)

        assert isinstance(result, dict)
        assert "p_value" in result

    def test_non_overlapping_template_test_random(self, random_binary_sequence):
        """Test non-overlapping template matching test with random data."""
        result = NISTTests.non_overlapping_template_test(random_binary_sequence, block_size=100)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert 0 <= result["p_value"] <= 1

    def test_overlapping_template_test_random(self, random_binary_sequence):
        """Test overlapping template matching test with random data."""
        result = NISTTests.overlapping_template_test(random_binary_sequence, block_size=1000)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert 0 <= result["p_value"] <= 1

    def test_universal_test_random(self, random_binary_sequence):
        """Test Maurer's universal statistical test with random data."""
        result = NISTTests.universal_test(random_binary_sequence)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        if result["passed"] is None:
            assert isinstance(result["p_value"], (float, np.floating))
            assert np.isnan(result["p_value"])
        else:
            assert 0 <= result["p_value"] <= 1

    def test_approximate_entropy_test_random(self, random_binary_sequence):
        """Test approximate entropy test with random data."""
        result = NISTTests.approximate_entropy_test(random_binary_sequence, m=2)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert 0 <= result["p_value"] <= 1

    def test_random_excursions_test_random(self, random_binary_sequence):
        """Test random excursions test with random data."""
        result = NISTTests.random_excursions_test(random_binary_sequence)

        assert isinstance(result, dict)
        # This test returns p_values (plural) as it tests multiple states
        assert "p_values" in result or "p_value" in result
        assert "passed" in result

    def test_random_excursions_variant_test_random(self, random_binary_sequence):
        """Test random excursions variant test with random data."""
        result = NISTTests.random_excursions_variant_test(random_binary_sequence)

        assert isinstance(result, dict)
        # This test returns p_values (plural) as it tests multiple states
        assert "p_values" in result or "p_value" in result
        assert "passed" in result

    def test_serial_test_random(self, random_binary_sequence):
        """Test serial test with random data."""
        result = NISTTests.serial_test(random_binary_sequence, m=2)

        assert isinstance(result, dict)
        # Serial test returns p_value1 and p_value2
        assert "p_value1" in result or "p_value" in result
        assert "passed" in result

    def test_linear_complexity_test_random(self, random_binary_sequence):
        """Test linear complexity test with random data."""
        result = NISTTests.linear_complexity_test(random_binary_sequence, block_size=500)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert 0 <= result["p_value"] <= 1

    def test_short_sequence_handling(self):
        """Test that methods handle short sequences appropriately."""
        short_seq = np.random.randint(0, 2, 100, dtype=np.uint8)

        # These should still return valid results or handle gracefully
        result = NISTTests.frequency_test(short_seq)
        assert isinstance(result, dict)

        result = NISTTests.runs_test(short_seq)
        assert isinstance(result, dict)

    def test_edge_case_minimum_length(self):
        """Test with minimum viable sequence lengths."""
        min_seq = np.random.randint(0, 2, 1000, dtype=np.uint8)

        # Basic tests should work with 1000 bits
        result = NISTTests.frequency_test(min_seq)
        assert isinstance(result, dict)
        assert "p_value" in result

    def test_invalid_input_handling(self):
        """Test that methods handle invalid inputs gracefully."""
        # Test with non-binary values (should ideally be handled or raise error)
        invalid_seq = np.array([0, 1, 2, 3], dtype=np.uint8)

        # Depending on implementation, this might raise an error or handle it
        # For now, just ensure it doesn't crash unexpectedly
        try:
            result = NISTTests.frequency_test(invalid_seq)
            # If it doesn't raise, it should return a valid dict
            assert isinstance(result, dict)
        except ValueError:
            # It's acceptable to raise an error for invalid input
            pass

    def test_deterministic_behavior(self):
        """Test that same input produces same output (deterministic)."""
        np.random.seed(123)
        seq = np.random.randint(0, 2, 5000, dtype=np.uint8)

        result1 = NISTTests.frequency_test(seq)
        result2 = NISTTests.frequency_test(seq)

        assert result1["p_value"] == result2["p_value"]
        assert result1["passed"] == result2["passed"]

    def test_all_tests_return_format_consistency(self, random_binary_sequence):
        """Test that all tests return consistent dictionary format."""
        tests = [
            lambda: NISTTests.frequency_test(random_binary_sequence),
            lambda: NISTTests.block_frequency_test(random_binary_sequence, block_size=100),
            lambda: NISTTests.cumulative_sums_test(random_binary_sequence, mode=0),
            lambda: NISTTests.runs_test(random_binary_sequence),
            lambda: NISTTests.longest_run_test(random_binary_sequence),
            lambda: NISTTests.rank_test(random_binary_sequence),
            lambda: NISTTests.dft_test(random_binary_sequence),
            lambda: NISTTests.non_overlapping_template_test(random_binary_sequence),
            lambda: NISTTests.overlapping_template_test(random_binary_sequence),
            lambda: NISTTests.universal_test(random_binary_sequence),
            lambda: NISTTests.approximate_entropy_test(random_binary_sequence, m=2),
            lambda: NISTTests.random_excursions_test(random_binary_sequence),
            lambda: NISTTests.random_excursions_variant_test(random_binary_sequence),
            lambda: NISTTests.serial_test(random_binary_sequence, m=2),
            lambda: NISTTests.linear_complexity_test(random_binary_sequence, block_size=500),
        ]

        for test_func in tests:
            result = test_func()
            assert isinstance(result, dict), "Test did not return a dict"
            assert "passed" in result, "Test result missing 'passed' key"
            # All tests should have some form of p_value
            assert any(key in result for key in ["p_value", "p_values", "p_value1"]), (
                "Test result missing p_value key"
            )

    def test_packed_bytes_format_frequency(self, random_packed_bytes):
        """Test frequency test with packed bytes input."""
        result = NISTTests.frequency_test(random_packed_bytes)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert "passed" in result
        assert 0 <= result["p_value"] <= 1

    def test_packed_bytes_format_block_frequency(self, random_packed_bytes):
        """Test block frequency test with packed bytes input."""
        result = NISTTests.block_frequency_test(random_packed_bytes, block_size=100)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert 0 <= result["p_value"] <= 1

    def test_packed_bytes_format_runs(self, random_packed_bytes):
        """Test runs test with packed bytes input."""
        result = NISTTests.runs_test(random_packed_bytes)

        assert isinstance(result, dict)
        assert "p_value" in result
        assert 0 <= result["p_value"] <= 1

    def test_packed_bytes_vs_binary_array_equivalence(self):
        """Test that packed bytes and binary array give same results."""
        # Create a known sequence
        test_bytes = b"\xa5" * 100  # 10100101 pattern

        # Convert to binary array manually
        binary_array = np.array(
            [int(bit) for byte in test_bytes for bit in format(byte, "08b")], dtype=np.uint8
        )

        # Test frequency test
        result_bytes = NISTTests.frequency_test(test_bytes)
        result_array = NISTTests.frequency_test(binary_array)

        assert result_bytes["p_value"] == result_array["p_value"]
        assert result_bytes["passed"] == result_array["passed"]

    def test_packed_bytes_multiple_tests(self, random_packed_bytes):
        """Test that multiple tests work with packed bytes format."""
        tests = [
            lambda: NISTTests.frequency_test(random_packed_bytes),
            lambda: NISTTests.runs_test(random_packed_bytes),
            lambda: NISTTests.block_frequency_test(random_packed_bytes, block_size=100),
            lambda: NISTTests.cumulative_sums_test(random_packed_bytes, mode=0),
        ]

        for test_func in tests:
            result = test_func()
            assert isinstance(result, dict)
            assert "p_value" in result
            assert "passed" in result

    def test_ensure_binary_array_helper(self):
        """Test the _ensure_binary_array helper function directly."""
        # Test with packed bytes
        packed = b"\xff\x00"
        result = NISTTests._ensure_binary_array(packed)
        expected = np.array([1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0], dtype=np.uint8)
        np.testing.assert_array_equal(result, expected)

        # Test with binary array (pass-through)
        binary = np.array([1, 0, 1, 0], dtype=np.uint8)
        result = NISTTests._ensure_binary_array(binary)
        np.testing.assert_array_equal(result, binary)

        # Test with bytearray
        ba = bytearray([0xA5])
        result = NISTTests._ensure_binary_array(ba)
        expected = np.array([1, 0, 1, 0, 0, 1, 0, 1], dtype=np.uint8)
        np.testing.assert_array_equal(result, expected)

    def test_block_frequency_insufficient_blocks(self):
        """Test block frequency with insufficient data for blocks."""
        short_seq = np.random.randint(0, 2, 50, dtype=np.uint8)
        result = NISTTests.block_frequency_test(short_seq, block_size=100)
        self._assert_not_applicable_or_failed(result)

    def test_longest_run_too_short(self):
        """Test longest run test with sequence too short."""
        short_seq = np.random.randint(0, 2, 100, dtype=np.uint8)
        result = NISTTests.longest_run_test(short_seq)
        self._assert_not_applicable_or_failed(result)

    def test_rank_test_insufficient_data(self):
        """Test rank test with insufficient data."""
        short_seq = np.random.randint(0, 2, 500, dtype=np.uint8)
        result = NISTTests.rank_test(short_seq)
        self._assert_not_applicable_or_failed(result)

    def test_non_overlapping_template_with_custom_template(self):
        """Test non-overlapping template with custom template."""
        seq = np.random.randint(0, 2, 10000, dtype=np.uint8)
        template = np.array([1, 1, 1, 1, 1], dtype=np.uint8)
        result = NISTTests.non_overlapping_template_test(seq, template=template, block_size=100)
        assert isinstance(result, dict)
        assert "p_value" in result

    def test_overlapping_template_with_custom_template(self):
        """Test overlapping template with custom template."""
        seq = np.random.randint(0, 2, 10000, dtype=np.uint8)
        template = np.array([1, 1, 1, 1, 1, 1, 1, 1, 1], dtype=np.uint8)
        result = NISTTests.overlapping_template_test(seq, template=template, block_size=1000)
        assert isinstance(result, dict)
        assert "p_value" in result

    def test_universal_test_insufficient_length(self):
        """Test universal test with insufficient sequence length."""
        short_seq = np.random.randint(0, 2, 10000, dtype=np.uint8)
        result = NISTTests.universal_test(short_seq)
        self._assert_not_applicable_or_failed(result)

    def test_universal_test_long_sequence(self):
        """Test universal test with adequate sequence length."""
        long_seq = np.random.randint(0, 2, 400000, dtype=np.uint8)
        result = NISTTests.universal_test(long_seq)
        assert isinstance(result, dict)
        assert "p_value" in result

    def test_approximate_entropy_various_m_values(self):
        """Test approximate entropy with different m values."""
        seq = np.random.randint(0, 2, 10000, dtype=np.uint8)
        for m in [2, 3, 5]:
            result = NISTTests.approximate_entropy_test(seq, m=m)
            assert isinstance(result, dict)
            assert "p_value" in result

    def test_random_excursions_insufficient_cycles(self):
        """Test random excursions with insufficient cycles."""
        # Create a sequence that won't have enough cycles
        short_seq = np.array([1, 0] * 100, dtype=np.uint8)
        result = NISTTests.random_excursions_test(short_seq)
        assert result["passed"] in (False, None)
        assert isinstance(result["p_values"], list)

    def test_random_excursions_variant_insufficient_cycles(self):
        """Test random excursions variant with insufficient cycles."""
        short_seq = np.array([1, 0] * 100, dtype=np.uint8)
        result = NISTTests.random_excursions_variant_test(short_seq)
        assert result["passed"] in (False, None)
        assert isinstance(result["p_values"], list)

    def test_serial_test_different_m_values(self):
        """Test serial test with different m values."""
        seq = np.random.randint(0, 2, 10000, dtype=np.uint8)
        for m in [2, 3, 4]:
            result = NISTTests.serial_test(seq, m=m)
            assert isinstance(result, dict)
            assert "p_value1" in result
            assert "p_value2" in result

    def test_linear_complexity_insufficient_data(self):
        """Test linear complexity with insufficient data."""
        short_seq = np.random.randint(0, 2, 100, dtype=np.uint8)
        result = NISTTests.linear_complexity_test(short_seq, block_size=500)
        self._assert_not_applicable_or_failed(result)

    def test_linear_complexity_different_block_sizes(self):
        """Test linear complexity with different block sizes."""
        seq = np.random.randint(0, 2, 100000, dtype=np.uint8)
        for block_size in [100, 250, 500]:
            result = NISTTests.linear_complexity_test(seq, block_size=block_size)
            assert isinstance(result, dict)
            assert "p_value" in result

    def test_ensure_binary_array_list_of_integers(self):
        """Test _ensure_binary_array with list of integers (bytes)."""
        int_list = [0xAA, 0x55, 0xFF]
        result = NISTTests._ensure_binary_array(int_list)
        assert isinstance(result, np.ndarray)
        assert len(result) == 24  # 3 bytes = 24 bits

    def test_ensure_binary_array_numpy_with_values_gt_1(self):
        """Test _ensure_binary_array with numpy array containing values > 1."""
        arr = np.array([255, 128, 64], dtype=np.uint8)
        result = NISTTests._ensure_binary_array(arr)
        assert isinstance(result, np.ndarray)
        assert len(result) == 24  # Should unpack bytes

    def test_runs_test_pre_test_failure(self):
        """Test runs test when pre-test fails (pi not approximately 1/2)."""
        # Create biased sequence
        biased_seq = np.array([1] * 900 + [0] * 100, dtype=np.uint8)
        result = NISTTests.runs_test(biased_seq)
        self._assert_not_applicable_or_failed(result)

    def test_longest_run_different_sequence_lengths(self):
        """Test longest run with different sequence length categories."""
        # Test with n < 6272 (should use m=8)
        seq1 = np.random.randint(0, 2, 5000, dtype=np.uint8)
        result1 = NISTTests.longest_run_test(seq1)
        assert isinstance(result1, dict)

        # Test with 6272 <= n < 750000 (should use m=128)
        seq2 = np.random.randint(0, 2, 50000, dtype=np.uint8)
        result2 = NISTTests.longest_run_test(seq2)
        assert isinstance(result2, dict)

    def test_dft_test_all_zeros(self):
        """Test DFT with all zeros (should fail)."""
        zeros = np.zeros(1000, dtype=np.uint8)
        result = NISTTests.dft_test(zeros)
        assert isinstance(result, dict)
        # May or may not pass depending on threshold

    def test_non_overlapping_template_no_blocks(self):
        """Test non-overlapping template with too short sequence."""
        short_seq = np.random.randint(0, 2, 50, dtype=np.uint8)
        result = NISTTests.non_overlapping_template_test(short_seq, block_size=100)
        self._assert_not_applicable_or_failed(result)

    def test_overlapping_template_no_blocks(self):
        """Test overlapping template with too short sequence."""
        short_seq = np.random.randint(0, 2, 50, dtype=np.uint8)
        result = NISTTests.overlapping_template_test(short_seq, block_size=1000)
        self._assert_not_applicable_or_failed(result)

    def test_rank_test_known_matrix_ranks(self):
        full = np.eye(32, dtype=np.uint8)
        rank_31 = full.copy()
        rank_31[-1] = 0
        rank_30 = full.copy()
        rank_30[-2:] = 0
        sequence = np.concatenate([full.ravel(), rank_31.ravel(), rank_30.ravel()])
        info = NISTTests.rank_test(sequence)["computational_information"]
        assert (info["F_32"], info["F_31"], info["F_30"]) == (1, 1, 1)
        assert info["discarded_bits"] == 0

    @pytest.mark.parametrize("template_length", [2, 9])
    def test_non_overlapping_template_set_matches_single_template(
        self, random_binary_sequence, template_length
    ):
        templates = NISTTests._load_nonoverlap_templates(template_length)
        results = NISTTests.non_overlapping_template_test(
            random_binary_sequence, block_size=template_length
        )
        assert len(results) == len(templates)
        for index, template in enumerate(templates):
            reference = NISTTests.non_overlapping_template_test_given_template(
                random_binary_sequence, template, num_blocks=8, template_index=index
            )
            reference["template_index"] = index
            assert results[index] == reference

    def test_non_overlapping_template_periodic_fallback(self, random_binary_sequence):
        periodic = np.array([1, 1, 1], dtype=np.uint8)
        result = NISTTests._non_overlapping_template_test_all(random_binary_sequence, [periodic])
        reference = NISTTests.non_overlapping_template_test_given_template(
            random_binary_sequence, periodic, num_blocks=8, template_index=0
        )
        assert result == [{**reference, "template_index": 0}]
        assert NISTTests._non_overlapping_template_test_all(random_binary_sequence, []) == []

    def test_parallel_results_match_serial(self, random_binary_sequence):
        sequences = [random_binary_sequence, np.roll(random_binary_sequence, 13)]
        names = ["frequency", "rank", "serial"]
        serial = NISTTests.run_all_tests(sequences, test_names=names)
        parallel = NISTTests.run_all_tests(sequences, test_names=names, max_workers=2)
        np.testing.assert_equal(parallel, serial)
        assert [test["test_name"] for test in parallel["tests"]] == [
            test["test_name"] for test in serial["tests"]
        ]

    def test_worker_family_runs_in_process(self, random_binary_sequence):
        from claasp.analysis import nist_sts

        nist_sts._init_nist_worker([random_binary_sequence], {"alpha": 0.01})
        family = nist_sts._run_nist_test_family("frequency")
        serial = NISTTests.run_all_tests([random_binary_sequence], test_names=["frequency"])
        assert family == serial

    @pytest.mark.parametrize("max_workers", [0, True, 1.5])
    def test_invalid_max_workers(self, random_binary_sequence, max_workers):
        with pytest.raises(ValueError, match="max_workers must be a positive integer"):
            NISTTests.run_all_tests(
                [random_binary_sequence], test_names=["frequency"], max_workers=max_workers
            )
