import os
import pickle

import pytest

from claasp.cipher_modules.models.milp.utils import generate_inequalities_for_large_sboxes as large_sboxes


# Goal: a file of inequalities truncated by a writer that stopped midway is recomputed, not a cause of an EOFError.
def test_update_dictionary_recomputes_a_truncated_file(tmp_path, monkeypatch):
    file_path = str(tmp_path / "inequalities.obj")
    with open(file_path, "wb") as truncated_file:
        truncated_file.write(pickle.dumps({"sbox": {}})[:5])
    monkeypatch.setattr(large_sboxes, "large_sboxes_inequalities_file_path", file_path)
    monkeypatch.setattr(large_sboxes, "generate_product_of_sum_from_espresso", lambda sbox, analysis: {2: ["0-1"]})

    large_sboxes.update_dictionary_that_contains_inequalities_for_large_sboxes("my sbox")

    assert large_sboxes.get_dictionary_that_contains_inequalities_for_large_sboxes() == {"my sbox": {2: ["0-1"]}}
    assert os.listdir(tmp_path) == ["inequalities.obj"]


# Goal: a write that fails leaves the previous file as it was, and no temporary file behind.
def test_write_inequalities_file_keeps_the_previous_file_when_it_fails(tmp_path, monkeypatch):
    file_path = str(tmp_path / "inequalities.obj")
    large_sboxes._write_inequalities_file(file_path, {"old": {}})

    def failing_dump(obj, file):
        raise OSError("disk full")

    monkeypatch.setattr(large_sboxes.pickle, "dump", failing_dump)
    with pytest.raises(OSError, match="disk full"):
        large_sboxes._write_inequalities_file(file_path, {"new": {}})
    monkeypatch.undo()

    with open(file_path, "rb") as read_file:
        assert pickle.load(read_file) == {"old": {}}
    assert os.listdir(tmp_path) == ["inequalities.obj"]


# Goal: deleting the dictionary leaves an empty one in the file.
def test_delete_dictionary_leaves_an_empty_one(tmp_path, monkeypatch):
    file_path = str(tmp_path / "inequalities_xor_linear.obj")
    large_sboxes._write_inequalities_file(file_path, {"sbox": {}})
    monkeypatch.setattr(large_sboxes, "large_sboxes_xor_linear_inequalities_file_path", file_path)

    large_sboxes.delete_dictionary_that_contains_inequalities_for_large_sboxes(analysis="linear")

    assert large_sboxes.get_dictionary_that_contains_inequalities_for_large_sboxes(analysis="linear") == {}
