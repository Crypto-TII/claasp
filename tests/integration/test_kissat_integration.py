import shutil
import subprocess

import pytest

from claasp import Primitive, UnitArrayType
from claasp.analysis import AnalysisProblem
from claasp.components import Add
from claasp.drivers.solvers import KissatSolver, SatStatus
from claasp.primitives import Simon, Speck
from claasp.unit_types import Bit

pytestmark = pytest.mark.external


def test_kissat_executes_a_staged_dimacs_file(tmp_path):
    source = tmp_path / "staged.cnf"
    text = "p cnf 2 2\n1 0\n-2 0\n"
    source.write_text(text)
    solver = KissatSolver()
    completed = subprocess.run(
        solver.command(source, seed=33, options=("--sat",)), capture_output=True, text=True
    )
    status, literals = solver.parse_dimacs_result(
        completed.stdout, returncode=completed.returncode, stderr=completed.stderr
    )
    assert status is SatStatus.SATISFIABLE
    assert literals is not None and set(literals) == {1, -2}
    assert source.read_text() == text


def test_kissat_solves_named_cnf_and_reports_version():
    assert shutil.which("kissat") is not None, "the external test job must install Kissat"
    primitive = Primitive(
        "xor", {"plaintext": UnitArrayType(Bit(), (1,)), "key": UnitArrayType(Bit(), (1,))}
    )
    primitive._builder.add_round()
    primitive._builder.set_output(
        primitive._builder.add_component(
            Add(
                (
                    primitive.graph.input("plaintext").select_all(),
                    primitive.graph.input("key").select_all(),
                )
            )
        )
    )
    result = primitive.analysis.solve(AnalysisProblem(primitive, (), {}))
    assert result.status is SatStatus.SATISFIABLE
    assert result.backend == "KissatSolver"
    assert KissatSolver().version()


def test_kissat_is_the_default_speck_trail_solver():
    primitive = Speck(number_of_rounds=2)
    result = primitive.analysis.find_lowest_weight_xor_differential_trail()
    dependency_free = primitive.analysis.find_optimal_trail(
        "xor_differential", backend="dependency_free"
    )
    assert result.is_optimal
    assert result.trail.total_weight == 1
    assert result.metadata.solver == "Kissat"
    assert result.metadata.solver_version is not None
    assert dependency_free.trail.total_weight == result.trail.total_weight
    assert dependency_free.lower_bound == result.lower_bound
    assert dependency_free.metadata.solver is None


def test_kissat_supports_generic_four_round_speck_search():
    result = Speck(number_of_rounds=4).analysis.find_lowest_weight_xor_differential_trail()

    assert result.is_optimal
    assert result.trail.total_weight == 5
    assert result.metadata.solver == "Kissat"


def test_public_impossible_search_reproduces_legacy_simon_and_speck_fixtures():
    simon = Simon(number_of_rounds=11).analysis.find_impossible_xor_differential(
        6,
        input_pattern="00000000000000000000000000000001",
        output_pattern="000000?0?00000000000000000000000",
    )
    boundary = simon.characteristic
    assert simon.independently_valid
    assert str(boundary.forward).replace("?", "2") == "22222222222222220222222122222202"
    assert str(boundary.backward).replace("?", "2") == "22222222002222202222222022222222"
    assert boundary.contradictory_positions == (23,)
    # The legacy seven-round Speck32/64 search has no contradiction after round 3.
    speck = Speck(number_of_rounds=7).analysis
    with pytest.raises(RuntimeError, match="SAT search returned unsatisfiable"):
        speck.find_impossible_xor_differential(3)
