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

import asyncio
import itertools
import math
import os
import re
import signal
import subprocess
import tempfile
import time
import warnings
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import timedelta

from minizinc import Instance, Model, Result, Solver, Status
from sage.crypto.sbox import SBox

from claasp.cipher_modules.component_analysis_tests import branch_number
from claasp.cipher_modules.models.candidate_validation import CandidateValidationMixin
from claasp.cipher_modules.models.cp.minizinc_utils import usefulfunctions
from claasp.cipher_modules.models.cp.solvers import (
    CP_SOLVERS_EXTERNAL,
    CP_SOLVERS_INTERNAL,
    SOLVER_DEFAULT,
)
from claasp.cipher_modules.models.solver_errors import SolverCrashedError
from claasp.cipher_modules.models.utils import convert_solver_solution_to_dictionary
from claasp.name_mappings import (
    CIPHER,
    CIPHER_OUTPUT,
    CONSTANT,
    INTERMEDIATE_OUTPUT,
    LINEAR_LAYER,
    MIX_COLUMN,
    PERMUTATION_COMPONENT,
    SATISFIABLE,
    SBOX,
    PROBABILISTIC_TRUNCATED_XOR_DIFFERENTIAL,
    PROBABILISTIC_TRUNCATED_XOR_DIFFERENTIAL_ONE_SOLUTION,
    PROBABILISTIC_TRUNCATED_XOR_DIFFERENTIAL_OPTIMAL_SOLUTION,
    UNKNOWN,
    UNSATISFIABLE,
    WORD_OPERATION,
    XOR_DIFFERENTIAL_LINEAR_ONE_SOLUTION,
)

SOLVE_SATISFY = "solve satisfy;"
CONSTRAINT_TYPE_ERROR = "Constraint type not defined"

# MiniZinc ends each solution with this line
SOLUTION_SEPARATOR = "----------"
# what MiniZinc prints when the model has no solution; "UNSATorUNBOUNDED" (e.g. from MIP solvers) is unsatisfiable
# too, as a minimized weight (at least 0) cannot be unbounded
UNSATISFIABLE_STATUSES = ("=====UNSATISFIABLE=====", "=====UNSATorUNBOUNDED=====")
# what MiniZinc prints when it stopped (e.g. at its time limit) before finding a solution or proving that there is none
UNKNOWN_STATUS = "=====UNKNOWN====="
# what MiniZinc prints after the last solution once it has searched everything: the solution is optimal (a model that
# minimizes or maximizes) or all solutions were printed (a satisfaction model); a time limit stops it before
SEARCH_COMPLETE = "=========="
SATISFIABLE_RESULTS = (Status.SATISFIED, Status.ALL_SOLUTIONS, Status.OPTIMAL_SOLUTION)
OPTIMISATION_SOLVE_ITEM = re.compile(r"\bsolve\b[^;]*\b(?:minimize|maximize)\b")
# the seconds that MiniZinc is given to stop its solver and terminate, when the search is interrupted
MINIZINC_TERMINATION_SECONDS = 10


def get_solver_status(solver_name, solver_process):
    """
    Return SATISFIABLE, UNSATISFIABLE or UNKNOWN, as MiniZinc, run as ``solver_process``, answered; else raise.

    A run with solutions is SATISFIABLE, even if a time limit stopped it before it found all of them or the best one,
    or if it then ended with an error (each solution printed is complete). A run stopped (e.g. by its time limit)
    before the first solution is UNKNOWN; it used to be read as SATISFIABLE, with no solution. Anything else (killed,
    an exit code other than 0 without solutions, e.g. an error or a crash, or no status) is no answer and raises
    ``SolverCrashedError``.
    """
    lines = [line.strip() for line in solver_process.stdout.splitlines()]
    if solver_process.returncode < 0:
        reason = "failed"
    elif SOLUTION_SEPARATOR in lines:
        if solver_process.returncode != 0:
            warnings.warn(
                f"{solver_name} ended with exit code {solver_process.returncode} after printing solutions, which are "
                f"returned; end of stderr: {solver_process.stderr[-500:]}"
            )
        return SATISFIABLE
    elif solver_process.returncode != 0:
        reason = "failed"
    elif any(status in lines for status in UNSATISFIABLE_STATUSES):
        return UNSATISFIABLE
    elif UNKNOWN_STATUS in lines:
        return UNKNOWN
    else:
        statuses = [line.strip("=") for line in lines if line.startswith("=====")]
        reason = f"answered {statuses[0]}" if statuses else "printed no solution and no status"
    raise SolverCrashedError.from_process(solver_name, reason, solver_process)


def get_solver_result_status(solver_name, result):
    """
    Return SATISFIABLE, UNSATISFIABLE or UNKNOWN, as the MiniZinc ``result`` says; else raise.

    As for :func:`get_solver_status`; the status UNKNOWN used to be read as UNSATISFIABLE, and so did ERROR, which now
    raises ``SolverCrashedError``.
    """
    if result.status in SATISFIABLE_RESULTS:
        return SATISFIABLE
    # UNBOUNDED is also how the interface reads "=====UNSATorUNBOUNDED=====" (e.g. from MIP solvers), unsatisfiable
    # as a minimized weight (at least 0) cannot be unbounded
    if result.status in (Status.UNSATISFIABLE, Status.UNBOUNDED):
        return UNSATISFIABLE
    if result.status == Status.UNKNOWN:
        return UNKNOWN
    raise SolverCrashedError(f"{solver_name} answered {result.status.name}")


def is_optimisation_model(model):
    """Return whether the MiniZinc ``model`` (a string) minimizes or maximizes, rather than only satisfies."""
    without_comments = "\n".join(line.split("%", 1)[0] for line in model.splitlines())
    return OPTIMISATION_SOLVE_ITEM.search(without_comments) is not None


def get_solver_output_status(output_lines, optimisation):
    """
    Return MiniZinc's own ``Status`` of a run that printed ``output_lines``, for a model that minimizes or maximizes
    (``optimisation``) or not.

    Call it after :func:`get_solver_status`, which raises if the solver gave no answer. The rules are those of the
    MiniZinc Python interface: solutions followed by ``==========`` are OPTIMAL_SOLUTION, or ALL_SOLUTIONS for a
    satisfaction model; solutions without it are SATISFIED (e.g. a time limit stopped the search, so a minimum is not
    proved); no solution is UNSATISFIABLE or UNKNOWN, as for :func:`get_solver_status`.
    """
    lines = [line.strip() for line in output_lines]
    if SOLUTION_SEPARATOR in lines:
        if SEARCH_COMPLETE in lines:
            return Status.OPTIMAL_SOLUTION if optimisation else Status.ALL_SOLUTIONS
        return Status.SATISFIED
    if any(status in lines for status in UNSATISFIABLE_STATUSES):
        return Status.UNSATISFIABLE
    return Status.UNKNOWN


def set_solver_status(solutions, status):
    """
    Record MiniZinc's ``status`` of a run in its ``solutions``, a dictionary or a list in the order they were found, as
    ``solver_status``; return ``solutions``.

    The solution's ``status`` stays SATISFIABLE, UNSATISFIABLE or UNKNOWN. ``solver_status`` is the name of a
    ``Status``: OPTIMAL_SOLUTION (its objective, e.g. the weight, is proved optimal), SATISFIED (not proved, e.g. a
    time limit stopped the search), ALL_SOLUTIONS, UNSATISFIABLE or UNKNOWN. UNBOUNDED is UNSATISFIABLE, as for
    :func:`get_solver_result_status`. A run proves only its last solution optimal, so earlier ones (intermediate
    solutions) are SATISFIED.

    EXAMPLES::

        sage: from minizinc import Status
        sage: from claasp.cipher_modules.models.cp.mzn_model import set_solver_status
        sage: set_solver_status([{}, {}], Status.OPTIMAL_SOLUTION)
        [{'solver_status': 'SATISFIED'}, {'solver_status': 'OPTIMAL_SOLUTION'}]
        sage: set_solver_status({}, Status.UNBOUNDED)
        {'solver_status': 'UNSATISFIABLE'}
    """
    if status == Status.UNBOUNDED:
        status = Status.UNSATISFIABLE
    entries = solutions if isinstance(solutions, list) else [solutions]
    for position, solution in enumerate(entries, start=1):
        improved_on_later = status == Status.OPTIMAL_SOLUTION and position < len(entries)
        solution["solver_status"] = (Status.SATISFIED if improved_on_later else status).name
    return solutions


def _run_and_stream_output(command, model, process_line):
    """
    Return the finished process of ``command``, run with ``model`` as input, passing each line of its output to
    ``process_line`` while it runs.
    """
    # stderr goes to a file, so that the solver cannot block on a full stderr pipe while stdout is being read; the
    # command runs in its own process group, so that it is stopped only as below, also when Ctrl-C is pressed
    with tempfile.TemporaryFile(mode="w+") as errors_file:
        with subprocess.Popen(
            command,
            text=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=errors_file,
            start_new_session=True,
        ) as process:
            output_lines = []
            try:
                try:
                    process.stdin.write(model)
                    process.stdin.close()
                except BrokenPipeError:
                    # MiniZinc ended before reading the whole model (e.g. because of a wrong option): its output and
                    # its exit code tell why, as with subprocess.run
                    pass
                for line in process.stdout:
                    output_lines.append(line)
                    process_line(line)
            except BaseException:
                # the solver is stopped if the search is interrupted (e.g. by KeyboardInterrupt): MiniZinc is asked to
                # terminate, since it then stops the solver it started, which runs in a process group of its own, and
                # it is killed if it has not terminated after MINIZINC_TERMINATION_SECONDS
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=MINIZINC_TERMINATION_SECONDS)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                raise
        errors_file.seek(0)
        return subprocess.CompletedProcess(command, process.returncode, "".join(output_lines), errors_file.read())


def _without_intermediate_solutions(output):
    r"""
    Return the ``output`` of MiniZinc run with ``-i`` without the solutions printed before the last one, i.e. the
    output it prints without ``-i``: the comments and the statistics (lines starting with ``%``) are kept.

    EXAMPLES::

        sage: from claasp.cipher_modules.models.cp.mzn_model import _without_intermediate_solutions
        sage: output = "Trail weight = 500\n----------\n%%%mzn-stat: objective=500\nTrail weight = 400\n----------\n"
        sage: print(_without_intermediate_solutions(output + "==========\n"), end="")
        %%%mzn-stat: objective=500
        Trail weight = 400
        ----------
        ==========
    """
    lines = output.splitlines(keepends=True)
    separators = [index for index, line in enumerate(lines) if line.strip() == SOLUTION_SEPARATOR]
    if len(separators) < 2:
        return output
    last_solution_start = separators[-2] + 1
    return "".join(
        line for index, line in enumerate(lines) if index >= last_solution_start or line.lstrip().startswith("%")
    )


async def _collect_solutions(instance, process_result, solve_arguments):
    """
    Return the ``Result`` of ``instance.solve(**solve_arguments)``, passing each result yielded by
    ``instance.solutions`` to ``process_result``; the results are collected as ``Instance.solve_async`` of the
    MiniZinc Python interface collects them, so that the ``Result`` is the same.
    """
    status = Status.UNKNOWN
    solution = None
    statistics = {}
    multiple_solutions = (
        solve_arguments.get("all_solutions")
        or solve_arguments.get("intermediate_solutions")
        or solve_arguments.get("nr_solutions") is not None
    )
    if multiple_solutions:
        solution = []
    async for result in instance.solutions(**solve_arguments):
        process_result(result)
        status = result.status
        statistics.update(result.statistics)
        if result.solution is not None:
            if multiple_solutions:
                solution.append(result.solution)
            else:
                solution = result.solution
    return Result(status, solution, statistics)


def _solve_and_stream_results(instance, process_result, solve_arguments):
    """
    Return the ``Result`` of ``instance.solve(**solve_arguments)``, passing to ``process_result`` each result
    yielded by ``instance.solutions`` while the solver runs (the MiniZinc Python interface asks the solver for the
    intermediate solutions whenever it supports them, also within ``instance.solve``).
    """
    return asyncio.run(_collect_solutions(instance, process_result, solve_arguments))


@dataclass
class MiniZincModelParts:
    prefix: list[str] = field(default_factory=list)
    variables: list[str] = field(default_factory=list)
    constraints: list[str] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    carries_outputs: list[str] = field(default_factory=list)

    def lines(self):
        return self.prefix + self.variables + self.constraints + self.outputs + self.carries_outputs


class MznModel(CandidateValidationMixin):
    def __init__(self, cipher, sat_or_milp="sat"):
        self._validation_cipher = cipher
        self._cipher = cipher
        self.initialise_model()
        if sat_or_milp not in ("sat", "milp"):
            raise ValueError("Allowed value for sat_or_milp parameter is either sat or milp")

        self.sat_or_milp = sat_or_milp
        if self.sat_or_milp == "sat":
            self.data_type = "bool"
            self.true_value = "true"
            self.false_value = "false"
        else:
            self.data_type = "0..1"
            self.true_value = "1"
            self.false_value = "0"

        self.probability_vars = []
        self.carries_vars = []
        self.mzn_comments = []
        self.intermediate_constraints_array = []
        self.mzn_output_directives = []
        self.mzn_carries_output_directives = []
        self.input_postfix = "x"
        self.output_postfix = "y"
        self.carries_vars = []
        self.probability_modadd_vars_per_round = [[] for _ in range(self._cipher.number_of_rounds)]
        self.component_probability_var = {}

    def initialise_model(self):
        self._variables_declarations = []
        self._model_constraints = []
        self.c = 0
        if self._cipher.is_two_step_trail_search_friendly():
            for component in self._cipher.all_components():
                if SBOX in component.type:
                    self.word_size = int(component.output_bit_size)
                    break
        self._float_and_lat_values = []
        self._probability = False
        self.sbox_cache = []
        self.mix_column_mant = []
        self.modadd_twoterms_mant = []
        self.input_sbox = []
        self.table_of_solutions_length = 0
        self.list_of_xor_components = []
        self.list_of_xor_all_inputs = []
        self.component_and_probability = {}
        self.probability_vars = []
        self.probability_modadd_vars_per_round = [[] for _ in range(self._cipher.number_of_rounds)]
        self.component_probability_var = {}
        self._model_prefix = ['include "globals.mzn";', f"{usefulfunctions.MINIZINC_USEFUL_FUNCTIONS}"]

    def current_model_parts(self):
        return MiniZincModelParts(
            prefix=list(self._model_prefix),
            variables=list(self._variables_declarations),
            constraints=list(self._model_constraints),
            outputs=list(self.mzn_output_directives),
            carries_outputs=list(self.mzn_carries_output_directives),
        )

    def assemble_model_lines(self, parts=None):
        return (parts or self.current_model_parts()).lines()

    def assemble_model(self, parts=None):
        return "\n".join(self.assemble_model_lines(parts)) + "\n"

    def add_comment(self, comment):
        """
        Write a 'comment' at the beginning of the model.

        INPUT:

        - ``comment`` -- **string**; string with the comment to be added
        """
        self.mzn_comments.append(f"% {comment}")

    def add_constraint_from_str(self, str_constraint):
        self._model_constraints.append(str_constraint)

    def add_output_comment(self, comment):
        self.mzn_output_directives.append(f'output ["Comment: {comment}", "\\n"];')

    def add_solutions_from_components_values(
        self,
        components_values,
        memory,
        model_type,
        solutions,
        solve_time,
        solver_name,
        solver_output,
        total_weight,
        solve_external,
    ):
        for i in range(len(total_weight)):
            solution = convert_solver_solution_to_dictionary(
                self._cipher,
                model_type,
                solver_name,
                solve_time,
                memory,
                components_values[f"solution{i + 1}"],
                total_weight[i],
            )
            if solve_external:
                if UNSATISFIABLE in solver_output[0]:
                    solution["status"] = UNSATISFIABLE
                else:
                    solution["status"] = SATISFIABLE
            else:
                if solver_output.status not in [Status.SATISFIED, Status.ALL_SOLUTIONS, Status.OPTIMAL_SOLUTION]:
                    solution["status"] = UNSATISFIABLE
                else:
                    solution["status"] = SATISFIABLE
            solutions.append(solution)

    def add_solution_to_components_values(
        self, component_id, component_solution, components_values, j, output_to_parse, solution_number, string
    ):
        if f"solution{solution_number}" not in components_values:
            components_values[f"solution{solution_number}"] = {}
        if component_id in self._cipher.inputs:
            component_solution["weight"] = 0
            components_values[f"solution{solution_number}"][f"{component_id}"] = component_solution
        elif f"{component_id}_i" in string:
            component_solution["weight"] = float(output_to_parse[j + 2])
            components_values[f"solution{solution_number}"][f"{component_id}_i"] = component_solution
        elif f"{component_id}_o" in string:
            component_solution["weight"] = float(output_to_parse[j + 1])
            components_values[f"solution{solution_number}"][f"{component_id}_o"] = component_solution
        elif f"{component_id} " in string:
            component_solution["weight"] = float(output_to_parse[j + 1])
            components_values[f"solution{solution_number}"][f"{component_id}"] = component_solution

    def add_solution_to_components_values_internal(
        self, component_solution, components_values, component_weight, solution_number, component
    ):
        component_solution["weight"] = component_weight
        components_values[f"solution{solution_number}"][f"{component}"] = component_solution

    def _process_metadata(self, metadata, component):
        probability_var = metadata.get("probability_var")
        if probability_var:
            self.probability_vars.append(probability_var)
            self.component_probability_var[component.id] = probability_var

            if hasattr(self._cipher, "round_from_component_id"):
                round_index = self._cipher.round_from_component_id(component.id)

                if round_index < len(self.probability_modadd_vars_per_round):
                    self.probability_modadd_vars_per_round[round_index].append(probability_var)

    def build_generic_cp_model_from_dictionary(self, component_and_model_types, fixed_variables=None):
        variables = []
        self._variables_declarations = []
        self._model_constraints = []
        component_types = [
            CIPHER_OUTPUT,
            CONSTANT,
            INTERMEDIATE_OUTPUT,
            LINEAR_LAYER,
            MIX_COLUMN,
            PERMUTATION_COMPONENT,
            SBOX,
            WORD_OPERATION,
        ]
        operation_types = ["AND", "MODADD", "MODSUB", "NOT", "OR", "ROTATE", "SHIFT", "SHIFT_BY_VARIABLE_AMOUNT", "XOR"]

        for component_and_model_type in component_and_model_types:
            component = component_and_model_type["component_object"]
            model_type = component_and_model_type["model_type"]
            operation = component.description[0]
            if component.type not in component_types or (
                WORD_OPERATION == component.type and operation not in operation_types
            ):
                print(f"{component.id} not yet implemented")
            else:
                cp_generic_propagation_constraints = getattr(component, model_type)
                try:
                    result = cp_generic_propagation_constraints()
                except TypeError:
                    result = cp_generic_propagation_constraints(self)

                if len(result) == 2:
                    variables, constraints = result
                    metadata = {}
                elif len(result) == 3:
                    variables, constraints, metadata = result
                    self._process_metadata(metadata, component)
                else:
                    raise ValueError("Unexpected return value from component generator")

                self._model_constraints.extend(constraints)
                self._variables_declarations.extend(variables)

    def build_mix_column_truncated_table(self, component):
        """
        Return a model that generates the list of possible input/output  couples for the given mix column.

        INPUT:

        - ``component`` -- **Component object**; the mix column component in Cipher

        EXAMPLES::

            sage: from claasp.cipher_modules.models.cp.mzn_model import MznModel
            sage: from claasp.ciphers.toys.toyaes_block_cipher import ToyAESBlockCipher
            sage: aes = ToyAESBlockCipher(number_of_rounds=3)
            sage: cp = MznModel(aes)
            sage: mix_column = aes.component_from(0, 21)
            sage: cp.build_mix_column_truncated_table(mix_column)
            'array[0..93, 1..8] of int: mix_column_truncated_table_mix_column_0_21 = array2d(0..93, 1..8, [0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,0,0,1,0,1,1,1,1,0,0,1,1,0,1,1,1,0,0,1,1,1,0,1,1,0,0,1,1,1,1,0,1,0,0,1,1,1,1,1,0,0,0,1,1,1,1,1,1,0,1,0,0,1,1,1,1,0,1,0,1,0,1,1,1,0,1,0,1,1,0,1,1,0,1,0,1,1,1,0,1,0,1,0,1,1,1,1,0,0,1,0,1,1,1,1,1,0,1,1,0,0,1,1,1,0,1,1,0,1,0,1,1,0,1,1,0,1,1,0,1,0,1,1,0,1,1,1,0,0,1,1,0,1,1,1,1,0,1,1,1,0,0,1,1,0,1,1,1,0,1,0,1,0,1,1,1,0,1,1,0,0,1,1,1,0,1,1,1,0,1,1,1,1,0,0,1,0,1,1,1,1,0,1,0,0,1,1,1,1,0,1,1,0,1,1,1,1,1,0,0,0,1,1,1,1,1,0,1,0,1,1,1,1,1,1,0,0,1,1,1,1,1,1,1,1,0,0,0,1,1,1,1,1,0,0,1,0,1,1,1,1,0,0,1,1,0,1,1,1,0,0,1,1,1,0,1,1,0,0,1,1,1,1,0,1,0,0,1,1,1,1,1,1,0,1,0,0,1,1,1,1,0,1,0,1,0,1,1,1,0,1,0,1,1,0,1,1,0,1,0,1,1,1,0,1,0,1,0,1,1,1,1,1,0,1,1,0,0,1,1,1,0,1,1,0,1,0,1,1,0,1,1,0,1,1,0,1,0,1,1,0,1,1,1,1,0,1,1,1,0,0,1,1,0,1,1,1,0,1,0,1,0,1,1,1,0,1,1,1,0,1,1,1,1,0,0,1,0,1,1,1,1,0,1,1,0,1,1,1,1,1,0,1,0,1,1,1,1,1,1,1,1,0,0,0,1,1,1,1,1,0,0,1,0,1,1,1,1,0,0,1,1,0,1,1,1,0,0,1,1,1,0,1,1,0,0,1,1,1,1,1,1,0,1,0,0,1,1,1,1,0,1,0,1,0,1,1,1,0,1,0,1,1,0,1,1,0,1,0,1,1,1,1,1,0,1,1,0,0,1,1,1,0,1,1,0,1,0,1,1,0,1,1,0,1,1,1,1,0,1,1,1,0,0,1,1,0,1,1,1,0,1,1,1,0,1,1,1,1,0,1,1,0,1,1,1,1,1,1,1,1,0,0,0,1,1,1,1,1,0,0,1,0,1,1,1,1,0,0,1,1,0,1,1,1,0,0,1,1,1,1,1,1,0,1,0,0,1,1,1,1,0,1,0,1,0,1,1,1,0,1,0,1,1,1,1,1,0,1,1,0,0,1,1,1,0,1,1,0,1,1,1,1,0,1,1,1,0,1,1,1,0,1,1,1,1,1,1,1,1,0,0,0,1,1,1,1,1,0,0,1,0,1,1,1,1,0,0,1,1,1,1,1,1,0,1,0,0,1,1,1,1,0,1,0,1,1,1,1,1,0,1,1,0,1,1,1,1,0,1,1,1,1,1,1,1,1,0,0,0,1,1,1,1,1,0,0,1,1,1,1,1,1,0,1,0,1,1,1,1,1,0,1,1,1,1,1,1,1,1,0,0,1,1,1,1,1,1,0,1,1,1,1,1,1,1,1,0,1,1,1,1,1,1,1,1]);'
        """
        input_size = int(component.input_bit_size)
        output_size = int(component.output_bit_size)
        output_id_link = component.id
        branch = branch_number(component, "differential", "word")
        total_size = (input_size + output_size) // self.word_size
        table_items = ""
        solutions = 0
        for i in range(2**total_size):
            binary_i = f"{i:0{total_size}b}"
            bit_sum = sum(int(x) for x in binary_i)
            if bit_sum == 0 or bit_sum >= branch:
                table_items += binary_i
                solutions += 1
        table = ",".join(table_items)
        mix_column_table = (
            f"array[0..{solutions - 1}, 1..{total_size}] of int: "
            f"mix_column_truncated_table_{output_id_link} = "
            f"array2d(0..{solutions - 1}, 1..{total_size}, [{table}]);"
        )

        return mix_column_table

    def calculate_bit_positions(self, bit_positions, input_length):
        new_bit_positions = []
        for i in range(input_length):
            new_value = bit_positions[i * self.word_size] // self.word_size
            new_bit_positions.append(new_value)

        return new_bit_positions

    def calculate_bit_values(self, bit_values, input_length):
        new_bit_values = []
        for i in range(input_length):
            partial_sum = 0
            for j in range(self.word_size):
                partial_sum = partial_sum + bit_values[i * self.word_size + j]
            if partial_sum > 0:
                new_bit_values.append(1)
            else:
                new_bit_values.append(0)

        return new_bit_values

    def calculate_input_bit_positions(
        self, word_index, input_name_1, input_name_2, new_input_bit_positions_1, new_input_bit_positions_2
    ):
        input_bit_positions = [[] for _ in range(3)]
        if input_name_1 != input_name_2:
            input_bit_positions[0] = [
                int(new_input_bit_positions_1) * self.word_size + index for index in range(self.word_size)
            ]
            input_bit_positions[1] = [word_index * self.word_size + index for index in range(self.word_size)]
            input_bit_positions[2] = [
                int(new_input_bit_positions_2) * self.word_size + index for index in range(self.word_size)
            ]
        else:
            input_bit_positions[0] = [
                int(new_input_bit_positions_1) * self.word_size + index for index in range(self.word_size)
            ]
            input_bit_positions[0] += [
                int(new_input_bit_positions_2) * self.word_size + index for index in range(self.word_size)
            ]
            input_bit_positions[1] = [word_index * self.word_size + index for index in range(self.word_size)]

        return input_bit_positions

    def find_possible_number_of_active_sboxes(self, weight):
        """
        Return a set whose numbers are the possible numbers of active S-boxes.

        INPUT:

        - ``weight`` -- **integer**; the fixed weight that must be able to be obtained with the found numbers of active S-boxes

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.midori_block_cipher import MidoriBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_model import MznModel
            sage: midori = MidoriBlockCipher()
            sage: cp = MznModel(midori)
            sage: model = cp.find_possible_number_of_active_sboxes(9)
            sage: model
            {3, 4}
        """
        set_of_sboxes_values = set()
        for component in self._cipher.all_components():
            if SBOX in component.type:
                set_of_sboxes_values.add(tuple(component.description))
                input_size = component.input_bit_size
        allowed_hw = set()
        for sbox_values in set_of_sboxes_values:
            sbox_ddt = SBox(sbox_values).difference_distribution_table()
            for i in range(sbox_ddt.nrows()):
                set_of_occurences = set(sbox_ddt.rows()[i])
                set_of_occurences -= {0}
                for occurence in set_of_occurences:
                    allowed_hw.add(round(100 * math.log2(2**input_size / occurence)) / 100)
        allowed_hw -= {0}
        min_number_of_sboxes = int(weight / max(allowed_hw))
        max_number_of_sboxes = math.ceil(weight / min(allowed_hw))
        numbers_of_active_sboxes = set()
        for i in range(min_number_of_sboxes, max_number_of_sboxes + 1):
            partitions = itertools.combinations_with_replacement(allowed_hw, i)
            for partition in partitions:
                total = sum(partition)
                if total == weight:
                    numbers_of_active_sboxes.add(len(partition))

        return numbers_of_active_sboxes

    def fix_variables_value_constraints(self, fixed_variables=[], step="full_model"):
        r"""
        Return a list of CP constraints that fix the input variables to a specific value.

        INPUT:

        - ``fixed_variables`` -- **list**  (default: `[]`); dictionaries containing name, bit_size,
          value (as integer) for the variables that need to be fixed to a certain value:

          {
              'component_id': 'plaintext',

              'constraint_type': 'equal'/'not_equal'

              'bit_size': 32,

              'value': 753

          }
        - ``step`` -- **string** (default: `full_model`)

        EXAMPLES::

            sage: from claasp.cipher_modules.models.cp.mzn_model import MznModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list
            sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
            sage: cp = MznModel(speck)
            sage: cp.fix_variables_value_constraints([set_fixed_variables('plaintext', 'equal', range(4), integer_to_bit_list(5, 4, 'big'))])
            ['constraint plaintext[0] = 0 /\\ plaintext[1] = 1 /\\ plaintext[2] = 0 /\\ plaintext[3] = 1;']
            sage: cp.fix_variables_value_constraints([set_fixed_variables('plaintext', 'not_equal', list(range(4)), integer_to_bit_list(5, 4, 'big'))])
            ['constraint plaintext[0] != 0 \\/ plaintext[1] != 1 \\/ plaintext[2] != 0 \\/ plaintext[3] != 1;']
        """
        cp_constraints = []
        for component in fixed_variables:
            component_id = component["component_id"]
            bit_positions = component["bit_positions"]
            bit_values = component["bit_values"]
            if step == "first_step":
                if not self._cipher.is_two_step_trail_search_friendly():
                    raise ValueError("Cipher not compatible with the two-step trail search")
                input_length = len(bit_positions) // self.word_size
                bit_positions = self.calculate_bit_positions(bit_positions, input_length)
                bit_values = self.calculate_bit_values(bit_values, input_length)
            if component["constraint_type"] == "equal":
                sign = "="
                logic_operator = " /\\ "
            elif component["constraint_type"] == "not_equal":
                sign = "!="
                logic_operator = " \\/ "
            else:
                raise ValueError(CONSTRAINT_TYPE_ERROR)
            if bit_values[0] not in [0, 1, 2]:
                variables_values = []
                for v in bit_values:
                    variables_values.extend([(v[0], i) for i in v[1]])
                values_constraints = [
                    f"{component_id}[{position}] {sign} {variables_values[i][0]}[{variables_values[i][1]}]"
                    for i, position in enumerate(bit_positions)
                ]
            else:
                values_constraints = [
                    f"{component_id}[{position}] {sign} {bit_values[i]}" for i, position in enumerate(bit_positions)
                ]
            new_constraint = "constraint " + f"{logic_operator}".join(values_constraints) + ";"
            cp_constraints.append(new_constraint)

        return cp_constraints

    def fix_variables_value_constraints_for_ARX(self, fixed_variables=[]):
        """
        Return a list of constraints that fix the input variables to a specific value.

        INPUT:

        - ``fixed_variables`` -- **list** (default: `[]`); the variables to be fixed in standard format

        .. SEEALSO::

            :py:meth:`~cipher_modules.models.utils.set_fixed_variables`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model_arx_optimized import MznXorDifferentialModelARXOptimized
            sage: from claasp.ciphers.block_ciphers.raiden_block_cipher import RaidenBlockCipher
            sage: raiden = RaidenBlockCipher(number_of_rounds=1)
            sage: minizinc = MznXorDifferentialModelARXOptimized(raiden)
            sage: minizinc.build_xor_differential_trail_model()
            sage: fixed_variables = [{
            ....:     'component_id': 'key',
            ....:     'constraint_type': 'equal',
            ....:     'bit_positions': [0, 1, 2, 3],
            ....:     'bit_values': [0, 1, 0, 1]
            ....: }]
            sage: minizinc.fix_variables_value_constraints_for_ARX(fixed_variables)[0]
            'constraint key_y0 = 0;'

            sage: fixed_variables = [{ 'component_id': 'plaintext',
            ....:     'constraint_type': 'sum',
            ....:     'bit_positions': [0, 1, 2, 3],
            ....:     'operator': '>',
            ....:     'value': '0' }]
            sage: minizinc.fix_variables_value_constraints_for_ARX(fixed_variables)[0]
            'constraint plaintext_y0+plaintext_y1+plaintext_y2+plaintext_y3>0;'
        """

        def equal_operator(constraints_, fixed_variables_object_):
            component_name = fixed_variables_object_["component_id"]
            for i in range(len(fixed_variables_object_["bit_positions"])):
                bit_position = fixed_variables_object_["bit_positions"][i]
                bit_value = fixed_variables_object_["bit_values"][i]
                constraints_.append(f"constraint {component_name}_y{bit_position} = {bit_value};")
                if INTERMEDIATE_OUTPUT in component_name or CIPHER_OUTPUT in component_name:
                    constraints_.append(f"constraint {component_name}_x{bit_position}={bit_value};")

        def sum_operator(constraints_, fixed_variables_object_):
            component_name = fixed_variables_object_["component_id"]
            bit_positions = []
            for i in range(len(fixed_variables_object_["bit_positions"])):
                bit_position = fixed_variables_object_["bit_positions"][i]
                bit_var_name_position = f"{component_name}_y{bit_position}"
                bit_positions.append(bit_var_name_position)
            constraints_.append(
                f"constraint {'+'.join(bit_positions)}"
                f"{fixed_variables_object_['operator']}"
                f"{fixed_variables_object_['value']};"
            )

        constraints = []

        for fixed_variables_object in fixed_variables:
            if fixed_variables_object["constraint_type"] == "equal":
                equal_operator(constraints, fixed_variables_object)
            elif fixed_variables_object["constraint_type"] == "sum":
                sum_operator(constraints, fixed_variables_object)

        return constraints

    def format_component_value(self, component_id, string):
        if f"{component_id}_i" in string:
            value = string.replace(f"{component_id}_i", "")
        elif f"{component_id}_o" in string:
            value = string.replace(f"{component_id}_o", "")
        elif f"inverse_{component_id}" in string:
            value = string.replace(f"inverse_{component_id}", "")
        elif f"{component_id}" in string:
            value = string.replace(component_id, "")
        value = value.replace("= [", "")
        value = value.replace("]", "")
        value = value.replace(",", "")
        value = value.replace(" ", "")

        return value

    def get_command_for_solver_process(
        self,
        model_type,
        solver_name,
        num_of_processors,
        timelimit,
        intermediate_solutions=False,
    ):
        solvers = (
            "deterministic_truncated_xor_differential_one_solution",
            "differential_pair_one_solution",
            "impossible_xor_differential_one_solution",
            PROBABILISTIC_TRUNCATED_XOR_DIFFERENTIAL_ONE_SOLUTION,
            "xor_differential_one_solution",
            "xor_linear_one_solution",
            XOR_DIFFERENTIAL_LINEAR_ONE_SOLUTION,
            CIPHER,
        )
        found_name = False
        for i in range(len(CP_SOLVERS_EXTERNAL)):
            if solver_name == CP_SOLVERS_EXTERNAL[i]["solver_name"]:
                command_options = deepcopy(CP_SOLVERS_EXTERNAL[i]["keywords"]["command"])
                found_name = True
        if not found_name:
            raise NameError(f"Solver {solver_name} not defined. Specify a valid solver name.")
        # if model type is not in solvers and does not contain the word optimal/lowest then add -a
        if model_type not in solvers and "optimal" not in model_type.lower() and "lowest" not in model_type.lower():
            command_options["options"].insert(0, "-a")
        if num_of_processors is not None:
            command_options["options"].insert(0, f"-p {num_of_processors}")
        if timelimit is not None:
            command_options["options"].extend(["--time-limit", str(timelimit)])
        if intermediate_solutions:
            command_options["options"].insert(0, "-i")
        command = []
        for key in command_options["format"]:
            command.extend(command_options[key])

        return command

    def get_mix_column_all_inputs(self, input_bit_positions_1, input_id_link_1, numb_of_inp_1):
        all_inputs = []
        for i in range(numb_of_inp_1):
            for j in range(len(input_bit_positions_1[i]) // self.word_size):
                all_inputs.append(
                    f"{input_id_link_1[i]}[{input_bit_positions_1[i][j * self.word_size] // self.word_size}]"
                )

        return all_inputs

    def get_total_weight(self, string_total_weight):
        if not string_total_weight:
            total_weight = [0]
        elif string_total_weight is None:
            total_weight = None
        else:
            total_weight = [str(int(w) / 100.0) for w in string_total_weight]

        return total_weight

    def output_probability_per_round(self):
        for mzn_probability_modadd_vars in self.probability_modadd_vars_per_round:
            if not mzn_probability_modadd_vars:
                continue
            mzn_probability_vars_per_round = ", ".join(mzn_probability_modadd_vars)
            mzn_probability_sum = ", ".join(mzn_probability_modadd_vars)
            self.mzn_output_directives.append(
                f'output ["\\n"++"Probability {mzn_probability_vars_per_round}:'
                f' "++show(sum([{mzn_probability_sum}]))++"\\n"];'
            )

    def parse_solver_information(self, output_to_parse, truncated=False, solve_external=True):
        memory = -1
        time = -1
        string_total_weight = []
        components_values = {}
        number_of_solutions = 1
        if solve_external:
            for string in output_to_parse:
                if "time=" in string:
                    time_string = string
                    time = float(time_string.replace("%%%mzn-stat: time=", ""))
                elif "solveTime=" in string:
                    time_string = string
                    time = float(time_string.replace("%%%mzn-stat: solveTime=", ""))
                elif "trailMem=" in string:
                    memory_string = string
                    memory = float(memory_string.replace("%%%mzn-stat: trailMem=", ""))
                elif "Trail weight" in string and not truncated:
                    string_total_weight.append(float(string.replace("Trail weight = ", "")))
                    components_values[f"solution{number_of_solutions}"] = {}
                    number_of_solutions += 1
                elif "----------" in string and truncated:
                    string_total_weight.append("0")
                    components_values[f"solution{number_of_solutions}"] = {}
                    number_of_solutions += 1
                elif UNSATISFIABLE in string:
                    string_total_weight = None
        if number_of_solutions == 1:
            components_values = {}
        total_weight = self.get_total_weight(string_total_weight)

        if truncated:
            return components_values, memory, time
        return components_values, memory, time, total_weight

    def _parse_solver_output(
        self, output_to_parse, model_type, truncated=False, solve_external=False, solver_name=SOLVER_DEFAULT
    ):
        """
        Parse solver solution (if needed).

        INPUT:

        - ``output_to_parse`` -- **list**; strings that represents the solver output
        - ``truncated`` -- **boolean** (default: `False`)

        EXAMPLES::

            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model import MznXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list, write_model_to_file
            sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
            sage: cp = MznXorDifferentialModel(speck)
            sage: fixed_variables = [set_fixed_variables('key', 'equal', range(64), integer_to_bit_list(0, 64, 'little'))]
            sage: fixed_variables.append(set_fixed_variables('plaintext', 'equal', range(32), integer_to_bit_list(0, 32, 'little')))
            sage: cp.build_xor_differential_trail_model(-1, fixed_variables)
            sage: command = ['minizinc', '--input-from-stdin', '--solver-statistics', '--solver', 'chuffed']
            sage: import subprocess
            sage: model = '\n'.join(cp._model_constraints) + '\n'
            sage: solver_process = subprocess.run(command, input=model, capture_output=True, text=True)
            sage: solver_output = solver_process.stdout.splitlines()
            sage: cp._parse_solver_output(solver_output, model_type = 'xor_differential_one_solution', solve_external = True) # random
            (0.018,
             ...
             'cipher_output_3_12': {'value': '0', 'weight': 0}}},
             ['0'])
        """

        def set_solution_values_internal(solution):
            components_values = {}
            values = solution.__dict__["_output_item"].splitlines()
            total_weight = "0"
            for i in range(len(values)):
                curr_val = values[i]
                if "Trail weight" in curr_val:
                    total_weight = str(int(curr_val[curr_val.index("=") + 2 :]) / 100.0)
                elif "[" in curr_val:
                    component_id = curr_val[: curr_val.index("=") - 1]
                    value = "".join(curr_val[curr_val.index("[") + 1 : -1].split(", "))
                    components_values[component_id] = {}
                    self.set_component_solution_value(components_values[component_id], truncated, value)
                    if "=" not in values[i + 1]:
                        components_values[component_id]["weight"] = float(values[i + 1])
                    else:
                        components_values[component_id]["weight"] = 0
            return components_values, total_weight

        if solve_external:
            if truncated:
                components_values, memory, time = self.parse_solver_information(
                    output_to_parse, truncated, solve_external
                )
            else:
                components_values, memory, time, total_weight = self.parse_solver_information(
                    output_to_parse, truncated, solve_external
                )
            all_components = [*self._cipher.inputs, *self._cipher.all_components_ids()]
            for component_id in all_components:
                solution_number = 1
                for j, string in enumerate(output_to_parse):
                    if f"{component_id} " in string or f"{component_id}_i" in string or f"{component_id}_o" in string:
                        value = self.format_component_value(component_id, string)
                        component_solution = {}
                        self.set_component_solution_value(component_solution, truncated, value)
                        self.add_solution_to_components_values(
                            component_id,
                            component_solution,
                            components_values,
                            j,
                            output_to_parse,
                            solution_number,
                            string,
                        )
                    elif "----------" in string:
                        solution_number += 1
        else:
            stats = output_to_parse.statistics
            if "solveTime" in stats:
                time = stats["solveTime"].total_seconds()
            elif "time" in stats:
                time = stats["time"].total_seconds()
            elif "flatTime" in stats:
                time = stats["flatTime"].total_seconds()
            elif "initTime" in stats:
                time = stats["initTime"].total_seconds()
            else:
                time = 0
            if "trailMem" in output_to_parse.statistics:
                memory = output_to_parse.statistics["trailMem"]
            else:
                memory = "-1"
            if output_to_parse.status not in [Status.SATISFIED, Status.ALL_SOLUTIONS, Status.OPTIMAL_SOLUTION]:
                # UNSATISFIABLE, or UNKNOWN when the solver stopped (e.g. at its time limit) before the first solution
                unknown = output_to_parse.status == Status.UNKNOWN
                solutions = convert_solver_solution_to_dictionary(
                    self._cipher, model_type, solver_name, time, memory, {}, None if unknown else "0"
                )
                solutions["status"] = UNKNOWN if unknown else UNSATISFIABLE
            else:
                if output_to_parse.statistics["nSolutions"] == 1 or (not isinstance(output_to_parse.solution, list)):
                    solution = output_to_parse.solution
                    # intermediate solutions come as a list, also when the first one found is the last
                    if isinstance(solution, list):
                        solution = solution[-1]
                    components_values, total_weight = set_solution_values_internal(solution)
                    solutions = convert_solver_solution_to_dictionary(
                        self._cipher, model_type, solver_name, time, memory, components_values, total_weight
                    )
                    if output_to_parse.status not in [Status.SATISFIED, Status.ALL_SOLUTIONS, Status.OPTIMAL_SOLUTION]:
                        solutions["status"] = UNSATISFIABLE
                    else:
                        solutions["status"] = SATISFIABLE
                else:
                    solutions = []
                    for solution in output_to_parse.solution:
                        components_values, total_weight = set_solution_values_internal(solution)
                        solution = convert_solver_solution_to_dictionary(
                            self._cipher, model_type, solver_name, time, memory, components_values, total_weight
                        )
                        if output_to_parse.status not in [
                            Status.SATISFIED,
                            Status.ALL_SOLUTIONS,
                            Status.OPTIMAL_SOLUTION,
                        ]:
                            solution["status"] = UNSATISFIABLE
                        else:
                            solution["status"] = SATISFIABLE
                        solutions.append(solution)
            return solutions

        if truncated:
            return time, memory, components_values
        return time, memory, components_values, total_weight

    def set_component_solution_value(self, component_solution, truncated, value):
        if not truncated:
            bin_value = int(value, 2)
            hex_value = f"{bin_value:x}"
            hex_value = ("0x" + "0" * (math.ceil(len(value) / 4) - len(hex_value))) + hex_value
            component_solution["value"] = hex_value
        else:
            component_solution["value"] = value.replace("2", "?")

    def solve(
        self,
        model_type,
        solve_external=False,
        # MiniZinc solver parameters
        solver_name=SOLVER_DEFAULT,
        timeout_in_seconds_=None,
        processes_=None,
        nr_solutions_=None,
        random_seed_=None,
        all_solutions_=False,
        intermediate_solutions_=False,
        free_search_=False,
        optimisation_level_=None,
        progress_log=None,
    ):
        """
        Return the solution of the model.

        INPUT:

        - ``model_type`` -- **string**; the model to solve:

          * 'cipher'
          * 'xor_differential'
          * 'xor_differential_one_solution'
          * 'xor_linear'
          * 'xor_linear_one_solution'
          * 'deterministic_truncated_xor_differential'
          * 'deterministic_truncated_xor_differential_one_solution'
          * 'probabilistic_truncated_xor_differential_one_solution'
          * 'probabilistic_truncated_xor_differential_optimal_solution'
          * 'impossible_xor_differential'
        - ``solver_name`` -- **string** (default: `None`); the name of the solver.
          See also :meth:`MznModel.solver_names`.
        - ``num_of_processors`` -- **integer**; the number of processors to be used
        - ``timelimit`` -- **integer**; time limit to output a result
        - ``progress_log`` -- **MznProgressLog object** (default: None); if specified, the trails found by the solver
          are passed to it while the solver runs (see
          :py:func:`~claasp.cipher_modules.models.cp.minizinc_utils.mzn_progress_log.create_progress_log`); the
          result is the same as without it

        OUTPUT: a solution dictionary, or a list of them. ``status`` is SATISFIABLE, UNSATISFIABLE or UNKNOWN, also
        when a time limit stopped the search; ``solver_status`` is OPTIMAL_SOLUTION only if the solver proved the
        objective (e.g. the weight) optimal, see :func:`set_solver_status`.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model import MznXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list
            sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
            sage: cp = MznXorDifferentialModel(speck)
            sage: fixed_variables = [set_fixed_variables('key', 'equal', list(range(64)), integer_to_bit_list(0, 64, 'little')), set_fixed_variables('plaintext', 'not_equal', list(range(32)), integer_to_bit_list(0, 32, 'little'))]
            sage: cp.build_xor_differential_trail_model(-1, fixed_variables)
            sage: cp.solve('xor_differential', 'chuffed') # random
            [{'cipher_id': 'speck_p32_k64_o32_r4',
               ...
              'total_weight': '5.0'}]
        """
        truncated = False
        if model_type in (
            "deterministic_truncated_xor_differential_one_solution",
            "deterministic_truncated_xor_differential",
            PROBABILISTIC_TRUNCATED_XOR_DIFFERENTIAL_ONE_SOLUTION,
            PROBABILISTIC_TRUNCATED_XOR_DIFFERENTIAL_OPTIMAL_SOLUTION,
            PROBABILISTIC_TRUNCATED_XOR_DIFFERENTIAL,
            "impossible_xor_differential_attack",
            "impossible_xor_differential_one_solution",
            "impossible_xor_differential",
        ):
            truncated = True

        solutions = []
        if solve_external:
            command = self.get_command_for_solver_process(
                model_type,
                solver_name,
                processes_,
                timeout_in_seconds_,
                intermediate_solutions=intermediate_solutions_,
            )
            model = self.assemble_model()
            start = time.time()
            if progress_log is None:
                solver_process = subprocess.run(command, input=model, capture_output=True, text=True)
            else:
                # the log needs the trails found before the last one, printed by MiniZinc with -i
                command = self.get_command_for_solver_process(
                    model_type, solver_name, processes_, timeout_in_seconds_, intermediate_solutions=True
                )
                progress_log.start_solver_run()
                solver_process = _run_and_stream_output(command, model, progress_log.process_line)
                if not intermediate_solutions_:
                    # the intermediate solutions were only requested for the log
                    solver_process.stdout = _without_intermediate_solutions(solver_process.stdout)
            end = time.time()
            solve_time = end - start
            # before parsing the output, which has no solution and no status if the solver gave no answer
            status = get_solver_status(solver_name, solver_process)
            solver_output = solver_process.stdout.splitlines()
            solver_status = get_solver_output_status(solver_output, is_optimisation_model(model))
        else:
            mzn_model_string = self.assemble_model()
            solver_name_mzn = Solver.lookup(solver_name)
            bit_mzn_model = Model()
            bit_mzn_model.add_string(mzn_model_string)
            instance = Instance(solver_name_mzn, bit_mzn_model)
            start = time.time()
            if progress_log is not None:
                # the same arguments as the calls of instance.solve below
                solve_arguments = {
                    "nr_solutions": nr_solutions_,
                    "random_seed": random_seed_,
                    "all_solutions": all_solutions_,
                    "intermediate_solutions": intermediate_solutions_,
                    "free_search": free_search_,
                    "optimisation_level": optimisation_level_,
                }
                if processes_ is not None and timeout_in_seconds_ is not None:
                    solve_arguments["processes"] = processes_
                    solve_arguments["timeout"] = timedelta(seconds=int(timeout_in_seconds_))
                progress_log.start_solver_run()
                solver_output = _solve_and_stream_results(instance, progress_log.process_result, solve_arguments)
            elif processes_ is not None and timeout_in_seconds_ is not None:
                solver_output = instance.solve(
                    processes=processes_,
                    timeout=timedelta(seconds=int(timeout_in_seconds_)),
                    nr_solutions=nr_solutions_,
                    random_seed=random_seed_,
                    all_solutions=all_solutions_,
                    intermediate_solutions=intermediate_solutions_,
                    free_search=free_search_,
                    optimisation_level=optimisation_level_,
                )
            else:
                solver_output = instance.solve(
                    nr_solutions=nr_solutions_,
                    random_seed=random_seed_,
                    all_solutions=all_solutions_,
                    intermediate_solutions=intermediate_solutions_,
                    free_search=free_search_,
                    optimisation_level=optimisation_level_,
                )
            end = time.time()
            solve_time = end - start
            # raises if the solver gave no answer (e.g. ERROR); UNSATISFIABLE and UNKNOWN are parsed as such
            get_solver_result_status(solver_name, solver_output)
            solutions = self._parse_solver_output(
                solver_output, model_type, truncated=truncated, solve_external=solve_external, solver_name=solver_name
            )
            return set_solver_status(solutions, solver_output.status)
        if truncated:
            solver_time, memory, components_values = self._parse_solver_output(
                solver_output, model_type, truncated=True, solve_external=solve_external
            )
            total_weight = 0
        else:
            solver_time, memory, components_values, total_weight = self._parse_solver_output(
                solver_output, model_type, solve_external=solve_external, solver_name=solver_name
            )
        if components_values == {}:
            if status == UNKNOWN:
                total_weight = None
            solution = convert_solver_solution_to_dictionary(
                self._cipher, model_type, solver_name, solve_time, memory, components_values, total_weight
            )
            solution["status"] = status
            solutions.append(solution)
        else:
            self.add_solutions_from_components_values(
                components_values,
                memory,
                model_type,
                solutions,
                solve_time,
                solver_name,
                solver_output,
                total_weight,
                solve_external,
            )
        set_solver_status(solutions, solver_status)
        if model_type in (
            "deterministic_truncated_one_solution",
            PROBABILISTIC_TRUNCATED_XOR_DIFFERENTIAL_ONE_SOLUTION,
            "impossible_xor_differential_one_solution",
            "xor_differential_one_solution",
            "xor_linear_one_solution",
            XOR_DIFFERENTIAL_LINEAR_ONE_SOLUTION,
            CIPHER,
        ):
            return solutions[0]
        else:
            return solutions

    def solve_for_ARX(
        self,
        solver_name=None,
        timeout_in_seconds_=120,
        processes_=4,
        nr_solutions_=None,
        random_seed_=None,
        all_solutions_=False,
        intermediate_solutions_=False,
        free_search_=False,
        optimisation_level_=None,
    ):
        """
        Solve the model passed in `str_model_path` by using `MiniZinc` and `str_solver``.

        INPUT:

            - ``model_type`` -- **string**; the type of the model that has been solved
            - ``solver_name`` -- **string** (default: `None`); name of the solver to be used together with MiniZinc
            - ``timeout_in_seconds_`` -- **integer** (default: `30`); time in seconds to interrupt the solving process
            - ``processes_`` -- **integer** (default: `4`); set the number of processes the solver can use. (Only
              available when the ``-p`` flag is supported by the solver)
            - ``nr_solutions_`` -- **integer** (default: `None`); the requested number of solution. (Only available on
              satisfaction problems and when the ``-n`` flag is supported by the solver)
            - ``random_seed_`` -- **integer** (default: `None`); set the random seed for solver. (Only available when
              the ``-r`` flag is supported by the solver)
            - ``intermediate_solutions_`` -- **boolean** (default: `False`); request the solver to output any
              intermediate solutions that are found during the solving process. (Only available on optimisation
              problems and when the ``-a`` flag is supported by the solver)
            - ``all_solutions_`` -- **boolean** (default: `False`); request to solver to find all solutions. (Only
              available on satisfaction problems and when the ``-a`` flag is supported by the solver)
            - ``free_search`` -- **boolean** (default: `False`); allow the solver to ignore the search definition within
              the instance (Only available when the ``-f`` flag is supported by the solver)
            - ``optimisation_level_`` -- **integer** (default: `None`); set the MiniZinc compiler optimisation level

              - 0: Disable optimisation
              - 1: Single pass optimisation (default)
              - 2: Flatten twice to improve flattening decisions
              - 3: Perform root-node-propagation
              - 4: Probe bounds of all variables at the root node
              - 5: Probe values of all variables at the root node

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model_arx_optimized import MznXorDifferentialModelARXOptimized
            sage: from claasp.cipher_modules.models.cp.solvers import CPSAT
            sage: speck = SpeckBlockCipher(number_of_rounds=5, block_bit_size=32, key_bit_size=64)
            sage: minizinc = MznXorDifferentialModelARXOptimized(speck)
            sage: bit_positions = [i for i in range(speck.output_bit_size)]
            sage: bit_positions_key = list(range(64))
            sage: fixed_variables = [{ 'component_id': 'plaintext',
            ....:     'constraint_type': 'sum',
            ....:     'bit_positions': bit_positions,
            ....:     'operator': '>',
            ....:     'value': '0' }]
            sage: fixed_variables.append({ 'component_id': 'key',
            ....:     'constraint_type': 'sum',
            ....:     'bit_positions': bit_positions_key,
            ....:     'operator': '=',
            ....:     'value': '0' })
            sage: minizinc.build_xor_differential_trail_model(-1, fixed_variables)
            sage: result = minizinc.solve_for_ARX(CPSAT)
            sage: result.statistics['nSolutions']
            1
        """
        mzn_model_string = self.assemble_model()
        solver_name_mzn = Solver.lookup(solver_name)
        bit_mzn_model = Model()
        bit_mzn_model.add_string(mzn_model_string)
        instance = Instance(solver_name_mzn, bit_mzn_model)
        if processes_ is not None and timeout_in_seconds_ is not None:
            result = instance.solve(
                processes=processes_,
                timeout=timedelta(seconds=int(timeout_in_seconds_)),
                nr_solutions=nr_solutions_,
                random_seed=random_seed_,
                all_solutions=all_solutions_,
                intermediate_solutions=intermediate_solutions_,
                free_search=free_search_,
                optimisation_level=optimisation_level_,
            )
        else:
            result = instance.solve(
                nr_solutions=nr_solutions_,
                random_seed=random_seed_,
                all_solutions=all_solutions_,
                intermediate_solutions=intermediate_solutions_,
                free_search=free_search_,
                optimisation_level=optimisation_level_,
            )

        return result

    def solver_names(self, verbose: bool = False) -> list:
        """
        Return a list of available CP solvers.

        INPUT:

        - ``verbose`` -- **bool** (default: `False`); if True, include additional solver information

        OUTPUT:

        A list of dictionaries containing solver information. Each dictionary contains:
        - ``solver_brand_name``: The full name of the solver
        - ``solver_name``: The identifier used to call the solver
        - ``keywords``: (only if verbose=True) Additional configuration details

        EXAMPLES::

            sage: from claasp.cipher_modules.models.cp.mzn_model import MznModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher()
            sage: mzn = MznModel(speck)
            sage: solvers = mzn.solver_names()
            sage: len(solvers) > 0
            True
            sage: 'solver_name' in solvers[0]
            True
            sage: 'solver_brand_name' in solvers[0]
            True
        """
        solver_names = []

        keys = ["solver_brand_name", "solver_name"]
        for solver in CP_SOLVERS_INTERNAL:
            solver_names.append({key: solver[key] for key in keys})
        if verbose:
            keys = ["solver_brand_name", "solver_name", "keywords"]

        for solver in CP_SOLVERS_EXTERNAL:
            solver_names.append({key: solver[key] for key in keys})
        return solver_names

    def weight_constraints(self, weight):
        """
        Return a list of CP constraints that fix the total weight to a specific value.

        INPUT:

        - ``weight`` -- **integer**; a specific weight. If set to non-negative integer, fixes the XOR trail weight

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_model import MznModel
            sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
            sage: cp = MznModel(speck)
            sage: cp.weight_constraints(10)
            (['constraint weight = 1000;'], [])
        """
        cp_constraints = []
        if weight == 0 or weight == -1:
            cp_declarations = []
        else:
            cp_declarations = [f"constraint weight = {100 * weight};"]

        return cp_declarations, cp_constraints

    def write_minizinc_model_to_file(self, file_path, prefix=""):
        """
        Write the MiniZinc model into a file inside file_path.

        INPUT:

        - ``file_path`` -- **string**; the path of the file that will contain the model
        - ``prefix`` -- **str** (default: ``""``)
        """
        if prefix == "":
            filename = f"{file_path}/{self.cipher_id}_mzn_{self.sat_or_milp}.mzn"
        else:
            filename = f"{file_path}/{prefix}_{self.cipher_id}_mzn_{self.sat_or_milp}.mzn"

        parts = self.current_model_parts()
        # Prepend comments to prefix if any exist
        if self.mzn_comments:
            parts.prefix = self.mzn_comments + parts.prefix

        with open(filename, "w") as file:
            file.write(self.assemble_model(parts))

    @property
    def cipher(self):
        return self._cipher

    @property
    def cipher_id(self):
        return self._cipher.id

    @property
    def float_and_lat_values(self):
        return self._float_and_lat_values

    @property
    def model_constraints(self):
        """
        Return the constraints of the model.

        This property provides access to only the constraints, excluding variable declarations.
        Use together with `model_variables` to get the complete model.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model import MznXorDifferentialModel
            sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
            sage: mzn = MznXorDifferentialModel(speck)
            sage: mzn.build_xor_differential_trail_model()
            sage: constraints = mzn.model_constraints
            sage: len(constraints) > 0
            True
            sage: 'constraint rot_0_0[2] = plaintext[11];' in constraints
            True
        """
        if not self._model_constraints:
            raise ValueError("No model generated")
        return self._model_constraints

    @property
    def model_variables(self):
        """
        Return the variable declarations of the model.

        This property provides access to only the variable declarations, excluding constraints.
        Use together with `model_constraints` to get the complete model.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model import MznXorDifferentialModel
            sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
            sage: mzn = MznXorDifferentialModel(speck)
            sage: mzn.build_xor_differential_trail_model()
            sage: variables = mzn.model_variables
            sage: len(variables) > 0
            True
            sage: 'array[0..15] of var 0..1: pre_modadd_0_1_0;' == variables[0]
            True
        """
        if not self._variables_declarations:
            raise ValueError("No model generated")
        return self._variables_declarations
