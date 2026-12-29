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


"""Handler for MILP constraints of Cipher.

The target of this module is to find different kind of trails associated to a cryptanalysis technique by using MILP,
e.g. the search for XOR differential trails.

The user is asked to use one of the following MILP solver, some need to be installed and integrated to sage beforehand.
Available MILP solvers are:

    * `Use Solver through Sage <https://doc.sagemath.org/html/en/thematic_tutorials/linear_programming.html>`_
    * `GLPK <https://www.gnu.org/software/glpk/>`_ (integrated in sage by default, poor performance)
    * `Gurobi <https://www.gurobi.com/>`_ (show better performance, but you need to get a license beforehand)
    * `CBC <https://github.com/coin-or/Cbc>`_
    * `CVXOPT <https://cvxopt.org/>`_
    * `CPLEX <https://www.ibm.com/products/ilog-cplex-optimization-studio>`_
    * `PPL <https://www.bugseng.com/ppl>`_

The default choice is HiGHS (``HIGHS_EXT``, an external solver), while the models are built with GLPK.

"""

import os
import signal
import subprocess
import tempfile
import time
import tracemalloc

from sage.numerical.mip import MIPSolverException, MixedIntegerLinearProgram

from claasp.cipher_modules.models.candidate_validation import CandidateValidationMixin
from claasp.cipher_modules.models.milp.solvers import (
    MILP_SOLVERS_EXTERNAL,
    MILP_SOLVERS_INTERNAL,
    MODEL_DEFAULT_PATH,
    SOLVER_DEFAULT,
    SOLVER_INTERNAL_DEFAULT,
)
from claasp.cipher_modules.models.milp.utils.milp_name_mappings import (
    MILP_DEFAULT_WEIGHT_PRECISION,
)
from claasp.cipher_modules.models.milp.utils.utils import (
    _check_internal_solver_infeasibility,
    _get_data,
    _get_external_solver_status,
    _parse_external_solver_output,
    _write_model_to_lp_file,
)
from claasp.cipher_modules.models.utils import convert_solver_solution_to_dictionary
from claasp.name_mappings import SATISFIABLE, UNSATISFIABLE


def get_independent_input_output_variables(component):
    """
    Return a list of 2 lists containing the name of each input/output bit.

    The bit in position 0 of those lists corresponds to the MSB.

    INPUT:

    - ``component`` -- **Component object**; component in cipher

    EXAMPLES::

        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.milp.milp_model import get_independent_input_output_variables
        sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
        sage: component = speck.component_from_id("xor_1_10")
        sage: l = get_independent_input_output_variables(component)
        sage: l[0]
         ['xor_1_10_0_i',
         'xor_1_10_1_i',
         ...
         'xor_1_10_30_i',
         'xor_1_10_31_i']
        sage: l[1]
        ['xor_1_10_0_o',
         'xor_1_10_1_o',
         ...
         'xor_1_10_14_o',
         'xor_1_10_15_o']
    """
    input_vars = [f"{component.id}_{i}_i" for i in range(component.input_bit_size)]
    output_vars = [f"{component.id}_{i}_o" for i in range(component.output_bit_size)]

    return input_vars, output_vars


def get_input_output_variables(component):
    """
    Return a list of 2 lists containing the name of each input/output bit.

    The bit in position 0 of those lists corresponds to the MSB.

    INPUT:

    - ``component`` -- **Component object**; component in cipher

    EXAMPLES::

        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.milp.milp_model import get_input_output_variables
        sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
        sage: component = speck.component_from_id("rot_0_0")
        sage: l = get_input_output_variables(component)
        sage: l[0]
        ['plaintext_0',
        'plaintext_1',
        'plaintext_2',
        ...
        'plaintext_13',
        'plaintext_14',
        'plaintext_15']
        sage: l[1]
        ['rot_0_0_0',
        'rot_0_0_1',
        'rot_0_0_2',
        ...
        'rot_0_0_13',
        'rot_0_0_14',
        'rot_0_0_15']
    """
    output_vars = [f"{component.id}_{i}" for i in range(component.output_bit_size)]
    input_vars = []
    for index, link in enumerate(component.input_id_links):
        input_vars.extend([f"{link}_{pos}" for pos in component.input_bit_positions[index]])

    return input_vars, output_vars


def _run_and_stream_output(command, process_line):
    """Return the finished process of ``command``, passing each line of its output to ``process_line``."""
    # stderr goes to a file, so that the solver cannot block on a full stderr pipe while stdout is being read; the
    # command runs in its own process group, so that the solver, started by the shell, can be stopped with the shell
    with tempfile.TemporaryFile(mode="w+") as errors_file:
        with subprocess.Popen(
            command, shell=True, text=True, stdout=subprocess.PIPE, stderr=errors_file, start_new_session=True
        ) as process:
            output_lines = []
            try:
                for line in process.stdout:
                    output_lines.append(line)
                    process_line(line)
            except BaseException:
                # the solver is stopped if the search is interrupted (e.g. by KeyboardInterrupt)
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise
        errors_file.seek(0)
        return subprocess.CompletedProcess(command, process.returncode, "".join(output_lines), errors_file.read())


class MilpModel(CandidateValidationMixin):
    """Build MILP models for ciphers using Cipher."""

    def __init__(self, cipher, n_window_heuristic=None, verbose=False):
        self._validation_cipher = cipher
        self._cipher = cipher
        self._variables_list = []
        self._model_constraints = []
        self._model = None
        self._binary_variable = None
        self._integer_variable = None
        self.n_window_heuristic = n_window_heuristic
        self._non_linear_component_id = []
        self._intermediate_output_names = []
        self._number_of_trails_found = 0
        self._verbose_print = print if verbose else lambda *a, **k: None

    def fix_variables_value_constraints(self, fixed_variables=[]):
        """
        Return a list of constraints that fix the input variables to a specific value.

        INPUT:

        - ``fixed_variables`` -- **list** (default: `[]`); dictionaries containing the variables to be fixed in standard
          format

        .. SEEALSO::

            :py:meth:`~cipher_modules.models.utils.set_fixed_variables`

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.milp.milp_model import MilpModel
            sage: simon = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
            sage: milp = MilpModel(simon)
            sage: milp.init_model_in_sage_milp_class()
            sage: fixed_variables = [{
            ....:    'component_id': 'plaintext',
            ....:    'constraint_type': 'equal',
            ....:    'bit_positions': [0, 1, 2, 3],
            ....:    'bit_values': [1, 0, 1, 1]
            ....: }, {
            ....:    'component_id': 'cipher_output_1_8',
            ....:    'constraint_type': 'not_equal',
            ....:    'bit_positions': [0, 1, 2, 3],
            ....:    'bit_values': [1, 1, 1, 0]
            ....: }]
            sage: constraints = milp.fix_variables_value_constraints(fixed_variables)
            sage: constraints
            [x_0 == 1,
             x_1 == 0,
             x_2 == 1,
             x_3 == 1,
             x_4 == 1 - x_5,
             x_6 == 1 - x_7,
             x_8 == 1 - x_9,
             x_10 == x_11,
             1 <= x_4 + x_6 + x_8 + x_10]
        """
        x = self._binary_variable
        n_trails = self._number_of_trails_found
        constraints = []

        for fv in fixed_variables:
            bit_vals = fv["bit_values"]
            comp_id = fv["component_id"]
            bit_pos = fv["bit_positions"]
            ctype = fv["constraint_type"]

            if bit_vals[0] not in [0, 1]:
                var_vals = []
                for v in bit_vals:
                    var_vals.extend([(v_id, i) for v_id, bits in [v] for i in bits])

                if ctype == "equal":
                    for i, pos in enumerate(bit_pos):
                        constraints.append(x[f"{comp_id}_{pos}"] == x[f"{var_vals[i][0]}_{var_vals[i][1]}"])
                else:
                    for i, pos in enumerate(bit_pos):
                        neq = f"{comp_id}{pos}_not_equal_{n_trails}"
                        lhs = x[neq]
                        a = x[f"{comp_id}_{pos}"]
                        b = x[f"{var_vals[i][0]}_{var_vals[i][1]}"]

                        constraints.extend([
                            lhs <= a + b,
                            lhs >= a - b,
                            lhs >= b - a,
                            lhs + a + b <= 2,
                        ])

                    constraints.append(sum(x[f"{comp_id}{p}_not_equal_{n_trails}"] for p in bit_pos) >= 1)
            else:
                if ctype == "equal":
                    for i, pos in enumerate(bit_pos):
                        constraints.append(x[f"{comp_id}_{pos}"] == bit_vals[i])
                else:
                    for i, pos in enumerate(bit_pos):
                        neq = x[f"{comp_id}{pos}_not_equal_{n_trails}"]
                        a = x[f"{comp_id}_{pos}"]
                        bit_val = bit_vals[i]
                        constraints.append(neq == (1 - a if bit_val else a))
                    constraints.append(sum(x[f"{comp_id}{p}_not_equal_{n_trails}"] for p in bit_pos) >= 1)

        return constraints

    def weight_constraints(self, weight, weight_precision=MILP_DEFAULT_WEIGHT_PRECISION):
        """
        Return a list of variables and a list of constraints that fix the total weight to a specific value.

        INPUT:

        - ``weight`` -- **integer**; the total weight, or ``-1`` for no constraint.
        - ``weight_precision`` -- **integer** (default: `2`); the number of decimals to use when rounding the weight of the trail.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.milp.milp_model import MilpModel
            sage: simon = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
            sage: milp = MilpModel(simon)
            sage: milp.init_model_in_sage_milp_class()
            sage: variables, constraints = milp.weight_constraints(10)
            sage: variables
            [('p[probability]', x_0)]
            sage: constraints
            [x_0 == 1000]
        """
        if weight == -1:
            return [], []

        return self.weight_range_constraints(weight, weight, weight_precision)

    def weight_range_constraints(self, min_weight=None, max_weight=None, weight_precision=MILP_DEFAULT_WEIGHT_PRECISION):
        """
        Return a list of variables and a list of constraints that bound the total weight.

        If both bounds are provided, this bounds the weight to ``[min_weight, max_weight]``. Setting
        ``min_weight == max_weight`` is equivalent to fixing the weight. If only one bound is provided, only that
        side of the range is constrained. If neither bound is provided, no weight constraint is returned.

        INPUT:

        - ``min_weight`` -- **integer** or ``None`` (default: ``None``); lower bound on the total weight
        - ``max_weight`` -- **integer** or ``None`` (default: ``None``); upper bound on the total weight
        - ``weight_precision`` -- **integer** (default: `2`); the number of decimals to use when rounding the weight of the trail.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.milp.milp_model import MilpModel
            sage: simon = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
            sage: milp = MilpModel(simon)
            sage: milp.init_model_in_sage_milp_class()
            sage: variables, constraints = milp.weight_range_constraints(3, 10)
            sage: variables
            [('p[probability]', x_0)]
            sage: constraints
            [300 <= x_0, x_0 <= 1000]
            sage: milp.weight_range_constraints(5, 5)[1]
            [x_0 == 500]

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.milp.milp_model import MilpModel
            sage: simon = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
            sage: milp = MilpModel(simon)
            sage: milp.init_model_in_sage_milp_class()
            sage: milp.weight_range_constraints(3, None)[1]
            [300 <= x_0]

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.milp.milp_model import MilpModel
            sage: simon = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
            sage: milp = MilpModel(simon)
            sage: milp.init_model_in_sage_milp_class()
            sage: milp.weight_range_constraints(None, 5)[1]
            [x_0 <= 500]
        """
        if min_weight is None and max_weight is None:
            return [], []
        if min_weight is not None and max_weight is not None and min_weight > max_weight:
            raise ValueError("lower_bound must be <= upper_bound")

        p = self._integer_variable
        prec = 10**weight_precision
        variables = [("p[probability]", p["probability"])]
        if min_weight == max_weight:
            constraints = [p["probability"] == prec * min_weight]
        else:
            constraints = []
            if min_weight is not None:
                constraints.append(p["probability"] >= prec * min_weight)
            if max_weight is not None:
                constraints.append(p["probability"] <= prec * max_weight)

        return variables, constraints

    def init_model_in_sage_milp_class(self, solver_name=SOLVER_DEFAULT):
        """
        Initialize a MILP instance from the build-in sage class.

        INPUT:

        - ``solver_name`` -- **string**; the solver to call

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.milp.milp_model import MilpModel
            sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
            sage: milp = MilpModel(speck)
            sage: milp.init_model_in_sage_milp_class()
            sage: milp._model
            Mixed Integer Program (no objective, 0 variables, 0 constraints)
        """
        if solver_name.upper().endswith("_EXT"):
            solver_name = SOLVER_INTERNAL_DEFAULT
        self._model = MixedIntegerLinearProgram(maximization=False, solver=solver_name)
        self._binary_variable = self._model.new_variable(binary=True)
        self._integer_variable = self._model.new_variable(integer=True)
        self._non_linear_component_id = []

    def _solve_with_external_solver(self, model_type, model_path, solver_name=SOLVER_DEFAULT, progress_log=None):
        solver_specs = [specs for specs in MILP_SOLVERS_EXTERNAL if specs["solver_name"] == solver_name.upper()][0]
        solution_file_path = f"{MODEL_DEFAULT_PATH}/{model_path[:-3]}.sol"

        command = ""
        for key in solver_specs["keywords"]["command"]["format"]:
            parameter = solver_specs["keywords"]["command"][key]
            if key == "executable" and progress_log is not None:
                # before the model file, as some solvers (e.g. gurobi_cl) require
                parameter += progress_log.solver_command_arguments(model_path)
            elif key == "input_file":
                parameter += " " + model_path
            elif key == "output_file":
                parameter = (
                    parameter + solution_file_path if parameter.endswith("=") else parameter + " " + solution_file_path
                )
            elif key == "options":
                parameter = " ".join(parameter)
            command += " " + parameter
        tracemalloc.start()
        if progress_log is None:
            solver_process = subprocess.run(command, capture_output=True, shell=True, text=True)
            peak_memory = tracemalloc.get_traced_memory()[1]
        else:
            progress_log.start_solver_run()
            try:
                solver_process = _run_and_stream_output(command, progress_log.process_line)
            finally:
                progress_log.finish_solver_run()
            peak_memory = progress_log.peak_memory_without_logging()
        milp_memory = peak_memory / 10**6
        tracemalloc.stop()

        try:
            # before reading the output and the solution file, which are incomplete if the solver gave no answer
            status = _get_external_solver_status(solver_specs, solver_process)
            solver_output = solver_process.stdout

            if "memory" in solver_specs:
                milp_memory = _get_data(solver_specs["keywords"]["memory"], solver_output)

            return _parse_external_solver_output(
                self, solver_specs, model_type, solution_file_path, solver_output, status
            ) + (milp_memory,)
        finally:
            # also when the solver gave no answer, in which case it may not have written the solution file
            if os.path.exists(solution_file_path):
                os.remove(solution_file_path)

    def _solve_with_internal_solver(self, progress_log=None):
        mip = self._model
        status = UNSATISFIABLE
        self._verbose_print("Solving model in progress ...")
        time_start = time.time()
        tracemalloc.start()
        try:
            if progress_log is None:
                mip.solve()
            else:
                progress_log.start_solver_run()
                with progress_log.logging_glpk_output(mip.get_backend()):
                    mip.solve()
            status = SATISFIABLE

        except MIPSolverException as milp_exception:
            # raises unless the exception proves that the model has no solution
            _check_internal_solver_infeasibility(milp_exception)
            print(milp_exception)
        finally:
            if progress_log is None:
                milp_memory = tracemalloc.get_traced_memory()[1] / 10**6
            else:
                milp_memory = progress_log.peak_memory_without_logging() / 10**6
            tracemalloc.stop()
            time_end = time.time()
            milp_time = time_end - time_start
            self._verbose_print(f"Time for solving the model = {milp_time}")

        return status, milp_time, milp_memory

    def solve(self, model_type, solver_name=SOLVER_DEFAULT, external_solver_name=None, progress_log=None):
        """
        Return the solution of the model.

        INPUT:

        - ``model_type`` -- **string**; the model to solve
        - ``solver_name`` -- **string** (default: `HIGHS_EXT`); the solver to call. An external solver (whose name ends with ``_EXT``) solves the model outside of Sagemath, which is then built with ``SOLVER_INTERNAL_DEFAULT``; an internal solver is also used to build the model.
        - ``external_solver_name`` -- **string** (default: None); if specified, the library will write the internal Sagemath MILP model as a .lp file and solve it outside of Sagemath, using the external solver.
        - ``progress_log`` -- **MilpProgressLog object** (default: None); if specified, the output of the solver is
          passed to it while the solver runs (see
          :py:func:`~claasp.cipher_modules.models.milp.utils.milp_progress_log.create_progress_log`)

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.milp.milp_models.milp_xor_differential_model import MilpXorDifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=4)
            sage: milp = MilpXorDifferentialModel(speck)
            sage: milp.init_model_in_sage_milp_class()
            sage: milp.add_constraints_to_build_in_sage_milp_class()
            ...
            sage: solution = milp.solve("xor_differential") # random
            sage: from claasp.cipher_modules.models.milp.solvers import remove_solver_log_files
            sage: remove_solver_log_files()
        """
        if external_solver_name or (solver_name.upper().endswith("_EXT")):
            solver_choice = external_solver_name or solver_name
            if solver_choice.upper() not in [specs["solver_name"] for specs in MILP_SOLVERS_EXTERNAL]:
                raise ValueError(
                    f"Invalid solver name: {solver_choice}.\n"
                    f"Please select a solver in the following list: {[specs['solver_name'] for specs in MILP_SOLVERS_EXTERNAL]}."
                )

            solver_name_in_solution = solver_choice
            model_path = _write_model_to_lp_file(self, model_type)
            try:
                _, status, objective_value, components_values, milp_time, milp_memory = (
                    self._solve_with_external_solver(model_type, model_path, solver_choice, progress_log)
                )
            finally:
                os.remove(model_path)
        else:
            objective_value = None
            components_values = None
            solver_name_in_solution = solver_name
            status, milp_time, milp_memory = self._solve_with_internal_solver(progress_log)
            if status == SATISFIABLE:
                objective_value, components_values = self._parse_solver_output()

        solution = convert_solver_solution_to_dictionary(
            self._cipher,
            model_type,
            solver_name_in_solution,
            milp_time,
            milp_memory,
            components_values,
            objective_value,
        )
        solution["status"] = status
        return solution

    def solver_names(self, verbose=False):
        solver_names = []

        keys = ["solver_brand_name", "solver_name"]
        for solver in MILP_SOLVERS_INTERNAL:
            solver_names.append({key: solver[key] for key in keys})
        if verbose:
            keys = ["solver_brand_name", "solver_name", "keywords"]

        for solver in MILP_SOLVERS_EXTERNAL:
            solver_names.append({key: solver[key] for key in keys})
        return solver_names

    @property
    def binary_variable(self):
        return self._binary_variable

    @property
    def cipher(self):
        return self._cipher

    @property
    def cipher_id(self):
        return self._cipher.id

    @property
    def integer_variable(self):
        return self._integer_variable

    @property
    def intermediate_output_names(self):
        return self._intermediate_output_names

    @property
    def model(self):
        return self._model

    @property
    def model_constraints(self):
        """
        Return the model specified by ``model_type``.

        INPUT:

        - ``model_type`` -- **string**; the model to retrieve

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.milp.milp_model import MilpModel
            sage: speck = SpeckBlockCipher(number_of_rounds=4)
            sage: milp = MilpModel(speck)
            sage: milp.model_constraints
            Traceback (most recent call last):
            ...
            ValueError: No model generated
        """
        if not self._model_constraints:
            raise ValueError("No model generated")
        return self._model_constraints

    @property
    def non_linear_component_id(self):
        return self._non_linear_component_id
