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

"""Live logging of the trails found by MiniZinc during a lowest-weight trail search of a CP model.

A CP lowest-weight search is a single optimisation run: MiniZinc minimizes the weight of the trail and, with
intermediate solutions, prints each trail lighter than the previous ones as soon as the solver finds it, i.e. a
decreasing sequence of upper bounds on the lowest weight. :py:class:`MznProgressLog` reads these trails while the
solver runs and appends them to a log file in the format of the logs of the SAT, SMT and MILP searches, together with
the lower bounds proved by the solver, if it reports any, in the bounds line of the MILP logs. Since the search is a
single run of the solver minimizing the weight, and not a sequence of satisfiability queries as a SAT search from
above, the first line of the log describes it as a ``search by minimization`` and the trails are written as ``TRAIL``
lines (see :py:func:`~claasp.cipher_modules.models.utils.save_trail_found_by_minimization`). The search itself is not
modified.
"""

import math
import time

from minizinc import Result, Status

from claasp.cipher_modules.models.cp.mzn_model import SOLUTION_SEPARATOR
from claasp.cipher_modules.models.cp.solvers import CHOCO, CHUFFED, COIN_BC, CP_SOLVERS_EXTERNAL, CPSAT, GECODE, SCIP
from claasp.cipher_modules.models.utils import (
    TrailSearchInterruptionLog,
    _format_weight,
    _log_line_prefix,
    _save_trail_search_conclusion,
    save_trail_found_by_minimization,
    save_trail_search_header,
    trail_search_result_from_above,
)
from claasp.name_mappings import OPTIMAL_SOLUTION, SATISFIABLE, UNSATISFIABLE

# the solvers whose searches can be logged: they print each trail they find before the end of the search (MiniZinc
# flag -i or -a), and the log was checked with each of them; the searches with any other solver are refused
LOGGED_SOLVERS = (CHOCO, CHUFFED, COIN_BC, CPSAT, GECODE, "highs", SCIP)

# the CP models minimize the weight of the trail multiplied by this factor (see MznModel.get_total_weight)
OBJECTIVE_UNITS_PER_WEIGHT_UNIT = 100
# MiniZinc prints the statistics of the solver on lines starting with this prefix
STATISTIC_PREFIX = "%%%mzn-stat: "
# the statistic with the lower bound on the objective proved by the solver, printed by some solvers (e.g. cp-sat
# with several processes, coin-bc) with each intermediate solution
OBJECTIVE_BOUND_STATISTIC = "objectiveBound"


def create_progress_log(
    model,
    search_name,
    model_type,
    solver_name,
    fixed_values,
    start_time,
    solve_external=False,
    solve_with_API=False,
    num_of_processors=None,
    timelimit=None,
):
    """
    Return a :py:class:`MznProgressLog` for the search, raising an error if the search cannot be logged.

    The log file is ``<cipher_id>__cp_<search_name>__<solver_name>solver.log``: its name depends neither on the
    fixed values nor on the options of the solver, so searches run at the same time in the same directory that differ
    only in those write to the same files. The line describing the search is written at once (see
    :py:func:`~claasp.cipher_modules.models.utils.save_trail_search_header`).

    INPUT:

    - ``model`` -- **MznModel object**; the model of the search
    - ``search_name`` -- **string**; the name of the search, used in the name of the log file
    - ``model_type`` -- **string**; the type of the trails, e.g. ``xor_differential``
    - ``solver_name`` -- **string**; the name of the MiniZinc solver
    - ``fixed_values`` -- **list**; the fixed values of the search (see ``set_fixed_variables``)
    - ``start_time`` -- **float**; the time (as returned by ``time.time()``) at which the search started
    - ``solve_external`` -- **boolean** (default: `False`); whether the model is solved with the ``minizinc``
      executable rather than with the MiniZinc Python interface
    - ``solve_with_API`` -- **boolean** (default: `False`); whether the model is solved with
      :py:meth:`~claasp.cipher_modules.models.cp.mzn_model.MznModel.solve_for_ARX`, which cannot be logged
    - ``num_of_processors`` -- **integer** (default: `None`); the number of processes of the solver
    - ``timelimit`` -- **integer** (default: `None`); the time limit of the search, as passed to the search (see
      :py:func:`time_limit_in_seconds`)

    EXAMPLES::

        sage: import time
        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model import MznXorDifferentialModel
        sage: from claasp.cipher_modules.models.cp.minizinc_utils.mzn_progress_log import create_progress_log
        sage: cp = MznXorDifferentialModel(SpeckBlockCipher(number_of_rounds=2))
        sage: create_progress_log(cp, 'find_lowest_weight_xor_differential_trail', 'xor_differential', 'globalizer',
        ....:                     [], time.time())
        Traceback (most recent call last):
        ...
        ValueError: Live logging of the search is not available for the globalizer solver; ...
    """
    if solve_with_API:
        raise ValueError("Live logging of the search is not available with solve_with_API=True; use log=False.")
    if solve_external:
        external_solver_names = [solver["solver_name"] for solver in CP_SOLVERS_EXTERNAL]
        if solver_name not in external_solver_names:
            raise ValueError(
                f"Live logging of the search is not available for the {solver_name} solver with "
                f"solve_external=True; use log=False or one of the solvers {', '.join(external_solver_names)}."
            )
    if solver_name not in LOGGED_SOLVERS:
        raise ValueError(
            f"Live logging of the search is not available for the {solver_name} solver; use log=False or one of "
            f"the solvers {', '.join(LOGGED_SOLVERS)}."
        )
    file_name = f"{model.cipher_id}__cp_{search_name}__{solver_name}solver.log"
    options = None if num_of_processors is None else ["-p", str(num_of_processors)]
    timeout_in_seconds = time_limit_in_seconds(timelimit, solve_external, num_of_processors)
    save_trail_search_header(
        file_name,
        model.cipher_id,
        model_type,
        "minimization",
        solver_name,
        options,
        fixed_values,
        timeout_in_seconds=timeout_in_seconds,
    )
    return MznProgressLog(file_name, model, model_type, solver_name, timeout_in_seconds, start_time)


def time_limit_in_seconds(timelimit, solve_external, num_of_processors):
    """
    Return the time limit, in seconds, that MiniZinc applies when a CP search is given ``timelimit``, or `None` if
    it applies none.

    The ``timelimit`` of the CP searches is passed to MiniZinc in milliseconds with ``solve_external=True``, in
    seconds otherwise, and only if ``num_of_processors`` is given, being ignored without it.

    INPUT:

    - ``timelimit`` -- **integer**; the time limit passed to the search, or `None`
    - ``solve_external`` -- **boolean**; whether the model is solved with the ``minizinc`` executable
    - ``num_of_processors`` -- **integer**; the number of processes passed to the search, or `None`

    EXAMPLES::

        sage: from claasp.cipher_modules.models.cp.minizinc_utils.mzn_progress_log import time_limit_in_seconds
        sage: time_limit_in_seconds(60000, True, None), time_limit_in_seconds(60, False, 4)
        (60, 60)
        sage: time_limit_in_seconds(1500, True, None), time_limit_in_seconds(60, False, None)
        (1.5, None)
    """
    if timelimit is None:
        return None
    if solve_external:
        seconds = float(timelimit) / 1000
        return int(seconds) if seconds.is_integer() else seconds
    if num_of_processors is not None:
        return int(timelimit)
    return None


class MznProgressLog:
    """
    Append to a log file the trails found by a MiniZinc solver, and the lower bounds it proves, while it runs.

    The log has the format of the logs of the SAT, SMT and MILP searches. Each line starts with the wall-clock time and the
    time elapsed since the beginning of the search (model building included). The lines are:

    - the description of the search, written by :py:func:`create_progress_log` (see
      :py:func:`~claasp.cipher_modules.models.utils.save_trail_search_header`), e.g.
      ``speck_p32_k64_o32_r5 xor_differential search by minimization s chuffed o none f key[0:64]=0``.
    - ``TRAIL wg <weight> t <time> pt <input> [k <key>] ct <output>`` each time the solver finds a trail lighter than
      the previous ones (see :py:func:`~claasp.cipher_modules.models.utils.save_trail_found_by_minimization`): ``t``
      is the time since the previous trail (since the start of the solver, for the first one). The whole trail is
      also written, as JSON, to the file named by :py:func:`~claasp.cipher_modules.models.utils.best_trail_file_name`,
      which therefore always holds the best trail found so far.
    - ``weight >= <lower bound> | weight <= <upper bound> | gap <gap>``, the bounds line of the MILP logs (see
      :py:class:`~claasp.cipher_modules.models.milp.utils.milp_progress_log.MilpProgressLog`) without the exploration
      of the search tree, which the CP solvers do not report: the upper bound is the weight of the best trail found
      (``inf`` before the first one) and ``gap`` is ``(upper bound - lower bound) / upper bound`` (``n/a`` before the
      first trail). The lower bound is the one proved by the solver, for the solvers that report it (the
      ``objectiveBound`` statistic), rounded down to an integer objective (with a tolerance of ``1e-6``) as in the
      MILP logs. The line is written each time the lower bound improves and, once a lower bound above 0 is known,
      each time a lighter trail is found; it is never written for the solvers that report no lower bound.
    - at the end of the search, the conclusion (see :py:meth:`write_final`): ``OPTIMAL wg <weight> (search complete)``
      if the solver proved that no lighter trail exists, ``STOPPED wg <weight> (cutoff[, lower bound <weight>])``
      if the time limit stopped the search, ``UNSAT (no trail)`` or ``STOPPED (cutoff, no trail found)``.
    - if the search is interrupted by SIGINT or SIGTERM, or fails by an exception, while the log is active as a
      context manager, ``INTERRUPTED wc none t <time> by <signal> [best wg <weight> ...]`` or ``FAILED ...`` (see
      :py:class:`~claasp.cipher_modules.models.utils.TrailSearchInterruptionLog`).

    Only the searches with the solvers of :py:data:`LOGGED_SOLVERS` are logged (with ``solve_external=True``, only
    those that ``solve_external=True`` can run); :py:func:`create_progress_log` raises an error for any other solver.
    What is logged depends on the solver:

    ===========  =============  ================================================================
    Solver       Trails logged  Lower bounds logged
    ===========  =============  ================================================================
    ``chuffed``  yes            no
    ``cp-sat``   yes            yes, with several processes (``num_of_processors``), else always 0
    ``coin-bc``  yes            yes (the bound of the linear relaxation)
    ``scip``     yes            yes (the bound of the linear relaxation)
    ``highs``    yes            yes (the bound of the linear relaxation)
    ``choco``    yes            no
    ``gecode``   yes            no
    ===========  =============  ================================================================

    The trails are read through ``Instance.solutions`` of the MiniZinc Python interface, which runs the solver
    exactly as ``Instance.solve`` does, or, with ``solve_external=True``, from the output of the ``minizinc``
    executable, run with ``-i`` (only the last solution is then parsed for the result, as without ``-i``). Either
    way the search returns the same result as without the log.

    INPUT:

    - ``file_name`` -- **string**; the path of the log file; the content is appended
    - ``model`` -- **MznModel object**; the model of the search
    - ``model_type`` -- **string**; the type of the trails, e.g. ``xor_differential``
    - ``solver_name`` -- **string**; the name of the MiniZinc solver
    - ``timeout_in_seconds`` -- **number**; the time limit of the solver, or `None`
    - ``start_time`` -- **float**; the time (as returned by ``time.time()``) at which the search started

    EXAMPLES::

        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model import MznXorDifferentialModel
        sage: speck = SpeckBlockCipher(number_of_rounds=5)
        sage: cp = MznXorDifferentialModel(speck)
        sage: trail = cp.find_lowest_weight_xor_differential_trail(
        ....:     solver_name='cp-sat', num_of_processors=4, log=True) # doctest: +SKIP
        sage: log_file_name = f'{speck.id}__cp_find_lowest_weight_xor_differential_trail__cp-satsolver.log'
        sage: print(open(log_file_name).read()) # doctest: +SKIP
        2026-12-28 14:56:10 | 0:00:00 | speck_p32_k64_o32_r5 xor_differential search by minimization s cp-sat o -p 4 f default
        2026-12-28 14:56:11 | 0:00:00 | TRAIL wg 13.00 t 0:00:00.26 pt 0x00400000 ct 0x802ad4a8
        2026-12-28 14:56:11 | 0:00:01 | weight >= 1.00 | weight <= 13.00 | gap 92.3%
        2026-12-28 14:56:11 | 0:00:01 | TRAIL wg 12.00 t 0:00:00.24 pt 0x00102000 ct 0x95209582
        2026-12-28 14:56:11 | 0:00:01 | weight >= 1.00 | weight <= 12.00 | gap 91.7%
        2026-12-28 14:56:11 | 0:00:01 | TRAIL wg 9.00 t 0:00:00.00 pt 0x28000010 ct 0x850a9520
        2026-12-28 14:56:11 | 0:00:01 | weight >= 1.00 | weight <= 9.00 | gap 88.9%
        2026-12-28 14:56:12 | 0:00:01 | weight >= 9.00 | weight <= 9.00 | gap 0.0%
        2026-12-28 14:56:12 | 0:00:01 | OPTIMAL wg 9.00 (search complete) pt 0x28000010 ct 0x850a9520
    """

    def __init__(self, file_name, model, model_type, solver_name, timeout_in_seconds, start_time):
        self.file_name = file_name
        self._model = model
        self._model_type = model_type
        self._solver_name = solver_name
        self._timeout_in_seconds = timeout_in_seconds
        self._start_time = start_time
        self._solver_start_time = start_time
        self._last_trail_time = start_time
        self._best_weight = None
        self._lower_bound = 0
        self._pending_lines = []
        self._failed = False
        self._interruption_log = TrailSearchInterruptionLog(file_name, start_time)

    def __enter__(self):
        """Log the interruption of the search by SIGINT or SIGTERM, or its failure, while active."""
        self._interruption_log.__enter__()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return self._interruption_log.__exit__(exc_type, exc_value, traceback)

    def start_solver_run(self):
        """Record that the solver starts, after the model has been built."""
        self._solver_start_time = time.time()
        self._last_trail_time = self._solver_start_time
        self._interruption_log.start_step(None)

    def process_line(self, line):
        """
        Process a line of the output of the ``minizinc`` executable, run with ``-i``, writing to the log what is new.

        INPUT:

        - ``line`` -- **string**; a line of the output of MiniZinc
        """
        self._run_safely(self._process_line, line)

    def process_result(self, result):
        """
        Process a result yielded by ``Instance.solutions`` of the MiniZinc Python interface, writing to the log what
        is new.

        INPUT:

        - ``result`` -- **Result object**; an intermediate result of MiniZinc
        """
        self._run_safely(self._process_result, result)

    def write_final(self, solution):
        """
        Write the conclusion of the search to the log.

        The trail of ``solution`` is first written as a new trail if it is lighter than the trails already written.

        INPUT:

        - ``solution`` -- **dictionary**; the solution returned by the search
        """
        self._run_safely(self._write_final, solution)

    def _run_safely(self, logging_function, argument):
        # the logging must never stop the search nor change its result: if it fails (e.g. because the disk is full or
        # the output of the solver has an unexpected format), the logging is stopped instead
        if self._failed:
            return
        try:
            logging_function(argument)
        except Exception as error:
            self._failed = True
            print(f"Live logging of the search stopped because of an error: {error!r}")

    def _process_line(self, line):
        line = line.rstrip("\n")
        stripped_line = line.strip()
        if stripped_line.startswith(f"{STATISTIC_PREFIX}{OBJECTIVE_BOUND_STATISTIC}="):
            self._update_lower_bound(float(stripped_line.split("=", 1)[1]))
        elif stripped_line == SOLUTION_SEPARATOR:
            output_lines = self._pending_lines + [stripped_line]
            self._pending_lines = []
            self._write_trail(self._solution_from_output_lines(output_lines))
        elif stripped_line.startswith("====="):
            self._pending_lines = []
        elif not stripped_line.startswith("%"):
            self._pending_lines.append(line)

    def _process_result(self, result):
        objective_bound = result.statistics.get(OBJECTIVE_BOUND_STATISTIC)
        if objective_bound is not None:
            self._update_lower_bound(float(objective_bound))
        if result.solution is not None:
            single_result = Result(Status.SATISFIED, result.solution, {**result.statistics, "nSolutions": 1})
            self._write_trail(
                self._model._parse_solver_output(
                    single_result, self._model_type, solve_external=False, solver_name=self._solver_name
                )
            )

    def _solution_from_output_lines(self, output_lines):
        # the lines of a single solution, parsed as MznModel.solve parses the output of the minizinc executable
        _, memory, components_values, total_weight = self._model._parse_solver_output(
            output_lines, self._model_type, solve_external=True, solver_name=self._solver_name
        )
        if not components_values:
            return None
        solutions = []
        self._model.add_solutions_from_components_values(
            components_values,
            memory,
            self._model_type,
            solutions,
            time.time() - self._solver_start_time,
            self._solver_name,
            output_lines,
            total_weight,
            True,
        )
        return solutions[0]

    def _write_trail(self, solution):
        if solution is None or solution["status"] != SATISFIABLE:
            return
        weight = float(solution["total_weight"])
        if self._best_weight is not None and weight >= self._best_weight:
            return
        now = time.time()
        save_trail_found_by_minimization(self.file_name, solution, now - self._last_trail_time, now - self._start_time)
        self._best_weight = weight
        self._last_trail_time = now
        self._interruption_log.set_result(trail_search_result_from_above(solution))
        if self._lower_bound > 0:
            self._write_bounds()

    def _update_lower_bound(self, objective_bound):
        # the bound is rounded down, so that a bound reported slightly above the optimum because of the numerical
        # tolerances of the solver (e.g. by MIP solvers) is not rounded up above the optimum
        if not math.isfinite(objective_bound):
            return
        lower_bound = math.floor(objective_bound + 1e-6)
        if lower_bound <= self._lower_bound:
            return
        self._lower_bound = lower_bound
        self._write_bounds()

    def _write_bounds(self):
        lower_bound = self._lower_bound / OBJECTIVE_UNITS_PER_WEIGHT_UNIT
        if self._best_weight is None:
            upper_bound, gap = "inf", "n/a"
        else:
            upper_bound = _format_weight(self._best_weight)
            gap = 0 if self._best_weight == 0 else max(0, self._best_weight - lower_bound) / self._best_weight
            gap = f"{gap * 100:.1f}%"
        with open(self.file_name, "a") as log_file:
            log_file.write(
                f"{_log_line_prefix(time.time() - self._start_time)}weight >= {_format_weight(lower_bound)} | "
                f"weight <= {upper_bound} | gap {gap}\n"
            )

    def _stop_cause(self):
        cause = "cutoff" if self._timeout_in_seconds is not None else "search not complete"
        if self._lower_bound > 0:
            cause += f", lower bound {_format_weight(self._lower_bound / OBJECTIVE_UNITS_PER_WEIGHT_UNIT)}"
        return cause

    def _write_final(self, solution):
        if solution["status"] == SATISFIABLE:
            self._write_trail(solution)
            if float(solution["total_weight"]) == 0:
                outcome, reason = "OPTIMAL", "weight 0"
            elif solution.get("solver_status") == OPTIMAL_SOLUTION:
                outcome, reason = "OPTIMAL", "search complete"
            else:
                outcome, reason = "STOPPED", self._stop_cause()
        elif solution["status"] == UNSATISFIABLE:
            outcome, reason = "UNSAT", "no trail"
        else:
            outcome, reason = "STOPPED", f"{self._stop_cause()}, no trail found"
        _save_trail_search_conclusion(self.file_name, outcome, reason, solution, time.time() - self._start_time)
