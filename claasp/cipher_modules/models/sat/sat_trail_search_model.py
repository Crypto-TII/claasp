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
SAT model with the lowest-weight trail searches.

:py:class:`SatTrailSearchModel` is the parent of the SAT models searching trails of lowest weight (XOR differential,
XOR linear and differential-linear): it contains the searches shared by these models, which the other SAT models
(e.g. :py:class:`~claasp.cipher_modules.models.sat.sat_models.sat_cipher_model.SatCipherModel`) do not need:

* the search from below, trying the weights in increasing order
  (:py:meth:`~SatTrailSearchModel._search_trail_up_from_weight`)
* the search from above, lowering the weight bound from a first trail ([BBDG+2026]_, Section 3.3), also with the
  time-based cutoff heuristic of [BBDG+2026]_, Section 3.3.1
  (:py:meth:`~SatTrailSearchModel._search_trail_down_to_weight`)
* the search from below with Matsui's bounding conditions
  (:py:meth:`~SatTrailSearchModel._find_lowest_weight_trail_with_matsui_bounds`)

Each model builds its own constraints and calls these searches from its public methods, e.g.
:py:meth:`~claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model.SatXorDifferentialModel.find_lowest_weight_xor_differential_trail`.
"""

import time

from claasp.cipher_modules.models.sat.sat_model import SatModel
from claasp.cipher_modules.models.sat.utils.matsui_bounds import matsui_lower_bound, matsui_weight_constraints
from claasp.cipher_modules.models.utils import (
    TrailSearchInterruptionLog,
    is_satisfiable,
    save_trail_lower_bounds_and_time_estimates,
    save_trail_search_from_above_conclusion,
    save_trail_search_header,
    save_trail_upper_bounds_and_times,
    trail_search_result_from_above,
)
from claasp.cipher_modules.models.solver_errors import SolverError
from claasp.name_mappings import OPTIMAL_SOLUTION, SATISFIABLE, SATISFIED, UNKNOWN, UNSATISFIABLE


def _found_trail(solution, cut_off):
    """
    Return whether the step of a search from above with ``solution`` found a trail: a run cut off (``cut_off``)
    finds none; without cut-off, :py:func:`is_satisfiable` raises for any answer but SAT and UNSAT.
    """
    if cut_off and solution["status"] == UNKNOWN:
        return False
    return is_satisfiable(solution)


def _step_or_crash(search_weight_at_most, weight, best_solution, cut_off):
    """
    Return the solution of the step of a search from above looking for a trail of weight at most ``weight``.

    With a cut-off (``cut_off``), a solver failing (``SolverError``) does not lose the best trail found: the error is
    recorded in ``best_solution['solver_error']``, with the first line of its message, and the step gives UNKNOWN,
    with ``unknown_reason`` ``'crash'``, which stops the search. Without cut-off, the error goes on.
    """
    try:
        return search_weight_at_most(weight)
    except SolverError as error:
        if not cut_off:
            raise
        first_line = next(iter(str(error).splitlines()), "")
        best_solution["solver_error"] = f"{type(error).__name__}: {first_line}"
        return {"status": UNKNOWN, "unknown_reason": "crash", "total_weight": None}


def _search_down(search_weight_at_most, start_weight, end_weight, cut_off):
    """
    Run the steps of a search from above, from ``start_weight`` down to ``end_weight``, each looking for a trail
    lighter than the last one found: return the best solution, the last one and the last weight bound searched.
    """
    searched_weight = start_weight
    best_solution = solution = search_weight_at_most(searched_weight)
    while _found_trail(solution, cut_off) and solution["total_weight"] > end_weight and searched_weight != 0:
        searched_weight = max(int(solution["total_weight"]) - 1, 0)
        solution = _step_or_crash(search_weight_at_most, searched_weight, best_solution, cut_off)
        if _found_trail(solution, cut_off):
            best_solution = solution
    return best_solution, solution, searched_weight


class SatTrailSearchModel(SatModel):
    """
    SAT model searching trails of lowest weight.

    It is not meant to be used directly: the models searching trails (e.g.
    :py:class:`~claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model.SatXorDifferentialModel`)
    inherit from it.
    """

    def _component_propagation_variables(self, component):
        """
        Return the variables of the propagation constraints of ``component`` in the model.

        It must be overwritten by the models searching trails with Matsui's bounding conditions.
        """
        raise NotImplementedError("The propagation variables of the components are not defined for this model.")

    def _find_lowest_weight_trail_with_matsui_bounds(
        self,
        matsui_bounds,
        build_propagation_model,
        model_type,
        log_file_name,
        solver_name,
        options,
        start_weight,
        log,
        fixed_values=(),
    ):
        """
        Return the solution representing a trail with the lowest weight, using Matsui's bounding conditions.

        It is the common part of the searches with Matsui's bounding conditions of the models (see e.g.
        :py:meth:`~claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model.SatXorDifferentialModel.find_lowest_weight_xor_differential_trail_with_matsui_bounds`):
        ``build_propagation_model`` is a function without arguments building the model without weight constraints,
        which is built only once, since the propagation constraints do not depend on the weight. Then, the weights
        are tried in increasing order, starting from the lower bound given by ``matsui_bounds`` (or from
        ``start_weight`` if larger), each time replacing only the weight constraints.

        If ``log`` is ``True``, a line describing the search (with ``fixed_values``) is appended to ``log_file_name``
        before the first step, then one line per step and a final line with the conclusion (see
        :py:func:`~claasp.cipher_modules.models.utils.save_trail_lower_bounds_and_time_estimates`).
        If the search is interrupted by SIGINT or SIGTERM, or fails by an exception, the final line says so (see
        :py:class:`~claasp.cipher_modules.models.utils.TrailSearchInterruptionLog`).
        """
        number_of_rounds = self._cipher.number_of_rounds
        search_start_time = time.time()
        if log:
            save_trail_search_header(
                log_file_name,
                self.cipher_id,
                model_type,
                "below with Matsui bounds",
                solver_name,
                options,
                fixed_values,
                start_weight=start_weight or None,
            )
        searched_weights, search_times = [], []
        lower_bound = matsui_lower_bound(matsui_bounds, number_of_rounds)
        current_weight = max(start_weight, lower_bound)
        total_time = 0
        max_memory = 0
        with TrailSearchInterruptionLog(log_file_name, search_start_time, log) as interruption_log:
            if lower_bound > 0:
                interruption_log.set_result(f"lower bound {lower_bound}")
            start_building_time = time.time()
            build_propagation_model()
            hw_variables_by_round = self._hw_variables_by_round()
            propagation_variables = self._variables_list
            propagation_constraints = self._model_constraints
            propagation_building_time = time.time() - start_building_time
            while True:
                interruption_log.start_step(current_weight)
                start_building_time = time.time()
                variables, constraints = matsui_weight_constraints(hw_variables_by_round, current_weight, matsui_bounds)
                self._variables_list = propagation_variables + variables
                self._model_constraints = propagation_constraints + constraints
                end_building_time = time.time()
                solution = self.solve(model_type, solver_name=solver_name, options=options)
                end_solving_time = time.time()
                solution["building_time_seconds"] = propagation_building_time + end_building_time - start_building_time
                total_time += solution["solving_time_seconds"]
                max_memory = max((max_memory, solution["memory_megabytes"]))
                if log:
                    searched_weights.append(current_weight)
                    search_times.append(end_solving_time - end_building_time)
                    save_trail_lower_bounds_and_time_estimates(
                        log_file_name,
                        solution,
                        searched_weights,
                        search_times,
                        end_solving_time - search_start_time,
                        lower_bound,
                    )
                if is_satisfiable(solution):
                    break
                interruption_log.set_result(f"no trail <={current_weight}")
                current_weight += 1
        solution["solving_time_seconds"] = total_time
        solution["memory_megabytes"] = max_memory

        return solution

    def _search_trail_up_from_weight(
        self, build_model, model_type, start_weight, log_file_name, solver_name, options, log, fixed_values=()
    ):
        """
        Return the lowest weight trail found by a search from below, starting from ``start_weight``.

        It is the common part of the searches from below of the models (see e.g.
        :py:meth:`~claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model.SatXorDifferentialModel.find_lowest_weight_xor_differential_trail`):
        ``build_model`` is a function building the model for a given weight bound. The weights are tried in
        increasing order, starting from ``start_weight`` (`0` if `None`), until a trail is found.

        If ``log`` is ``True``, a line describing the search (with ``fixed_values``) is appended to ``log_file_name``
        before the first step, then one line per step and a final line with the conclusion (see
        :py:func:`~claasp.cipher_modules.models.utils.save_trail_lower_bounds_and_time_estimates`).
        If the search is interrupted by SIGINT or SIGTERM, or fails by an exception, the final line says so (see
        :py:class:`~claasp.cipher_modules.models.utils.TrailSearchInterruptionLog`).
        """
        searched_weights, search_times = [], []
        current_weight = 0 if start_weight is None else start_weight
        total_time = 0
        max_memory = 0
        search_start_time = time.time()
        if log:
            save_trail_search_header(
                log_file_name,
                self.cipher_id,
                model_type,
                "below",
                solver_name,
                options,
                fixed_values,
                start_weight=start_weight or None,
            )
        with TrailSearchInterruptionLog(log_file_name, search_start_time, log) as interruption_log:
            while True:
                interruption_log.start_step(current_weight)
                start_building_time = time.time()
                build_model(current_weight)
                end_building_time = time.time()
                solution = self.solve(model_type, solver_name=solver_name, options=options)
                end_solving_time = time.time()
                solution["building_time_seconds"] = end_building_time - start_building_time
                total_time += solution["solving_time_seconds"]
                max_memory = max(max_memory, solution["memory_megabytes"])
                if log:
                    searched_weights.append(current_weight)
                    search_times.append(end_solving_time - end_building_time)
                    save_trail_lower_bounds_and_time_estimates(
                        log_file_name, solution, searched_weights, search_times, end_solving_time - search_start_time
                    )
                if is_satisfiable(solution):
                    break
                interruption_log.set_result(f"no trail <={current_weight}")
                current_weight += 1
        solution["solving_time_seconds"] = total_time
        solution["memory_megabytes"] = max_memory

        return solution

    def _search_trail_down_to_weight(
        self,
        build_model,
        model_type,
        end_weight,
        start_weight,
        log_file_name,
        solver_name,
        options,
        log,
        fixed_values,
        timeout_per_run_in_seconds=None,
    ):
        """
        Return the lowest weight trail found by a search from above, stopping at ``end_weight``.

        It is the common part of the searches from above ([BBDG+2026]_, Section 3.3) of the models (see e.g.
        :py:meth:`~claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model.SatXorDifferentialModel.find_xor_differential_trail_down_to_weight`):
        ``build_model`` is a function building the model for a given weight bound (`-1` meaning no bound). First, a
        trail of weight at most ``start_weight`` is searched (any trail, if ``start_weight`` is `None`). Then, as long
        as the last trail found weighs more than ``end_weight``, a trail of weight at most the weight of the last trail
        minus 1 is searched. The search stops when the solver finds no trail, returning the last trail found, or when
        a trail of weight at most ``end_weight`` is found, returning it.

        If no trail of weight at most ``start_weight`` exists, the UNSATISFIABLE solution is returned.

        The weight bound must be an upper bound, as given by the sequential counter: the parallel counter fixes the
        weight exactly, so a step finding no trail of weight exactly ``w`` would not prove that no lighter trail
        exists. A model with the parallel counter raises ``ValueError``.

        If ``timeout_per_run_in_seconds`` is not `None`, each run of the solver is cut off after
        ``timeout_per_run_in_seconds`` seconds (the time starts again at each run, i.e. after each trail found), and
        the search stops at the first run cut off: this is the time-based cutoff heuristic of [BBDG+2026]_,
        Section 3.3.1. The returned solution then has a ``solver_status``:

        * ``OPTIMAL_SOLUTION`` if the trail is proved to have the lowest weight: the solver found no lighter trail, or
          the trail has weight `0`
        * ``SATISFIED`` if the trail is not proved to have the lowest weight: a run was cut off, or the search stopped
          at ``end_weight``
        * ``UNSATISFIABLE`` if no trail of weight at most ``start_weight`` exists (``status`` is UNSATISFIABLE)
        * ``UNKNOWN`` if the first run was cut off: ``status`` is UNKNOWN, with ``unknown_reason`` ``'timeout'``, and
          there is no trail

        With a cut-off, if the solver fails (``SolverError``, e.g. it crashed or was killed for lack of memory) after
        a trail was found, the search stops too, and returns the best trail found, with ``solver_status``
        ``SATISFIED`` and the error in ``solver_error`` (e.g. ``'SolverCrashedError: KISSAT_EXT printed no status
        line (killed by SIGKILL)'``): hours of search are not lost. A failure of the first run, or of any run without a
        cut-off, raises the error.

        If ``log`` is ``True``, a line describing the search (with ``fixed_values``) is appended to ``log_file_name``
        before the first step, then one line per step (see
        :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`, which also saves the best
        trail found so far in its own file, see :py:func:`~claasp.cipher_modules.models.utils.best_trail_file_name`)
        and a final line with the conclusion (see
        :py:func:`~claasp.cipher_modules.models.utils.save_trail_search_from_above_conclusion`).
        If the search is interrupted by SIGINT or SIGTERM, or fails by an exception, the final line says so (see
        :py:class:`~claasp.cipher_modules.models.utils.TrailSearchInterruptionLog`).
        """
        if end_weight < 0:
            raise ValueError("end_weight must be non-negative")
        if start_weight is not None and start_weight < end_weight:
            raise ValueError("start_weight must be greater than or equal to end_weight")
        if self._counter == self._parallel_counter:
            raise ValueError("No search from above allowed using parallel counter: it fixes the weight exactly.")
        cut_off = timeout_per_run_in_seconds is not None
        solve_arguments = {"allow_unknown": True, "timeout_in_seconds": timeout_per_run_in_seconds} if cut_off else {}

        total_time = 0
        max_memory = 0
        search_start_time = time.time()
        if log:
            save_trail_search_header(
                log_file_name,
                self.cipher_id,
                model_type,
                "above",
                solver_name,
                options,
                fixed_values,
                start_weight=start_weight,
                end_weight=end_weight,
                timeout_in_seconds=timeout_per_run_in_seconds,
            )

        def search_weight_at_most(weight):
            nonlocal total_time, max_memory
            interruption_log.start_step(weight)
            start_building_time = time.time()
            build_model(-1 if weight is None else weight)
            end_building_time = time.time()
            solution = self.solve(model_type, solver_name=solver_name, options=options, **solve_arguments)
            end_solving_time = time.time()
            solution["building_time_seconds"] = end_building_time - start_building_time
            total_time += solution["solving_time_seconds"]
            max_memory = max(max_memory, solution["memory_megabytes"])
            if log:
                save_trail_upper_bounds_and_times(
                    log_file_name,
                    solution,
                    weight,
                    end_solving_time - end_building_time,
                    end_solving_time - search_start_time,
                )
            if _found_trail(solution, cut_off):
                interruption_log.set_result(trail_search_result_from_above(solution))
            return solution

        with TrailSearchInterruptionLog(log_file_name, search_start_time, log) as interruption_log:
            best_solution, solution, searched_weight = _search_down(
                search_weight_at_most, start_weight, end_weight, cut_off
            )
        if log:
            save_trail_search_from_above_conclusion(
                log_file_name,
                best_solution,
                solution,
                searched_weight,
                start_weight,
                end_weight,
                time.time() - search_start_time,
            )
        best_solution["solving_time_seconds"] = total_time
        best_solution["memory_megabytes"] = max_memory
        if cut_off:
            best_solution["solver_status"] = self._solver_status_from_above(best_solution, solution)

        return best_solution

    @staticmethod
    def _solver_status_from_above(best_solution, last_solution):
        """
        Return the ``solver_status`` of the result of a search from above (see
        :py:meth:`~SatTrailSearchModel._search_trail_down_to_weight`): whether its trail is proved to have the lowest
        weight.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_trail_search_model import SatTrailSearchModel
            sage: trail = {'status': 'SATISFIABLE', 'total_weight': 9.0}
            sage: SatTrailSearchModel._solver_status_from_above(trail, {'status': 'UNSATISFIABLE'})
            'OPTIMAL_SOLUTION'
            sage: SatTrailSearchModel._solver_status_from_above(trail, {'status': 'UNKNOWN'})
            'SATISFIED'
            sage: SatTrailSearchModel._solver_status_from_above(trail, trail)  # stopped at end_weight
            'SATISFIED'
        """
        if best_solution["status"] != SATISFIABLE:
            return best_solution["status"]  # UNSATISFIABLE or UNKNOWN: no trail
        if best_solution["total_weight"] == 0 or last_solution["status"] == UNSATISFIABLE:
            return OPTIMAL_SOLUTION
        return SATISFIED

    def _hw_variables_by_round(self):
        """
        Return the weight variables (those starting with ``hw_``) of the current model, grouped by round.

        The round of a weight variable is the round of the component producing it: the propagation constraints of
        each component are computed again to get its variables, so that the building methods are not modified.
        """
        hw_variables_by_round = []
        found = set()
        for round_number in range(self._cipher.number_of_rounds):
            round_hw_variables = []
            for component in self._cipher.rounds.round_at(round_number).components:
                for variable in self._component_propagation_variables(component):
                    if variable.startswith("hw_") and variable not in found:
                        round_hw_variables.append(variable)
                        found.add(variable)
            hw_variables_by_round.append(round_hw_variables)
        model_hw_variables = {variable for variable in self._variables_list if variable.startswith("hw_")}
        if found != model_hw_variables:
            raise ValueError("The weight variables of the model do not match the ones of its components.")

        return hw_variables_by_round
