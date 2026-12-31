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

import datetime
import json
import math
import numbers
import os
import re
import signal
import threading
import time
from concurrent.futures import ProcessPoolExecutor
from copy import deepcopy

import numpy as np

from claasp.cipher_modules.models.solver_errors import SolverInconclusiveError
from claasp.name_mappings import (
    CIPHER_OUTPUT,
    CONSTANT,
    INPUT_KEY,
    INPUT_MESSAGE,
    INPUT_PLAINTEXT,
    INPUT_STATE,
    INTERMEDIATE_OUTPUT,
    LINEAR_LAYER,
    MIX_COLUMN,
    PERMUTATION_COMPONENT,
    SATISFIABLE,
    SBOX,
    UNSATISFIABLE,
    WORD_OPERATION,
)

STATE_SIZE_MULTIPLE_OF_8_ERROR = "State size must be a multiple of 8."
KEY_SIZE_MULTIPLE_OF_8_ERROR = "Key size must be a multiple of 8."


def hex_to_bitlist(hex_str):
    if not hex_str.startswith(("0x", "0X")):
        raise ValueError("Hex string must start with 0x")
    val_int = int(hex_str, 16)
    bit_len = (len(hex_str) - 2) * 4
    return integer_to_bit_list(val_int, bit_len, "big")

def add_arcs(arcs, component, curr_input_bit_ids, input_bit_size, intermediate_output_arcs, previous_output_bit_ids):
    for i in range(input_bit_size):
        if component.type == INTERMEDIATE_OUTPUT:
            arcs_to_add = arcs[previous_output_bit_ids[i]] if previous_output_bit_ids[i] in arcs else []
            intermediate_output_arcs[component.id][curr_input_bit_ids[i]] = [previous_output_bit_ids[i]] + arcs_to_add
        else:
            if previous_output_bit_ids[i] not in arcs:
                arcs[previous_output_bit_ids[i]] = []
            arcs[previous_output_bit_ids[i]].append(curr_input_bit_ids[i])


def check_if_implemented_component(component):
    component_types = (CONSTANT, INTERMEDIATE_OUTPUT, CIPHER_OUTPUT, LINEAR_LAYER, PERMUTATION_COMPONENT, SBOX, MIX_COLUMN, WORD_OPERATION)
    operation = component.description[0]
    operation_types = ("AND", "OR", "MODADD", "MODSUB", "NOT", "ROTATE", "SHIFT", "XOR")
    if component.type not in component_types or (component.type == WORD_OPERATION and operation not in operation_types):
        print(f"{component.id} not yet implemented")
        return False
    return True


def is_satisfiable(solution):
    """
    Return whether ``solution``, the result of a solver, says that the model is satisfiable; raise
    ``SolverInconclusiveError`` if it says neither.

    The exact searches (e.g. for the lowest weight, or for all the trails) decide on the status of the solution, not on
    its weight: a solution without weight is not a proof that there is no solution. Read as UNSATISFIABLE, a status
    other than SATISFIABLE or UNSATISFIABLE (e.g. the solver stopped before deciding) would make a search from below go
    on to the next weight and return a trail that is not the lowest, or a search for all the trails stop early.

    INPUT:

    - ``solution`` -- **dict**; the result of a solver, whose ``"status"`` is ``SATISFIABLE`` or ``UNSATISFIABLE``

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import is_satisfiable
        sage: is_satisfiable({'status': 'SATISFIABLE', 'total_weight': 0.0})
        True
        sage: is_satisfiable({'status': 'UNSATISFIABLE', 'total_weight': None})
        False
        sage: is_satisfiable({'solver_name': 'KISSAT_EXT', 'status': 'UNKNOWN', 'total_weight': None,
        ....:                 'unknown_reason': 'solver'})
        Traceback (most recent call last):
        ...
        SolverInconclusiveError: KISSAT_EXT answered 'UNKNOWN', neither SATISFIABLE nor UNSATISFIABLE ...
    """
    if solution["status"] == SATISFIABLE:
        return True
    if solution["status"] == UNSATISFIABLE:
        return False
    solver_name = solution.get("solver_name", "The solver")
    reason = f" (unknown_reason: {solution['unknown_reason']})" if "unknown_reason" in solution else ""
    raise SolverInconclusiveError(
        f"{solver_name} answered {solution['status']!r}, neither SATISFIABLE nor UNSATISFIABLE{reason}."
    )


def convert_solver_solution_to_dictionary(
    cipher, model_type, solver_name, solve_time, memory, components_values, total_weight
):
    """
    Return a dictionary that represents the solution obtained from the solver.

    INPUT:

    - ``cipher_id`` -- **string**; the cipher id
    - ``model_type`` -- **string**; the type of the model that has been solved
    - ``solver_name`` -- **string**; the solver used to get the solution
    - ``solve_time`` -- **float**; the time (in seconds) consumed by the solver finding the solution
    - ``memory`` -- **float**; the memory (in MB) consumed by the solver finding the solution
    - ``components_values`` -- **dictionary**; each key of the dictionary is the component id, each value is a
      dictionary whose keys are ``value`` and ``weight``
    - ``total_weight`` -- **integer**; representing the total weight

    .. SEEALSO::

        :py:meth:`~cipher_modules.models.utils.set_component_value_weight_sign`

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import convert_solver_solution_to_dictionary
        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: speck = SpeckBlockCipher(number_of_rounds=4)
        sage: convert_solver_solution_to_dictionary(speck.id, 'xor_differential', 'z3', 0.239, 175.5, [], 0)
        {'cipher': 'speck_p32_k64_o32_r4',
         'components_values': [],
         'memory_megabytes': 175.500000000000,
         'model_type': 'xor_differential',
         'solver_name': 'z3',
         'solving_time_seconds': 0.239000000000000,
         'total_weight': 0}
    """
    return {
        "cipher": cipher,
        "model_type": model_type,
        "solver_name": solver_name,
        "solving_time_seconds": solve_time,
        "memory_megabytes": memory,
        "components_values": components_values,
        "total_weight": total_weight,
    }


def get_previous_output_bit_ids(input_bit_positions, input_id_links, format_func):
    previous_output_bit_ids = []
    for id_link, bit_positions in zip(input_id_links, input_bit_positions):
        previous_output_bit_ids.extend([format_func((id_link, f"{position}", "o")) for position in bit_positions])

    return previous_output_bit_ids


def integer_to_bit_list(int_value, list_length, endianness="little"):
    """
    Return a list that contains the binary value for each bit position.

    INPUT:

    - ``int_value`` -- **integer**; the value to convert in binary
    - ``list_length`` -- **integer**; the value representing the desired length of the output list
    - ``endianness`` -- **string** (default: `little`); the endianess of the list

      * ``endianess='big'``, the bit list will be returned with the MSB indexed by 0
      * ``endianess='little'``, the bit list will be returned with the LSB indexed by 0

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import integer_to_bit_list
        sage: integer_to_bit_list(5, 5, 'big')
        [0, 0, 1, 0, 1]
    """
    binary_value = [int_value >> i & 1 for i in range(list_length)]
    if endianness == "big":
        return binary_value[::-1]

    return binary_value


def print_components_values(solution):
    """
    Print the dict of component values in standard format.

    .. SEEALSO::

        :py:meth:`~cipher_modules.models.utils.set_component_value_weight_sign`

    INPUT:

    - ``solution`` -- **dictionary**; the solution as given by :py:meth:`~cipher_modules.models.utils.convert_solver_solution_to_dictionary`

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import print_components_values
        sage: print_components_values({
        ....:     'components_values': {
        ....:         'plaintext': {
        ....:             'value': '0x1234',
        ....:             'weight': 0
        ....:         },
        ....:         'key': {
        ....:             'value': '0xabcd',
        ....:             'weight': 7
        ....:         }
        ....:     }
        ....: })
        ┌───────────────────────────┬──────────────────────────────────────────┬────────┐
        │ COMPONENT ID              │ VALUE                                    │ WEIGHT │
        ├───────────────────────────┼──────────────────────────────────────────┼────────┤
        │ plaintext                 │ 0x1234                                   │ -      │
        ├───────────────────────────┼──────────────────────────────────────────┼────────┤
        │ key                       │ 0xabcd                                   │ 7      │
        └───────────────────────────┴──────────────────────────────────────────┴────────┘
    """

    def line_formatter(component_id):
        value = solution["components_values"][component_id]["value"]
        weight = str(solution["components_values"][component_id]["weight"])
        weight_cell = f"{'-': <6}"
        if weight != "0":
            weight_cell = f"{weight: <{7 - len(weight)}}"
        line = f"│ {component_id: <25} │ {value: <40} │ {weight_cell} │"
        return line

    horizontal_separator = f"├{'─' * 27}┼{'─' * 42}┼{'─' * 8}┤"
    # ------- header
    print(f"┌{'─' * 27}┬{'─' * 42}┬{'─' * 8}┐")
    print(f"│ {'COMPONENT ID': <26}│ {'VALUE': <41}│ {'WEIGHT'} │")
    print(horizontal_separator)
    # ------- body
    component_ids = list(solution["components_values"].keys())
    for component_id in component_ids[:-1]:
        print(line_formatter(component_id))
        print(horizontal_separator)
    last_component_id = component_ids[-1]
    print(line_formatter(last_component_id))
    print(f"└{'─' * 27}┴{'─' * 42}┴{'─' * 8}┘")


def set_component_value_weight_sign(value, weight=0, sign=1):
    """
    Return a dictionary that represents the solution for one component of the cipher.

    INPUT:

    - ``value`` -- **string**; hexadecimal representation (e.g. ``'0x1234'``) that represents the output of the
      component
    - ``weight`` -- **integer** (default: `0`); the weight of the component (remark: if different from 0, the current
      component is non-linear operation)
    - ``sign`` -- **integer** (default: `1`); the sign of the weight of the component (either 1 or -1)

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import set_component_value_weight_sign
        sage: set_component_value_weight_sign('0x0000', 0, 1)
        {'sign': 1, 'value': '0x0000', 'weight': 0}
    """
    return {"value": value, "weight": weight, "sign": sign}


def set_component_solution(value, weight=None, sign=None):
    """
    Return a dictionary that represents the solution for one component of the cipher.

    INPUT:

    - ``value`` -- **string**; hexadecimal representation (e.g. ``'abcd1234'``) that represents the output of the
      component
    - ``weight`` -- **integer** (default: `None`); the weight of the component
    - ``sign`` -- **integer** (default: `None`); the sign of the weight of the component (either 1 or -1)

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import set_component_solution
        sage: set_component_solution('abcd1234', 0, 1)
        {'sign': 1, 'value': 'abcd1234', 'weight': 0}
    """
    component_solution = {"value": value}
    if weight is not None:
        component_solution["weight"] = weight
    if sign is not None:
        component_solution["sign"] = sign
    return component_solution


def set_fixed_variables(component_id, constraint_type, bit_positions, bit_values):
    """
    Return a dictionary.

    The dictionary has the information needed to fix the output of a component to a specific value or some bits of the
    output to specific values.

    INPUT:

    - ``component_id`` -- **string**; the id of the component
    - ``constraint_type`` -- **string**; the type of the constraint

      * ``'equal'``, the constraints will fix ``bit_values`` for the component specified by ``component_id``
      * ``'not_equal'``, the constraints will avoid at least one of the ``bit_values`` for the component specified by
        ``component_id``
    - ``bit_positions`` -- **list of int**; the positions of the bits to be fixed
    - ``bit_values`` -- **list of int**; the values of each bit. If ``len(bit_values) < len(bit_positions)`` the
      bit_values list will be padded with '0' values, otherwise bit_values will be truncated to match the
      ``bit_positions`` list length

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list
        sage: set_fixed_variables('key', 'equal', list(range(4)), integer_to_bit_list(5, 4, 'little'))
        {'bit_positions': [0, 1, 2, 3],
         'bit_values': [1, 0, 1, 0],
         'component_id': 'key',
         'constraint_type': 'equal'}
    """
    return {
        "component_id": component_id,
        "constraint_type": constraint_type,
        "bit_positions": bit_positions,
        "bit_values": bit_values,
    }

def join_and_sanitize_strings(l):
    """
    Join a list of strings using ``_`` and sanitize the resulting string so that it only
    contains alphanumeric characters, ``.``, ``_`` or ``-``. The returned string is
    prefixed with ``_``.

    INPUT:

    - ``l`` -- **list** (or ``None``); list of strings to be joined and sanitized. If ``None``,
      an empty string is returned.

    OUTPUT:

    - **string**; a sanitized string obtained by joining the elements of ``l`` with ``_``,
      removing all characters except ``[a-zA-Z0-9._-]``, and prefixing the result with ``_``.
      If ``l`` is ``None``, the function returns ``""``.

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import join_and_sanitize_strings
        sage: join_and_sanitize_strings(['sat', 'xor-linear'])
        '_sat_xor-linear'

        sage: join_and_sanitize_strings(['model°', 'round#1'])
        '_model_round1'

        sage: join_and_sanitize_strings(None)
        ''
    """
    if l is None:
        return ""
    joined = "_".join(l)
    return "_" + re.sub(r"[^a-zA-Z0-9._-]", "", joined)


def _validate_exponential_predict_inputs(x, y, ci, window, prediction_quantile: float, recency_weight_strength):
    """Raise ``ValueError`` if the inputs of :py:func:`exponential_predict` are not valid."""
    if x.ndim != 1 or y.ndim != 1:
        raise ValueError("x_obs and y_obs must be 1-D arrays.")
    if len(x) != len(y):
        raise ValueError("x_obs and y_obs must have the same length.")
    if len(x) < 2:
        raise ValueError("At least 2 observations are required.")
    if not 1 <= ci <= 99:
        raise ValueError("ci must be between 1 and 99.")
    if np.any(y <= 0):
        raise ValueError("All y_obs values must be strictly positive.")
    if not 0.0 < prediction_quantile < 1.0:
        raise ValueError("prediction_quantile must be between 0 and 1.")
    if recency_weight_strength < 0:
        raise ValueError("recency_weight_strength must be >= 0.")
    if window is not None and window < 2:
        raise ValueError("window must be >= 2.")


def exponential_predict(
    x_obs,
    y_obs,
    x_new,
    ci=95,
    n_bootstrap=400,
    window=10,
    seed=None,
    prediction_quantile=0.6,
    recency_weight_strength=1.5,
):
    """
    Return predictions of ``y`` at ``x_new`` by fitting ``y = a * exp(b * x)`` to the observations.

    The fit is a weighted least-squares regression in log-space (``log(y) = b * x + log(a)``) in which the most
    recent observations get the largest weights, so that the fit follows accelerating growth such as the solving
    time of SAT/SMT searches for increasing weights. The uncertainty of the prediction is estimated by bootstrap
    resampling of the residuals.

    INPUT:

    - ``x_obs`` -- **list**; observed ``x`` values
    - ``y_obs`` -- **list**; observed ``y`` values, all strictly positive
    - ``x_new`` -- **number** or **list**; the ``x`` values at which ``y`` is predicted
    - ``ci`` -- **integer** (default: `95`); width in percent of the confidence interval
    - ``n_bootstrap`` -- **integer** (default: `400`); number of bootstrap resamples
    - ``window`` -- **integer** (default: `10`); only the last ``window`` observations are used for the fit; ``None``
      means all observations
    - ``seed`` -- **integer** (default: `None`); seed of the bootstrap random generator
    - ``prediction_quantile`` -- **float** (default: `0.6`); finite quantile strictly between 0 and 1, used as central
      prediction (0.5 is the median, larger values are more conservative)
    - ``recency_weight_strength`` -- **float** (default: `1.5`); strength of the exponential recency weighting
      (0 means no weighting, larger values adapt faster to recent growth but are more sensitive to noise)

    OUTPUT:

    - **list**; one dictionary per value of ``x_new``, with keys ``x``, ``y_pred``, ``y_low`` and ``y_high``

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import exponential_predict
        sage: prediction = exponential_predict([1, 2, 3, 4], [2, 4, 8, 16], [5, 6], seed=0)
        sage: [int(round(p['y_pred'])) for p in prediction]
        [32, 64]
    """
    x = np.asarray(x_obs, dtype=float)
    y = np.asarray(y_obs, dtype=float)
    x_new = np.atleast_1d(np.asarray(x_new, dtype=float))

    prediction_quantile = float(prediction_quantile)
    _validate_exponential_predict_inputs(x, y, ci, window, prediction_quantile, recency_weight_strength)
    if window is not None:
        x = x[-window:]
        y = y[-window:]

    log_y = np.log(y)
    weights = np.exp(np.linspace(0, recency_weight_strength, len(x)))
    slope, intercept = np.polyfit(x, log_y, deg=1, w=weights)
    fitted_log_y = slope * x + intercept
    residuals = log_y - fitted_log_y

    rng = np.random.default_rng(None if seed is None else int(seed))
    bootstrap_predictions = []
    for _ in range(n_bootstrap):
        sampled_log_y = fitted_log_y + rng.choice(residuals, size=len(x), replace=True)
        boot_slope, boot_intercept = np.polyfit(x, sampled_log_y, deg=1, w=weights)
        with np.errstate(over="ignore"):
            prediction = np.exp(boot_slope * x_new + boot_intercept)
        if np.all(np.isfinite(prediction)):
            bootstrap_predictions.append(prediction)
    if not bootstrap_predictions:
        raise RuntimeError("All bootstrap fits failed.")

    alpha = (100 - ci) / 2
    central_prediction = np.percentile(bootstrap_predictions, prediction_quantile * 100, axis=0)
    lower_bounds = np.percentile(bootstrap_predictions, alpha, axis=0)
    upper_bounds = np.percentile(bootstrap_predictions, 100 - alpha, axis=0)

    return [
        {"x": float(x_value), "y_pred": float(pred), "y_low": float(low), "y_high": float(high)}
        for x_value, pred, low, high in zip(x_new, central_prediction, lower_bounds, upper_bounds)
    ]


def _format_duration(seconds, decimals=0):
    """
    Return ``seconds`` as ``h:mm:ss``, with ``decimals`` decimals for the seconds, e.g. ``0:01:02.35``.

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import _format_duration
        sage: _format_duration(62.349, 2), _format_duration(3599.996, 2), _format_duration(61.5)
        ('0:01:02.35', '1:00:00.00', '0:01:02')
    """
    seconds = round(float(seconds), decimals)
    whole_seconds = int(seconds)
    text = str(datetime.timedelta(seconds=whole_seconds))
    if decimals:
        text += f"{seconds - whole_seconds:.{decimals}f}"[1:]

    return text


def _format_weight(weight):
    """Return ``weight`` with 2 decimals, as in the MILP logs, e.g. ``9.00``."""
    return f"{float(weight):.2f}"


def _log_line_prefix(elapsed_time):
    """Return the beginning of a line of the trail search logs: the timestamp and the elapsed time of the search."""
    timestamp = str(datetime.datetime.now().replace(microsecond=0))

    return f"{timestamp} | {_format_duration(elapsed_time)} | "


def forecast_file_name(file_name):
    """
    Return the name of the file with the latest time estimates of a lowest-weight trail search from below.

    It is ``file_name`` with the extension replaced by ``.forecast`` (see
    :py:func:`save_trail_lower_bounds_and_time_estimates`).

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import forecast_file_name
        sage: forecast_file_name('speck_p32_k64_o32_r5__sat_find_lowest_weight_xor_differential_trail_from_below.log')
        'speck_p32_k64_o32_r5__sat_find_lowest_weight_xor_differential_trail_from_below.forecast'
    """
    return f"{os.path.splitext(file_name)[0]}.forecast"


def _json_value(value):
    """
    Return ``value``, which JSON cannot hold as it is, in a form it can: a number (e.g. a Sage or NumPy number) as a
    Python number, anything else (e.g. a cipher object) as text.
    """
    if isinstance(value, numbers.Integral):
        return int(value)
    if isinstance(value, numbers.Real):
        return float(value)
    return str(value)


def best_trail_file_name(file_name):
    """
    Return the name of the file with the best trail found so far by a lowest-weight trail search.

    It is ``file_name`` with the extension replaced by ``.best.json`` (see
    :py:func:`save_trail_upper_bounds_and_times`).

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import best_trail_file_name
        sage: best_trail_file_name('speck_p32_k64_o32_r5__sat_find_lowest_weight_xor_differential_trail_from_above.log')
        'speck_p32_k64_o32_r5__sat_find_lowest_weight_xor_differential_trail_from_above.best.json'
    """
    return f"{os.path.splitext(file_name)[0]}.best.json"


def _replace_file_content(file_name, content):
    """Replace the content of ``file_name`` atomically, so that a killed process never leaves it half written."""
    temporary_file_name = f"{file_name}.tmp"
    with open(temporary_file_name, "w") as f:
        f.write(content)
    os.replace(temporary_file_name, file_name)


def _remove_file_if_exists(file_name):
    if os.path.exists(file_name):
        os.remove(file_name)


def _time_estimates(searched_weights, search_times):
    """
    Return the line part with the estimated time of the next weight and the content of the forecast file.

    See :py:func:`save_trail_lower_bounds_and_time_estimates`.
    """
    prediction_quantile, ci = 0.6, 95
    current_weight = searched_weights[-1]
    estimates = exponential_predict(
        searched_weights,
        search_times,
        x_new=[current_weight + i for i in range(1, 11)],
        prediction_quantile=prediction_quantile,
        ci=ci,
    )
    next_estimate = estimates[0]
    line_part = (
        f" next <={int(next_estimate['x'])} est {_format_duration(next_estimate['y_pred'], 2)} "
        f"[{_format_duration(next_estimate['y_low'], 2)}, {_format_duration(next_estimate['y_high'], 2)}]"
    )
    timestamp = str(datetime.datetime.now().replace(microsecond=0))
    forecast = (
        f"{timestamp} estimates after the search for weight <= {current_weight}\n"
        f"obs_weights = {searched_weights}\n"
        f"obs_solveTime_h = {[round(t / 3600, 4) for t in search_times]}\n"
        f"next_weights = {[int(e['x']) for e in estimates]}\n"
        f"estim_upperTime_h = {[round(e['y_high'] / 3600, 4) for e in estimates]} # {ci}% confidence\n"
        f"estim_expecTime_h = {[round(e['y_pred'] / 3600, 4) for e in estimates]} "
        f"# {int(prediction_quantile * 100)}th percentile\n"
        f"estim_lowerTime_h = {[round(e['y_low'] / 3600, 4) for e in estimates]} # {ci}% confidence\n"
    )

    return line_part, forecast


def save_trail_lower_bounds_and_time_estimates(
    file_name, solution, searched_weights, search_times, elapsed_time=None, lower_bound=None
):
    """
    Append to ``file_name`` one line with the result of the last step of an incremental lowest-weight trail search.

    The search tries weights in increasing order. The line is

    * ``<timestamp> | <elapsed> | UNSAT wc <=<weight> t <time> [next <=<weight + 1> est <time> [<low>, <high>]]``
      if no trail of weight at most ``<weight>`` exists: ``<weight> + 1`` is a lower bound for the lowest weight.
      From the second step on, the expected time of the next step is written with its confidence interval (see
      :py:func:`exponential_predict`), and the estimates of the next 10 steps replace the content of the file
      :py:func:`forecast_file_name`, which therefore never holds outdated estimates
    * ``<timestamp> | <elapsed> | SAT wc <=<weight> wg <weight of the trail> t <time> pt <input> [k <key>] ct
      <output>`` if a trail is found (see :py:func:`save_trail_upper_bounds_and_times`). It is followed by a line
      with the conclusion of the search: ``OPTIMAL`` if the previous steps (or ``lower_bound``) prove that no
      lighter trail exists, ``SAT`` otherwise (a trail found by the first step at a weight above `0` is not proved
      to have the lowest weight). The forecast file is removed, and the whole solution is written, as JSON, to the
      file named by :py:func:`best_trail_file_name`, as in the searches from above (see
      :py:func:`save_trail_upper_bounds_and_times`)
    * ``<timestamp> | <elapsed> | <status> wc <=<weight> t <time>`` for any other status of the solver

    where ``wc`` is the weight constraint, ``t`` is the duration of the step and ``elapsed`` the time elapsed from the
    start of the search.

    INPUT:

    - ``file_name`` -- **string**; the path of the log file; the content is appended
    - ``solution`` -- **dictionary**; the solution of the last step, as returned by the ``solve`` method of the model
    - ``searched_weights`` -- **list**; the weights searched so far, the last one being the weight of ``solution``
    - ``search_times`` -- **list**; the elapsed wall-clock time (in seconds) of each searched weight
    - ``elapsed_time`` -- **float** (default: `None`); the elapsed wall-clock time (in seconds) from the start of the
      search; if `None`, the sum of ``search_times``
    - ``lower_bound`` -- **integer** (default: `None`); a lower bound for the lowest weight known before the search
      (e.g. from Matsui's bounding conditions), used to tell whether a trail found by the first step has the lowest
      weight

    EXAMPLES::

        sage: import os
        sage: from sage.misc.temporary_file import tmp_filename
        sage: from claasp.cipher_modules.models.utils import (
        ....:     forecast_file_name, save_trail_lower_bounds_and_time_estimates)
        sage: file_name = tmp_filename(ext='.log')
        sage: solution = {'cipher': 'speck_p32_k64_o32_r5', 'model_type': 'xor_differential',
        ....:             'solver_name': 'CADICAL_EXT', 'status': 'UNSATISFIABLE', 'total_weight': None}
        sage: save_trail_lower_bounds_and_time_estimates(file_name, solution, [0], [1.0])
        sage: save_trail_lower_bounds_and_time_estimates(file_name, solution, [0, 1], [1.0, 2.0])
        sage: os.path.exists(forecast_file_name(file_name))
        True
        sage: solution = {'cipher': 'speck_p32_k64_o32_r5', 'model_type': 'xor_differential',
        ....:             'solver_name': 'CADICAL_EXT', 'status': 'SATISFIABLE', 'total_weight': 2.0,
        ....:             'components_values': {'plaintext': {'value': '0x0211'},
        ....:                                   'key': {'value': '0x0000'},
        ....:                                   'cipher_output_4_12': {'value': '0x8000', 'weight': 0}}}
        sage: save_trail_lower_bounds_and_time_estimates(file_name, solution, [0, 1, 2], [1.0, 2.0, 4.0])
        sage: with open(file_name) as f:
        ....:     [line.split(' | ', 2)[2].split(' next ')[0] for line in f.read().splitlines()]
        ['UNSAT wc <=0 t 0:00:01.00',
         'UNSAT wc <=1 t 0:00:02.00',
         'SAT wc <=2 wg 2.00 t 0:00:04.00 pt 0x0211 ct 0x8000',
         'OPTIMAL wg 2.00 (no trail <=1) pt 0x0211 ct 0x8000']
        sage: os.path.exists(forecast_file_name(file_name))
        False
        sage: import json
        sage: from claasp.cipher_modules.models.utils import best_trail_file_name
        sage: with open(best_trail_file_name(file_name)) as f:
        ....:     json.load(f)['total_weight']
        2.0
        sage: os.remove(file_name)
        sage: os.remove(best_trail_file_name(file_name))
    """
    searched_weights = [int(weight) for weight in searched_weights]
    search_times = [float(search_time) for search_time in search_times]
    if elapsed_time is None:
        elapsed_time = sum(search_times)
    current_weight = searched_weights[-1]
    forecast_file = forecast_file_name(file_name)
    message = _step_line(solution, current_weight, search_times[-1], elapsed_time)
    if solution["status"] == UNSATISFIABLE and len(searched_weights) >= 2:
        try:
            line_part, forecast = _time_estimates(searched_weights, search_times)
            message += line_part
            _replace_file_content(forecast_file, forecast)
        except (ValueError, RuntimeError, OverflowError) as error:
            message += f" next <={current_weight + 1} est unavailable: {error}"
            _remove_file_if_exists(forecast_file)
    with open(file_name, "a") as f:
        f.write(f"{message}\n")
    if solution["status"] == SATISFIABLE:
        _remove_file_if_exists(forecast_file)
        trail = json.dumps(solution, indent=2, default=_json_value)
        _replace_file_content(best_trail_file_name(file_name), f"{trail}\n")
        if len(searched_weights) >= 2:
            reason = f"no trail <={current_weight - 1}"
            _save_trail_search_conclusion(file_name, "OPTIMAL", reason, solution, elapsed_time)
        elif current_weight == 0 or (lower_bound is not None and lower_bound >= current_weight):
            reason = "weight 0" if current_weight == 0 else f"lower bound {int(lower_bound)}"
            _save_trail_search_conclusion(file_name, "OPTIMAL", reason, solution, elapsed_time)
        else:
            reason = f"first search wc <={current_weight}, lowest weight not proved"
            _save_trail_search_conclusion(file_name, "SAT", reason, solution, elapsed_time)


def _format_fixed_values(fixed_values):
    """
    Return a compact description of ``fixed_values``, e.g. ``plaintext[0:64]=0 cipher_output_5_73[64:128]!=0``.

    The bit positions are written as half-open ranges and the bit values as ``0`` if they are all zero, as a
    hexadecimal number if their number is a multiple of 4, as a binary number otherwise. An empty ``fixed_values``
    is written as ``default``, i.e. the default constraints of the model.
    """
    if not fixed_values:
        return "default"
    descriptions = []
    for fixed_value in fixed_values:
        positions = list(fixed_value["bit_positions"])
        ranges = []
        for position in positions:
            if ranges and ranges[-1][1] == position:
                ranges[-1][1] = position + 1
            else:
                ranges.append([position, position + 1])
        ranges_text = ",".join(f"{first}:{last}" for first, last in ranges)
        bits = [int(bit) for bit in fixed_value["bit_values"]]
        if not any(bits):
            value = "0"
        elif len(bits) % 4 == 0:
            value = f"0x{int(''.join(map(str, bits)), 2):0{len(bits) // 4}x}"
        else:
            value = f"0b{''.join(map(str, bits))}"
        constraint_type = fixed_value["constraint_type"]
        relation = {"equal": "=", "not_equal": "!="}.get(constraint_type, f" {constraint_type} ")
        descriptions.append(f"{fixed_value['component_id']}[{ranges_text}]{relation}{value}")

    return " ".join(descriptions)


def _format_trail_inputs_and_output(solution):
    """
    Return the input, the key (only if not zero) and the output of the trail in ``solution``, e.g.
    ``pt 0x0040 ct 0x8000``.

    The input is the value of ``plaintext``; the key is the value of the other inputs of the cipher; the output is the
    value of the cipher output component (the output mask, for linear trails).
    """
    components_values = solution.get("components_values", {})
    cipher_inputs = getattr(solution["cipher"], "inputs", ["plaintext", "key"])
    parts = []
    if "plaintext" in components_values:
        parts.append(f"pt {components_values['plaintext']['value']}")
    key_values = {
        cipher_input: components_values[cipher_input]["value"]
        for cipher_input in cipher_inputs
        if cipher_input != "plaintext"
        and cipher_input in components_values
        and int(components_values[cipher_input]["value"], 16) != 0
    }
    if list(key_values) == ["key"]:
        parts.append(f"k {key_values['key']}")
    elif key_values:
        parts.append("k " + " ".join(f"{cipher_input}={value}" for cipher_input, value in key_values.items()))
    outputs = [component_id for component_id in components_values if component_id.startswith(CIPHER_OUTPUT)]
    output_masks = [component_id for component_id in outputs if component_id.endswith("_o")]
    if output_masks or outputs:
        parts.append(f"ct {components_values[(output_masks or outputs)[-1]]['value']}")

    return " ".join(parts)


def save_trail_search_header(
    file_name,
    cipher_id,
    model_type,
    search_from,
    solver_name,
    options,
    fixed_values,
    start_weight=None,
    end_weight=0,
    timeout_in_seconds=None,
):
    r"""
    Append to ``file_name`` a line describing a lowest-weight trail search, before its first step.

    The line is ``<timestamp> | 0:00:00 | <cipher> <model> search <strategy> s <solver> o <options> f <fixed values>
    [start <start_weight>] [end <end_weight>] [cutoff <timeout_in_seconds>s]``, the strategy being ``from below`` or
    ``from above`` (``search_from``), or ``by minimization`` for a search made by a single run of a solver minimizing
    the weight, which can prove lower bounds as well as find trails (MILP, CP): ``start`` is written only if
    ``start_weight`` is not `None`, ``end`` only if ``end_weight`` is not `0`, ``cutoff`` only if
    ``timeout_in_seconds`` is not `None`. The fixed values are written as ``<component_id>[<bit ranges>]=<value>``
    (``!=`` for ``not_equal``), the bit ranges being half-open, e.g. ``plaintext[0:64]=0
    cipher_output_5_73[64:128]!=0``; ``default`` means the default constraints of the model.

    The name of a log file depends on the cipher, the search and the solver (for SAT, also on the options of the
    solver), not on the fixed values: searches run at the same time in the same directory that differ only in their
    fixed values write to the same files (the log, its ``.best.json`` and ``.forecast`` files), so they should be
    run in different directories. Searches run one after the other append to the same log, each after its own line
    describing the search.

    INPUT:

    - ``file_name`` -- **string**; the path of the log file; the content is appended
    - ``cipher_id`` -- **string**; the id of the cipher
    - ``model_type`` -- **string**; the type of the trails, e.g. ``xor_differential``
    - ``search_from`` -- **string**; the search strategy: ``below``, ``above`` or ``minimization``
    - ``solver_name`` -- **string**; the name of the solver
    - ``options`` -- **list of strings**; the options of the solver, or `None`
    - ``fixed_values`` -- **list**; the fixed values of the search (see ``set_fixed_variables``)
    - ``start_weight`` -- **integer** (default: `None`); the weight bound of the first step, if given
    - ``end_weight`` -- **integer** (default: `0`); the search stops when a trail of weight at most ``end_weight``
      is found
    - ``timeout_in_seconds`` -- **number** (default: `None`); the time after which each run of the solver is cut
      off, if any

    EXAMPLES::

        sage: import os
        sage: from sage.misc.temporary_file import tmp_filename
        sage: from claasp.cipher_modules.models.utils import save_trail_search_header, set_fixed_variables
        sage: file_name = tmp_filename(ext='.log')
        sage: key = set_fixed_variables('key', 'equal', range(64), [0] * 64)
        sage: plaintext = set_fixed_variables('plaintext', 'not_equal', range(16, 32), [0] * 16)
        sage: save_trail_search_header(
        ....:     file_name, 'speck_p32_k64_o32_r5', 'xor_differential', 'above', 'KISSAT_EXT', None, [key, plaintext],
        ....:     start_weight=12)
        sage: with open(file_name) as f:
        ....:     f.read().split(' | ', 2)[2].split(' f ')
        ['speck_p32_k64_o32_r5 xor_differential search from above s KISSAT_EXT o none',
         'key[0:64]=0 plaintext[16:32]!=0 start 12\n']
        sage: save_trail_search_header(
        ....:     file_name, 'speck_p32_k64_o32_r5', 'xor_differential', 'above', 'KISSAT_EXT', None, [key],
        ....:     timeout_in_seconds=60)
        sage: with open(file_name) as f:
        ....:     f.read().splitlines()[-1].split(' f ')[1]
        'key[0:64]=0 cutoff 60s'
        sage: save_trail_search_header(
        ....:     file_name, 'speck_p32_k64_o32_r5', 'xor_differential', 'minimization', 'HIGHS_EXT', None, [key])
        sage: with open(file_name) as f:
        ....:     f.read().splitlines()[-1].split(' | ')[2]
        'speck_p32_k64_o32_r5 xor_differential search by minimization s HIGHS_EXT o none f key[0:64]=0'
        sage: os.remove(file_name)
    """
    options_text = " ".join(options) if options else "none"
    start_text = "" if start_weight is None else f" start {int(start_weight)}"
    end_text = f" end {end_weight}" if end_weight else ""
    cutoff_text = "" if timeout_in_seconds is None else f" cutoff {timeout_in_seconds}s"
    strategy_text = "by minimization" if search_from == "minimization" else f"from {search_from}"
    with open(file_name, "a") as f:
        f.write(
            f"{_log_line_prefix(0)}{cipher_id} {model_type} search {strategy_text} s {solver_name} "
            f"o {options_text} f {_format_fixed_values(fixed_values)}{start_text}{end_text}{cutoff_text}\n"
        )


def _weight_constraint_text(searched_weight, weight_relation="<=", min_weight=None):
    """
    Return the weight constraint of a step of a trail search, as written in the logs.

    It is ``none`` if ``searched_weight`` is `None` (no bound), ``>=<min_weight> <=<searched_weight>`` if
    ``min_weight`` is given, and ``<weight_relation><searched_weight>`` otherwise, e.g. ``<=9``, or ``=9`` for a step
    looking for trails of weight exactly `9`.
    """
    if searched_weight is None:
        return "none"
    if min_weight is not None:
        return f">={int(min_weight)} <={int(searched_weight)}"

    return f"{weight_relation}{int(searched_weight)}"


def _step_line(solution, searched_weight, search_time, elapsed_time, weight_relation="<=", min_weight=None):
    """
    Return the line (without the final newline) with the result of one step of a trail search.

    The data come first and the input, key and output of the trail, which can be long, last (see
    :py:func:`save_trail_upper_bounds_and_times`). The weight constraint is written by
    :py:func:`_weight_constraint_text`, e.g. ``<=9``, ``=9``, or ``>=9 <=10`` if ``min_weight`` is `9` and
    ``searched_weight`` is `10`.
    """
    status = {SATISFIABLE: "SAT", UNSATISFIABLE: "UNSAT"}.get(solution["status"], solution["status"])
    weight_constraint = _weight_constraint_text(searched_weight, weight_relation, min_weight)
    message = f"{_log_line_prefix(elapsed_time)}{status} wc {weight_constraint}"
    if solution["status"] == SATISFIABLE:
        message += f" wg {_format_weight(solution['total_weight'])}"
    message += f" t {_format_duration(search_time, 2)}"
    if solution["status"] == SATISFIABLE:
        trail_text = _format_trail_inputs_and_output(solution)
        if trail_text:
            message += f" {trail_text}"

    return message


def save_trail_upper_bounds_and_times(file_name, solution, searched_weight, search_time, elapsed_time):
    """
    Append to ``file_name`` one line with the result of the last step of a decreasing (from above) trail search.

    The search looks for a trail of weight at most ``searched_weight``, each time lowering ``searched_weight`` below
    the weight of the last trail found. The line is

    * ``<timestamp> | <elapsed> | SAT wc <=<searched_weight> wg <weight> t <time> pt <input> [k <key>] ct <output>``
      if a trail is found: its weight is an upper bound for the lowest weight. The key is written only if it is not
      zero, i.e. not in the single-key setting. The input, key and output come last, since they can be long
    * ``<timestamp> | <elapsed> | UNSAT wc <=<searched_weight> t <time>`` if no trail of weight at most
      ``searched_weight`` exists (with the fixed values of the search): ``searched_weight + 1`` is a lower bound for
      the lowest weight
    * ``<timestamp> | <elapsed> | <status> wc <=<searched_weight> t <time>`` for any other status of the solver

    where ``wc`` is the weight constraint (``none`` if the weight was not bounded), ``wg`` the weight of the trail
    (with 2 decimals), ``t`` the duration of the step (with 2 decimals for the seconds) and ``elapsed`` the time
    elapsed from the start of the search.

    When a trail is found, the whole solution is also written, as JSON, to the file named by
    :py:func:`best_trail_file_name`, replacing the previous one: each trail found is lighter than the one before, so
    the file always holds the best trail found so far, even if the search, or Python, is killed afterwards. The file
    is replaced atomically, so it is never half written.

    INPUT:

    - ``file_name`` -- **string**; the path of the log file; the content is appended
    - ``solution`` -- **dictionary**; the solution of the last step, as returned by the ``solve`` method of the model
    - ``searched_weight`` -- **integer**; the weight bound of the last step, or `None` if the weight was not bounded
    - ``search_time`` -- **float**; the elapsed wall-clock time (in seconds) of the last step
    - ``elapsed_time`` -- **float**; the elapsed wall-clock time (in seconds) from the start of the search

    EXAMPLES::

        sage: import os
        sage: from sage.misc.temporary_file import tmp_filename
        sage: from claasp.cipher_modules.models.utils import save_trail_upper_bounds_and_times
        sage: file_name = tmp_filename(ext='.log')
        sage: solution = {'cipher': 'speck_p32_k64_o32_r5', 'model_type': 'xor_differential',
        ....:             'solver_name': 'CADICAL_EXT', 'status': 'SATISFIABLE', 'total_weight': 9.0,
        ....:             'components_values': {'plaintext': {'value': '0x0211'},
        ....:                                   'key': {'value': '0x0000'},
        ....:                                   'cipher_output_4_12': {'value': '0x8000', 'weight': 0}}}
        sage: save_trail_upper_bounds_and_times(file_name, solution, 12, 1.234, 3.0)
        sage: import json
        sage: from claasp.cipher_modules.models.utils import best_trail_file_name
        sage: with open(best_trail_file_name(file_name)) as f:
        ....:     json.load(f)['total_weight']
        9.0
        sage: solution = {'cipher': 'speck_p32_k64_o32_r5', 'model_type': 'xor_differential',
        ....:             'solver_name': 'CADICAL_EXT', 'status': 'UNSATISFIABLE', 'total_weight': None}
        sage: save_trail_upper_bounds_and_times(file_name, solution, 8, 61.0, 64.0)
        sage: with open(file_name) as f:
        ....:     [line.split(' ', 2)[2] for line in f.read().splitlines()]
        ['| 0:00:03 | SAT wc <=12 wg 9.00 t 0:00:01.23 pt 0x0211 ct 0x8000',
         '| 0:01:04 | UNSAT wc <=8 t 0:01:01.00']
        sage: os.remove(file_name)
        sage: os.remove(best_trail_file_name(file_name))
    """
    with open(file_name, "a") as f:
        f.write(f"{_step_line(solution, searched_weight, search_time, elapsed_time)}\n")
    if solution["status"] == SATISFIABLE:
        trail = json.dumps(solution, indent=2, default=_json_value)
        _replace_file_content(best_trail_file_name(file_name), f"{trail}\n")


def save_trail_found_by_minimization(file_name, solution, search_time, elapsed_time):
    """
    Append to ``file_name`` the line with a trail found by a solver minimizing the weight of the trails (MILP, CP).

    Such a search is a single run of the solver, which finds trails lighter and lighter, i.e. upper bounds for the
    lowest weight, until it proves that the last one has the lowest weight. The line is ``<timestamp> | <elapsed> |
    TRAIL wg <weight> t <time> pt <input> [k <key>] ct <output>``, where ``wg`` is the weight of the trail (with 2
    decimals), ``t`` the time since the previous trail (with 2 decimals for the seconds) and ``elapsed`` the time
    elapsed from the start of the search. As in :py:func:`save_trail_upper_bounds_and_times`, the key is written only
    if it is not zero, and the whole solution is also written, as JSON, to the file named by
    :py:func:`best_trail_file_name`, replacing the previous one.

    INPUT:

    - ``file_name`` -- **string**; the path of the log file; the content is appended
    - ``solution`` -- **dictionary**; the solution with the trail, as returned by the ``solve`` method of the model
    - ``search_time`` -- **float**; the elapsed wall-clock time (in seconds) since the previous trail was found
    - ``elapsed_time`` -- **float**; the elapsed wall-clock time (in seconds) from the start of the search

    EXAMPLES::

        sage: import json
        sage: import os
        sage: from sage.misc.temporary_file import tmp_filename
        sage: from claasp.cipher_modules.models.utils import best_trail_file_name, save_trail_found_by_minimization
        sage: file_name = tmp_filename(ext='.log')
        sage: solution = {'cipher': 'speck_p32_k64_o32_r5', 'model_type': 'xor_differential',
        ....:             'solver_name': 'HIGHS_EXT', 'status': 'SATISFIABLE', 'total_weight': 9.0,
        ....:             'components_values': {'plaintext': {'value': '0x0211'},
        ....:                                   'key': {'value': '0x0000'},
        ....:                                   'cipher_output_4_12': {'value': '0x8000', 'weight': 0}}}
        sage: save_trail_found_by_minimization(file_name, solution, 1.234, 3.0)
        sage: with open(file_name) as f:
        ....:     f.read().split(' | ', 1)[1].strip()
        '0:00:03 | TRAIL wg 9.00 t 0:00:01.23 pt 0x0211 ct 0x8000'
        sage: with open(best_trail_file_name(file_name)) as f:
        ....:     json.load(f)['total_weight']
        9.0
        sage: os.remove(file_name)
        sage: os.remove(best_trail_file_name(file_name))
    """
    message = (
        f"{_log_line_prefix(elapsed_time)}TRAIL wg {_format_weight(solution['total_weight'])} "
        f"t {_format_duration(search_time, 2)}"
    )
    trail_text = _format_trail_inputs_and_output(solution)
    if trail_text:
        message += f" {trail_text}"
    with open(file_name, "a") as f:
        f.write(f"{message}\n")
    trail = json.dumps(solution, indent=2, default=_json_value)
    _replace_file_content(best_trail_file_name(file_name), f"{trail}\n")


def _save_trail_search_conclusion(file_name, outcome, reason, solution, elapsed_time):
    """
    Append to ``file_name`` the line with the conclusion of a lowest-weight trail search.

    The line is ``<timestamp> | <elapsed> | <outcome> [wg <weight>] (<reason>) [pt <input> [k <key>] ct <output>]``,
    the weight and the trail being written only if ``solution`` contains a trail. The outcomes used by the searches
    are:

    * ``OPTIMAL``: the trail has the lowest weight, e.g. ``OPTIMAL wg 9.00 (no trail <=8)``
    * ``END``: the search from above stopped at a trail of weight at most its end weight, e.g.
      ``END wg 11.00 (<= end 12)``
    * ``SAT``: a trail was found, but it is not proved to have the lowest weight
    * ``UNSAT``: no trail exists with the weight bound of the first step, e.g. ``UNSAT (no trail <=8)``
    * ``STOPPED``: the solver gave neither SAT nor UNSAT (e.g. a timeout), the trail is the last one found
    * ``ALL``: a search for all the trails found them all, e.g. ``ALL (28 trails)`` (see
      :py:class:`AllTrailsSearchLog`)

    INPUT:

    - ``file_name`` -- **string**; the path of the log file; the content is appended
    - ``outcome`` -- **string**; the outcome of the search, e.g. ``OPTIMAL``
    - ``reason`` -- **string**; why the search concluded so, e.g. ``no trail <=8``
    - ``solution`` -- **dictionary**; the solution returned by the search
    - ``elapsed_time`` -- **float**; the elapsed wall-clock time (in seconds) from the start of the search

    EXAMPLES::

        sage: import os
        sage: from sage.misc.temporary_file import tmp_filename
        sage: from claasp.cipher_modules.models.utils import _save_trail_search_conclusion
        sage: file_name = tmp_filename(ext='.log')
        sage: solution = {'cipher': 'speck_p32_k64_o32_r5', 'model_type': 'xor_differential',
        ....:             'solver_name': 'CADICAL_EXT', 'status': 'SATISFIABLE', 'total_weight': 9.0,
        ....:             'components_values': {'plaintext': {'value': '0x0211'},
        ....:                                   'key': {'value': '0x0000'},
        ....:                                   'cipher_output_4_12': {'value': '0x8000', 'weight': 0}}}
        sage: _save_trail_search_conclusion(file_name, 'OPTIMAL', 'no trail <=8', solution, 64.0)
        sage: with open(file_name) as f:
        ....:     f.read().split(' ', 2)[2].strip()
        '| 0:01:04 | OPTIMAL wg 9.00 (no trail <=8) pt 0x0211 ct 0x8000'
        sage: os.remove(file_name)
    """
    message = f"{_log_line_prefix(elapsed_time)}{outcome}"
    has_trail = solution.get("total_weight") is not None
    if has_trail:
        message += f" wg {_format_weight(solution['total_weight'])}"
    message += f" ({reason})"
    if has_trail:
        trail_text = _format_trail_inputs_and_output(solution)
        if trail_text:
            message += f" {trail_text}"
    with open(file_name, "a") as f:
        f.write(f"{message}\n")


def save_trail_search_from_above_conclusion(
    file_name, best_solution, last_solution, searched_weight, start_weight, end_weight, elapsed_time
):
    """
    Append to ``file_name`` the line with the conclusion of a decreasing (from above) trail search.

    The line is ``<timestamp> | <elapsed> | <outcome> [wg <weight>] (<reason>) [pt <input> [k <key>] ct <output>]``,
    where the outcome and its reason are:

    * ``UNSAT (no trail <=<start_weight>)`` if the first step found no trail (``no trail`` if it had no weight bound)
    * ``OPTIMAL wg 0.00 (weight 0)`` if a trail of weight `0` was found
    * ``END wg <weight> (<= end <end_weight>)`` if the search stopped at a trail of weight at most ``end_weight``
    * ``OPTIMAL wg <weight> (no trail <=<searched_weight>)`` if the last step proved that no lighter trail exists
    * ``STOPPED`` if the solver gave neither SAT nor UNSAT, with the best trail found, if any: the reason is
      ``cutoff at <=<searched_weight>`` if the run was cut off (its ``unknown_reason`` is ``timeout``), e.g.
      ``STOPPED wg 11.00 (cutoff at <=10)``, ``crash at <=<searched_weight>`` if the solver failed (its
      ``unknown_reason`` is ``crash``), otherwise the answer of the solver, e.g. ``UNKNOWN at <=10``

    INPUT:

    - ``file_name`` -- **string**; the path of the log file; the content is appended
    - ``best_solution`` -- **dictionary**; the lightest trail found, or the solution of the first step if it found
      no trail
    - ``last_solution`` -- **dictionary**; the solution of the last step
    - ``searched_weight`` -- **integer**; the weight bound of the last step, or `None` if the weight was not bounded
    - ``start_weight`` -- **integer**; the weight bound of the first step, or `None` if the weight was not bounded
    - ``end_weight`` -- **integer**; the search stops when a trail of weight at most ``end_weight`` is found
    - ``elapsed_time`` -- **float**; the elapsed wall-clock time (in seconds) from the start of the search

    EXAMPLES::

        sage: import os
        sage: from sage.misc.temporary_file import tmp_filename
        sage: from claasp.cipher_modules.models.utils import save_trail_search_from_above_conclusion
        sage: file_name = tmp_filename(ext='.log')
        sage: best_solution = {'cipher': 'speck_p32_k64_o32_r5', 'status': 'SATISFIABLE', 'total_weight': 9.0,
        ....:                  'components_values': {'plaintext': {'value': '0x0211'},
        ....:                                        'key': {'value': '0x0000'},
        ....:                                        'cipher_output_4_12': {'value': '0x8000', 'weight': 0}}}
        sage: last_solution = {'status': 'UNSATISFIABLE', 'total_weight': None}
        sage: save_trail_search_from_above_conclusion(file_name, best_solution, last_solution, 8, None, 0, 64.0)
        sage: with open(file_name) as f:
        ....:     f.read().split(' | ', 2)[2].strip()
        'OPTIMAL wg 9.00 (no trail <=8) pt 0x0211 ct 0x8000'
        sage: last_solution = {'status': 'UNKNOWN', 'total_weight': None, 'unknown_reason': 'timeout'}
        sage: save_trail_search_from_above_conclusion(file_name, best_solution, last_solution, 8, None, 0, 64.0)
        sage: with open(file_name) as f:
        ....:     f.read().splitlines()[-1].split(' | ', 2)[2]
        'STOPPED wg 9.00 (cutoff at <=8) pt 0x0211 ct 0x8000'
        sage: os.remove(file_name)
    """
    if best_solution["total_weight"] is None:
        if best_solution["status"] == UNSATISFIABLE:
            outcome = "UNSAT"
            reason = "no trail" if start_weight is None else f"no trail <={int(start_weight)}"
        else:
            outcome, reason = "STOPPED", f"{_stop_cause(best_solution)} at the first step"
    elif best_solution["total_weight"] == 0:
        outcome, reason = "OPTIMAL", "weight 0"
    elif last_solution["total_weight"] is not None:
        outcome, reason = "END", f"<= end {end_weight}"
    elif last_solution["status"] == UNSATISFIABLE:
        outcome, reason = "OPTIMAL", f"no trail <={int(searched_weight)}"
    else:
        outcome, reason = "STOPPED", f"{_stop_cause(last_solution)} at <={int(searched_weight)}"
    _save_trail_search_conclusion(file_name, outcome, reason, best_solution, elapsed_time)


def _stop_cause(solution):
    """
    Return why a step of a search gave neither SAT nor UNSAT: ``cutoff`` if it was cut off, ``crash`` if the solver
    failed, else its status.
    """
    return {"timeout": "cutoff", "crash": "crash"}.get(solution.get("unknown_reason"), solution["status"])


# a SystemExit rather than an Exception, so that no `except Exception` can stop the exit
class _SigtermReceived(SystemExit):  # NOSONAR
    """Raised by :py:class:`TrailSearchInterruptionLog` when the process receives SIGTERM, to exit with status 143."""

    def __init__(self):
        super().__init__(128 + signal.SIGTERM)


class TrailSearchInterruptionLog:
    """
    Context manager logging the interruption of a lowest-weight trail search by SIGINT (Ctrl+C) or SIGTERM, or its
    failure by an exception.

    While the search runs inside it, SIGTERM raises a ``SystemExit`` with status 143 instead of killing the process at
    once (in the main thread only: elsewhere, the handlers cannot be changed). If the search is interrupted, the line

    ``<timestamp> | <elapsed> | INTERRUPTED wc <=<weight> t <time> by <signal> [<result>]``

    is appended to the log file, where ``wc`` is the weight bound of the step that was running, ``t`` how long it had
    been running and ``result`` what the search had established so far (see :py:meth:`set_result`). If it fails
    instead, because an ``Exception`` is raised (e.g. by a solver that crashed), the line

    ``<timestamp> | <elapsed> | FAILED wc <=<weight> t <time> by <exception class> [<result>] [| <message>]``

    is appended, where ``message`` is the first line of the exception message. Then the interruption or the exception
    goes on, so the process still stops. The previous SIGTERM handler is restored on exit. Nothing can be logged if
    the process is killed by SIGKILL (e.g. by the out-of-memory killer) or crashes itself.

    The search calls :py:meth:`start_step` before each step and :py:meth:`set_result` after it.

    INPUT:

    - ``file_name`` -- **string**; the path of the log file; the content is appended
    - ``search_start_time`` -- **float**; the time (as returned by ``time.time()``) the search started
    - ``enabled`` -- **boolean** (default: `True`); if ``False``, nothing is logged and the handlers are unchanged
    - ``handle_sigterm`` -- **boolean** (default: `True`); if ``False``, the SIGTERM handler is unchanged, so SIGTERM is
      not logged: for a search running in a library that keeps the main thread (e.g. the GLPK library of Sage), where
      a Python handler would only run, hence stop the process, when the library returns

    EXAMPLES::

        sage: import os
        sage: import time
        sage: from sage.misc.temporary_file import tmp_filename
        sage: from claasp.cipher_modules.models.utils import TrailSearchInterruptionLog
        sage: file_name = tmp_filename(ext='.log')
        sage: try:
        ....:     with TrailSearchInterruptionLog(file_name, time.time()) as interruption_log:
        ....:         interruption_log.start_step(13)
        ....:         interruption_log.set_result('no trail <=12')
        ....:         raise KeyboardInterrupt
        ....: except KeyboardInterrupt:
        ....:     pass
        sage: with open(file_name) as f:
        ....:     f.read().split(' | ', 2)[2].strip()
        'INTERRUPTED wc <=13 t 0:00:00.00 by SIGINT no trail <=12'
        sage: os.remove(file_name)
    """

    def __init__(self, file_name, search_start_time, enabled=True, handle_sigterm=True):
        self._file_name = file_name
        self._search_start_time = search_start_time
        self._enabled = enabled
        self._handle_sigterm = handle_sigterm
        self._searched_weight = None
        self._weight_relation = "<="
        self._min_weight = None
        self._step_start_time = search_start_time
        self._result = ""
        self._previous_sigterm_handler = None

    def start_step(self, searched_weight, weight_relation="<=", min_weight=None):
        """
        Record the start of a step looking for a trail of weight at most ``searched_weight`` (`None`: no bound), or
        of weight exactly ``searched_weight`` if ``weight_relation`` is ``=``, or of weight between ``min_weight`` and
        ``searched_weight`` if ``min_weight`` is given.
        """
        self._searched_weight = searched_weight
        self._weight_relation = weight_relation
        self._min_weight = min_weight
        self._step_start_time = time.time()

    def set_result(self, result):
        """Record what the search has established so far, e.g. ``no trail <=12``, written if it is interrupted."""
        self._result = result

    def __enter__(self):
        if self._enabled and self._handle_sigterm and threading.current_thread() is threading.main_thread():
            self._previous_sigterm_handler = signal.signal(signal.SIGTERM, self._raise_sigterm_received)
        return self

    @staticmethod
    def _raise_sigterm_received(signum, frame):
        raise _SigtermReceived()

    def __exit__(self, exc_type, exc_value, traceback):
        if self._previous_sigterm_handler is not None:
            signal.signal(signal.SIGTERM, self._previous_sigterm_handler)
            self._previous_sigterm_handler = None
        logged_exceptions = (KeyboardInterrupt, _SigtermReceived, Exception)
        if self._enabled and exc_type is not None and issubclass(exc_type, logged_exceptions):
            error_message = ""
            if issubclass(exc_type, _SigtermReceived):
                outcome, cause = "INTERRUPTED", "SIGTERM"
            elif issubclass(exc_type, KeyboardInterrupt):
                outcome, cause = "INTERRUPTED", "SIGINT"
            else:
                outcome, cause = "FAILED", exc_type.__name__
                error_message = next(iter(str(exc_value).splitlines()), "").strip()
            now = time.time()
            weight_constraint = _weight_constraint_text(self._searched_weight, self._weight_relation, self._min_weight)
            message = (
                f"{_log_line_prefix(now - self._search_start_time)}{outcome} wc {weight_constraint} "
                f"t {_format_duration(now - self._step_start_time, 2)} by {cause}"
            )
            if self._result:
                message += f" {self._result}"
            if error_message:
                message += f" | {error_message}"
            with open(self._file_name, "a") as f:
                f.write(f"{message}\n")

        return False


def trail_search_result_from_above(best_solution):
    """
    Return what a search from above has established, written if it is interrupted (see
    :py:class:`TrailSearchInterruptionLog`): the best trail found, e.g. ``best wg 15.00 pt 0x0211 ct 0x8000``.
    """
    message = f"best wg {_format_weight(best_solution['total_weight'])}"
    trail_text = _format_trail_inputs_and_output(best_solution)
    if trail_text:
        message += f" {trail_text}"

    return message


def all_trails_file_name(file_name):
    """
    Return the name of the file with the trails found by a search for all the trails, one per line.

    It is ``file_name`` with the extension replaced by ``.jsonl`` (see :py:class:`AllTrailsSearchLog`).

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import all_trails_file_name
        sage: all_trails_file_name('speck_p32_k64_o32_r5__sat_find_all_xor_differential_trails_with_fixed_weight_9.log')
        'speck_p32_k64_o32_r5__sat_find_all_xor_differential_trails_with_fixed_weight_9.jsonl'
    """
    return f"{os.path.splitext(file_name)[0]}.jsonl"


def _number_of_trails(number):
    """Return ``number`` followed by ``trail`` or ``trails``, e.g. ``1 trail`` or ``28 trails``."""
    return f"{number} trail" if number == 1 else f"{number} trails"


class AllTrailsSearchLog:
    """
    Context manager logging a search for all the trails whose weight lies in an interval, each trail as soon as it is
    found.

    Each run of the solver finds a new trail whose weight lies in the searched interval, until a run finds none. The
    interval is the whole one of the search, searched in a single model, or each of its weights in turn, in increasing
    order. If the log is enabled, on entry the line

    ``<timestamp> | 0:00:00 | <cipher> <model> search all trails s <solver> o <options> f <fixed values> wc <weights>``

    is appended to the log file, the fixed values being written as in :py:func:`save_trail_search_header` and the
    weights as ``=<weight>``, or ``>=<min_weight> <=<max_weight>``, and the file named by
    :py:func:`all_trails_file_name` is emptied. Then, after each run of the solver (see :py:meth:`save_step`), the line

    * ``<timestamp> | <elapsed> | SAT wc <weights> wg <weight> t <time> pt <input> [k <key>] ct <output>`` if a trail
      is found (as in :py:func:`save_trail_upper_bounds_and_times`); the whole trail is also appended, as JSON on a
      single line, to the file named by :py:func:`all_trails_file_name`, which therefore holds the trails found, one
      per line, even if the search, or Python, is killed afterwards
    * ``<timestamp> | <elapsed> | UNSAT wc <weights> t <time>`` if no other trail of weight in ``<weights>`` exists
    * ``<timestamp> | <elapsed> | <status> wc <weights> t <time>`` for any other status of the solver

    is appended to the log, where ``<weights>`` are the weights searched by the run, written as in the first line,
    ``t`` is the duration of the run and ``elapsed`` the time elapsed from the start of the search. When the search
    ends, the line ``<timestamp> | <elapsed> | ALL (<number> trails)`` is appended. If the search is interrupted by
    SIGINT or SIGTERM, or fails by an exception, the last line says so instead, with the number of trails found (see
    :py:class:`TrailSearchInterruptionLog`), e.g. ``INTERRUPTED wc >=9 <=10 t 0:00:02.13 by SIGINT found 12 trails``.

    As in the lowest-weight searches (see :py:func:`save_trail_search_header`), searches run one after the other
    append to the same log, while the file of the trails holds only the trails of the last search.

    The search calls :py:meth:`start_step` before each run of the solver and :py:meth:`save_step` after it.

    INPUT:

    - ``file_name`` -- **string**; the path of the log file; the content is appended
    - ``cipher_id`` -- **string**; the id of the cipher
    - ``model_type`` -- **string**; the type of the trails, e.g. ``xor_differential``
    - ``solver_name`` -- **string**; the name of the solver
    - ``options`` -- **list of strings**; the options of the solver, or `None`
    - ``fixed_values`` -- **list**; the fixed values of the search (see ``set_fixed_variables``)
    - ``min_weight`` -- **integer**; the lowest weight of the trails searched
    - ``max_weight`` -- **integer**; the highest weight of the trails searched
    - ``enabled`` -- **boolean** (default: `True`); if ``False``, nothing is written and the signal handlers are
      unchanged

    EXAMPLES::

        sage: import json
        sage: import os
        sage: from sage.misc.temporary_file import tmp_filename
        sage: from claasp.cipher_modules.models.utils import AllTrailsSearchLog, all_trails_file_name
        sage: file_name = tmp_filename(ext='.log')
        sage: trail = {'cipher': 'speck_p32_k64_o32_r5', 'model_type': 'xor_differential',
        ....:          'solver_name': 'CRYPTOMINISAT_EXT', 'status': 'SATISFIABLE', 'total_weight': 9.0,
        ....:          'components_values': {'plaintext': {'value': '0x0211'},
        ....:                                'key': {'value': '0x0000'},
        ....:                                'cipher_output_4_12': {'value': '0x8000', 'weight': 0}}}
        sage: with AllTrailsSearchLog(file_name, 'speck_p32_k64_o32_r5', 'xor_differential', 'CRYPTOMINISAT_EXT',
        ....:                         None, [], 9, 9) as trails_log:
        ....:     trails_log.start_step(9)
        ....:     trails_log.save_step(trail)
        ....:     trails_log.start_step(9)
        ....:     trails_log.save_step({'status': 'UNSATISFIABLE', 'total_weight': None})
        sage: with open(file_name) as f:
        ....:     [line.split(' | ', 2)[2] for line in f.read().splitlines()]
        ['speck_p32_k64_o32_r5 xor_differential search all trails s CRYPTOMINISAT_EXT o none f default wc =9',
         'SAT wc =9 wg 9.00 t 0:00:00.00 pt 0x0211 ct 0x8000',
         'UNSAT wc =9 t 0:00:00.00',
         'ALL (1 trail)']
        sage: with open(all_trails_file_name(file_name)) as f:
        ....:     [json.loads(line)['total_weight'] for line in f]
        [9.0]

    A search of the interval ``[9, 10]`` in a single model, appended to the same log::

        sage: with AllTrailsSearchLog(file_name, 'speck_p32_k64_o32_r5', 'xor_differential', 'CRYPTOMINISAT_EXT',
        ....:                         None, [], 9, 10) as trails_log:
        ....:     trails_log.start_step(9, 10)
        ....:     trails_log.save_step(trail)
        ....:     trails_log.start_step(9, 10)
        ....:     trails_log.save_step({'status': 'UNSATISFIABLE', 'total_weight': None})
        sage: with open(file_name) as f:
        ....:     [line.split(' | ', 2)[2] for line in f.read().splitlines()][4:]
        ['speck_p32_k64_o32_r5 xor_differential search all trails s CRYPTOMINISAT_EXT o none f default wc >=9 <=10',
         'SAT wc >=9 <=10 wg 9.00 t 0:00:00.00 pt 0x0211 ct 0x8000',
         'UNSAT wc >=9 <=10 t 0:00:00.00',
         'ALL (1 trail)']
        sage: os.remove(file_name)
        sage: os.remove(all_trails_file_name(file_name))
    """

    def __init__(
        self, file_name, cipher_id, model_type, solver_name, options, fixed_values, min_weight, max_weight, enabled=True
    ):
        self._file_name = file_name
        self._cipher_id = cipher_id
        self._model_type = model_type
        self._solver_name = solver_name
        self._options = options
        self._fixed_values = fixed_values
        self._min_weight = min_weight
        self._max_weight = max_weight
        self._enabled = enabled
        self._search_start_time = None
        self._searched_weight = None
        self._searched_min_weight = None
        self._step_start_time = None
        self._number_of_trails = 0
        self._interruption_log = None

    def __enter__(self):
        self._search_start_time = self._step_start_time = time.time()
        if self._enabled:
            options_text = " ".join(self._options) if self._options else "none"
            min_weight = None if self._min_weight == self._max_weight else self._min_weight
            weights_text = _weight_constraint_text(self._max_weight, "=", min_weight)
            with open(self._file_name, "a") as f:
                f.write(
                    f"{_log_line_prefix(0)}{self._cipher_id} {self._model_type} search all trails "
                    f"s {self._solver_name} o {options_text} f {_format_fixed_values(self._fixed_values)} "
                    f"wc {weights_text}\n"
                )
            with open(all_trails_file_name(self._file_name), "w"):
                pass
        self._interruption_log = TrailSearchInterruptionLog(self._file_name, self._search_start_time, self._enabled)
        self._interruption_log.__enter__()
        self._interruption_log.set_result(f"found {_number_of_trails(0)}")

        return self

    def start_step(self, weight, max_weight=None):
        """
        Record the start of a run of the solver looking for a new trail of weight ``weight``, or of weight between
        ``weight`` and ``max_weight`` if ``max_weight`` is given.
        """
        if max_weight is None or max_weight == weight:
            self._searched_weight, self._searched_min_weight = weight, None
        else:
            self._searched_weight, self._searched_min_weight = max_weight, weight
        self._step_start_time = time.time()
        self._interruption_log.start_step(self._searched_weight, "=", self._searched_min_weight)

    def save_step(self, solution):
        """Save the result of the last run of the solver, ``solution``, as returned by the ``solve`` method."""
        if not self._enabled:
            return
        now = time.time()
        if solution["status"] == SATISFIABLE:
            self._number_of_trails += 1
            with open(all_trails_file_name(self._file_name), "a") as f:
                f.write(f"{json.dumps(solution, default=_json_value)}\n")
            self._interruption_log.set_result(f"found {_number_of_trails(self._number_of_trails)}")
        line = _step_line(
            solution,
            self._searched_weight,
            now - self._step_start_time,
            now - self._search_start_time,
            "=",
            self._searched_min_weight,
        )
        with open(self._file_name, "a") as f:
            f.write(f"{line}\n")

    def __exit__(self, exc_type, exc_value, traceback):
        self._interruption_log.__exit__(exc_type, exc_value, traceback)
        if self._enabled and exc_type is None:
            elapsed_time = time.time() - self._search_start_time
            _save_trail_search_conclusion(
                self._file_name, "ALL", _number_of_trails(self._number_of_trails), {}, elapsed_time
            )

        return False


def write_model_to_file(model_to_write, file_name):
    """
    Write the solver model into a file inside the current directory.

    .. NOTE::

        This file can be deleted once the solver has finished its computation.

    INPUT:

    - ``model_to_write`` -- **list**; the model
    - ``file_name`` -- **string**; the path of the file that will contain the model. The suggested format for the name
      of the file is: [graph_representation_of_the_cipher]_[solver_type].txt (e.g. speck32_64_r22_sat.txt)

    OUTPUT:

    - This method does not return anything, but it creates a file with the specified model as a string in it

    EXAMPLES::

        sage: from claasp.cipher_modules.models.utils import write_model_to_file
        sage: file_name = 'claasp/cipher_modules/models/model_file.txt'
        sage: write_model_to_file(['xor_differential', 'xor_linear'], file_name)
        sage: os.remove(file_name)
    """
    with open(file_name, "w") as output_file:
        output_file.write("\n".join(model_to_write) + "\n")
        output_file.close()


def write_solution_to_file(solution, file_path):
    """
    Write the solver solution into a file.

    INPUT:

    - ``solution`` -- **dictionary**; the solution in standard format
    - ``file_path`` -- **string**; the entire path of the file that will contain the solution

    .. SEEALSO::

        :py:meth:`~cipher_modules.models.utils.convert_solver_solution_to_dictionary`

    .. NOTE::

        The ``file_path`` *should* be composed like this:
        claasp/previous_results/cipher_name/solver_type/cipher_id_solver_name.py
        E.g. claasp/previous_results/speck/sat/speck32_64_r22_cryptominisat.py

    OUTPUT:

    - This method does not return anything, but it creates a file with a solution of a solver

    EXAMPLES::

        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.utils import (convert_solver_solution_to_dictionary,
        ....: write_solution_to_file)
        sage: speck = SpeckBlockCipher(number_of_rounds=4)
        sage: file_name = 'claasp/previous_results/speck/sat/speck32_64_r22_cryptominisat.py'
        sage: dict = convert_solver_solution_to_dictionary(speck.id, 'xor_differential', 'z3', 0.239, 175.5, [], 0)
        sage: write_solution_to_file(dict, file_name) # doctest: +SKIP
        sage: os.remove(file_name) # doctest: +SKIP
    """
    dirname = os.path.dirname(file_path)
    os.makedirs(dirname, exist_ok=True)
    solution["cipher"] = str(solution["cipher"])
    with open(file_path, "w") as file:
        file.write(json.dumps(solution, indent=4))


def to_bias_for_xor_linear_trail(cipher, solution):
    """
    Return the trail of ``solution`` but with the weights corresponding to the bias.

    The value returned is a solution in standard format.

    INPUT:

    - ``solution`` -- **dictionary**; a trail found with :py:meth:`~find_lowest_weight_xor_linear_trail`

    EXAMPLES::

        sage: from claasp.cipher_modules.models.milp.milp_models.milp_xor_linear_model import MilpXorLinearModel
        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list, to_bias_for_xor_linear_trail
        sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4).remove_key_schedule()
        sage: milp = MilpXorLinearModel(speck)
        sage: plaintext = set_fixed_variables(component_id='plaintext', constraint_type='not equal',
        ....: bit_positions=range(32), bit_values=integer_to_bit_list(0x0, 32, 'big'))
        sage: trail = milp.find_lowest_weight_xor_linear_trail([plaintext]) # long
        ...

        sage: to_bias_for_xor_linear_trail(speck, trail) # random
        {'building_time_seconds': 0.06306815147399902,
         'cipher_id': 'speck_p32_k64_o32_r4',
         ...
         'measure': 'bias',
         ...
         'total_weight': 4.0}
        sage: from claasp.cipher_modules.models.milp.solvers import remove_solver_log_files
        sage: remove_solver_log_files()
    """
    if solution.get("measure") in (None, "correlation"):
        return to_bias_for_correlation_measure(cipher, solution)

    if solution.get("measure") == "probability":
        return to_bias_for_probability_measure(cipher, solution)

    return deepcopy(solution)


def to_bias_for_correlation_measure(cipher, solution):
    solution_with_bias = deepcopy(solution)
    solution_with_bias["measure"] = "bias"
    solution_with_bias["total_weight"] += 1
    for component in cipher.all_components():
        suffix_list = component.suffixes
        for suffix in suffix_list:
            if solution_with_bias["components_values"][component.id + suffix]["weight"]:
                solution_with_bias["components_values"][component.id + suffix]["weight"] += 1

    return solution_with_bias


def to_bias_for_probability_measure(cipher, solution):
    solution_with_bias = deepcopy(solution)
    solution_with_bias["measure"] = "bias"
    solution_with_bias["total_weight"] = round(-math.log(2 ** (-solution_with_bias["total_weight"]) - 1 / 2.0, 2), 1)
    for component in cipher.all_components():
        suffix_list = component.suffixes
        for suffix in suffix_list:
            if solution_with_bias["components_values"][component.id + suffix]["weight"]:
                solution_with_bias["components_values"][component.id + suffix]["weight"] = round(
                    -math.log(
                        2 ** (-solution_with_bias["components_values"][component.id + suffix]["weight"]) - 1 / 2.0, 2
                    ),
                    1,
                )

    return solution_with_bias


def to_probability_for_xor_linear_trail(cipher, solution):
    """
    Return the trail of ``solution`` but with the weights corresponding to the probability.

    The value returned is a solutions in standard format.

    INPUT:

    - ``solution`` -- **dictionary**; a trail found with :py:meth:`~find_lowest_weight_xor_linear_trail`

    EXAMPLES::

        sage: from claasp.cipher_modules.models.milp.milp_models.milp_xor_linear_model import MilpXorLinearModel
        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list, to_probability_for_xor_linear_trail
        sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4).remove_key_schedule()
        sage: milp = MilpXorLinearModel(speck)
        sage: plaintext = set_fixed_variables(component_id='plaintext', constraint_type='not equal',
        ....: bit_positions=range(32), bit_values=integer_to_bit_list(0x0, 32, 'big'))
        sage: trail = milp.find_lowest_weight_xor_linear_trail([plaintext])
        ...

        sage: to_probability_for_xor_linear_trail(speck, trail) # random
        {'building_time_seconds': 0.13295412063598633,
         'cipher_id': 'speck_p32_k64_o32_r4',
         ...
         'measure': 'probability',
         ...
         'total_weight': 0.83}
        sage: from claasp.cipher_modules.models.milp.solvers import remove_solver_log_files
        sage: remove_solver_log_files()
    """
    if solution.get("measure") in (None, "correlation"):
        return to_probability_for_correlation_measure(cipher, solution)

    if solution.get("measure") == "bias":
        return to_probability_for_bias_measure(cipher, solution)

    return deepcopy(solution)


def to_probability_for_correlation_measure(cipher, solution):
    solution_with_proba = deepcopy(solution)
    solution_with_proba["measure"] = "probability"
    solution_with_proba["total_weight"] = round(
        -math.log((2 ** (-solution_with_proba["total_weight"]) + 1) / 2.0, 2), 3
    )
    for component in cipher.all_components():
        suffix_list = component.suffixes
        for suffix in suffix_list:
            if solution_with_proba["components_values"][component.id + suffix]["weight"]:
                solution_with_proba["components_values"][component.id + suffix]["weight"] = round(
                    -math.log(
                        (2 ** (-solution_with_proba["components_values"][component.id + suffix]["weight"]) + 1) / 2.0, 2
                    ),
                    3,
                )

    return solution_with_proba


def to_probability_for_bias_measure(cipher, solution):
    solution_with_proba = deepcopy(solution)
    solution_with_proba["measure"] = "probability"
    solution_with_proba["total_weight"] = round(-math.log(2 ** (-solution_with_proba["total_weight"]) + 1 / 2.0, 2), 3)
    for component in cipher.all_components():
        suffix_list = component.suffixes
        for suffix in suffix_list:
            if solution_with_proba["components_values"][component.id + suffix]["weight"]:
                solution_with_proba["components_values"][component.id + suffix]["weight"] = round(
                    -math.log(
                        2 ** (-solution_with_proba["components_values"][component.id + suffix]["weight"]) + 1 / 2.0, 2
                    ),
                    3,
                )

    return solution_with_proba


def to_correlation_for_xor_linear_trail(cipher, solution):
    """
    Return the trail of ``solution`` but with the weights corresponding to the correlation.

    The value returned is a solutions in standard format.

    INPUT:

    - ``solution`` -- **dictionary**; a trail found with :py:meth:`~find_lowest_weight_xor_linear_trail`

    EXAMPLES::

        sage: from claasp.cipher_modules.models.milp.milp_models.milp_xor_linear_model import MilpXorLinearModel
        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list, to_correlation_for_xor_linear_trail
        sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4).remove_key_schedule()
        sage: milp = MilpXorLinearModel(speck)
        sage: plaintext = set_fixed_variables(component_id='plaintext', constraint_type='not equal',
        ....: bit_positions=range(32), bit_values=integer_to_bit_list(0x0, 32, 'big'))
        sage: trail = milp.find_lowest_weight_xor_linear_trail([plaintext], solver_name='GLPK')
        sage: to_correlation_for_xor_linear_trail(speck, trail) # random
        {'building_time_seconds': 0.10187196731567383,
         'cipher_id': 'speck_p32_k64_o32_r4',
         ...
         'measure': 'correlation',
         ...
         'total_weight': 3.0}
    """
    if solution.get("measure") is None:
        solution_with_correlation = deepcopy(solution)
        solution_with_correlation["measure"] = "correlation"
        return solution_with_correlation

    if solution.get("measure") == "bias":
        return to_correlation_for_bias_measure(cipher, solution)

    if solution.get("measure") == "probability":
        return to_correlation_for_probability_measure(cipher, solution)

    return deepcopy(solution)


def to_correlation_for_bias_measure(cipher, solution):
    solution_with_correlation = deepcopy(solution)
    solution_with_correlation["measure"] = "correlation"
    solution_with_correlation["total_weight"] -= 1
    for component in cipher.all_components():
        suffix_list = component.suffixes
        for suffix in suffix_list:
            if solution_with_correlation["components_values"][component.id + suffix]["weight"]:
                solution_with_correlation["components_values"][component.id + suffix]["weight"] -= 1

    return solution_with_correlation


def to_correlation_for_probability_measure(cipher, solution):
    solution_with_correlation = deepcopy(solution)
    solution_with_correlation["measure"] = "correlation"
    solution_with_correlation["total_weight"] = round(
        -math.log(2 * 2 ** (-solution_with_correlation["total_weight"]) - 1, 2), 1
    )
    for component in cipher.all_components():
        suffix_list = component.suffixes
        for suffix in suffix_list:
            if solution_with_correlation["components_values"][component.id + suffix]["weight"]:
                solution_with_correlation["components_values"][component.id + suffix]["weight"] = round(
                    -math.log(
                        2 * 2 ** (-solution_with_correlation["components_values"][component.id + suffix]["weight"]) - 1,
                        2,
                    ),
                    1,
                )

    return solution_with_correlation


def find_sign_for_one_xor_linear_trail(cipher, solution):
    """
    Return the trail together with the sign of the weight and of every single component.

    INPUT:

    - ``solution`` -- **dictionary**; the dictionary showing a linear trail for the cipher

    EXAMPLES::

        sage: from claasp.cipher_modules.models.milp.milp_models.milp_xor_linear_model import MilpXorLinearModel
        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list, find_sign_for_one_xor_linear_trail
        sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=3).remove_key_schedule()
        sage: milp = MilpXorLinearModel(speck)
        sage: fixed_variables = [set_fixed_variables('plaintext', 'not equal', list(range(32)),
        ....: integer_to_bit_list(0, 32, 'little'))]
        sage: trail = milp.find_lowest_weight_xor_linear_trail(fixed_variables, solver_name='GLPK')
        sage: trail_with_sign = find_sign_for_one_xor_linear_trail(speck, trail)
        sage: abs(trail_with_sign['final_sign'])
        1
    """
    constants = {}
    sign = +1
    for component in cipher.all_components():
        output_id_link = component.id
        if "sbox" in component.type:
            input_int = int(solution["components_values"][f"{output_id_link}_i"]["value"], 16)
            output_int = int(solution["components_values"][f"{output_id_link}_o"]["value"], 16)
            sbox_sign_lat = component.generate_sbox_sign_lat()
            component_sign = sbox_sign_lat[input_int][output_int]
            sign = sign * component_sign
            solution["components_values"][f"{output_id_link}_o"]["sign"] = component_sign
        elif "constant" in component.type:
            output_id_link = component.id
            constants[output_id_link] = component.description
        elif "word_operation" in component.type:
            if component.description[0] == "XOR":
                sign = component.get_word_operation_sign(constants, sign, solution)
            else:
                sign = component.get_word_operation_sign(sign, solution)
    solution["final_sign"] = sign

    return solution


def find_sign_for_xor_linear_trails(cipher, solutions):
    """
    Return the trails together with the sign of the weight and of every single component.

    INPUT:

    - ``solutions`` -- **dictionary**; the list of dictionaries showing a linear trail for the cipher.

    EXAMPLES::

        sage: from claasp.cipher_modules.models.milp.milp_models.milp_xor_linear_model import MilpXorLinearModel
        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list, find_sign_for_xor_linear_trails
        sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=3).remove_key_schedule()
        sage: milp = MilpXorLinearModel(speck)
        sage: plaintext = set_fixed_variables(
        ....: component_id='plaintext', constraint_type='not equal',
        ....: bit_positions=range(8), bit_values=integer_to_bit_list(0x0, 8, 'big'))
        sage: trails = milp.find_all_xor_linear_trails_with_fixed_weight(1, fixed_values = [plaintext], solver_name='GLPK')
        sage: trails_with_sign = find_sign_for_xor_linear_trails(speck, trails)
        sage: abs(trails_with_sign[0]['final_sign'])
        1
    """
    final_solutions = []
    for solution in solutions:
        solution_with_sign = find_sign_for_one_xor_linear_trail(cipher, solution)
        final_solutions.append(solution_with_sign)

    return final_solutions


def get_bit_bindings(cipher, format_func=(lambda x: x)):
    """
    Return two dictionaries.

    A key is an output bit of a component. A value is a list of input bits
    which are the end point of an arc in cipher for the relative key.

    EXAMPLES::

        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.utils import get_bit_bindings
        sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
        sage: speck_without_key_schedule = speck.remove_key_schedule()
        sage: arcs, intermediate_output_arcs = get_bit_bindings(speck_without_key_schedule, '_'.join)
        sage: arcs
        {'key_0_2_0_o': ['xor_0_2_16_i'],
         'key_0_2_10_o': ['xor_0_2_26_i'],
         'key_0_2_11_o': ['xor_0_2_27_i'],
         ...
         'xor_1_8_7_o': ['xor_1_10_7_i', 'cipher_output_1_12_7_i'],
         'xor_1_8_8_o': ['xor_1_10_8_i', 'cipher_output_1_12_8_i'],
         'xor_1_8_9_o': ['xor_1_10_9_i', 'cipher_output_1_12_9_i']}
        sage: intermediate_output_arcs
        {'intermediate_output_0_6': {'intermediate_output_0_6_0_i': ['xor_0_2_0_o',
           'xor_0_4_0_i'],
          'intermediate_output_0_6_10_i': ['xor_0_2_10_o', 'xor_0_4_10_i'],
          'intermediate_output_0_6_11_i': ['xor_0_2_11_o', 'xor_0_4_11_i'],
          ...
          'intermediate_output_0_6_7_i': ['xor_0_2_7_o', 'xor_0_4_7_i'],
          'intermediate_output_0_6_8_i': ['xor_0_2_8_o', 'xor_0_4_8_i'],
          'intermediate_output_0_6_9_i': ['xor_0_2_9_o', 'xor_0_4_9_i']}}
    """
    arcs = {}
    intermediate_output_arcs = {
        component.id: {} for component in cipher.all_components() if INTERMEDIATE_OUTPUT in component.type
    }
    for component in cipher.all_components():
        if component.type == CONSTANT:
            continue
        input_bit_size = component.input_bit_size
        input_id_links = component.input_id_links
        input_bit_positions = component.input_bit_positions
        previous_output_bit_ids = get_previous_output_bit_ids(input_bit_positions, input_id_links, format_func)
        curr_input_bit_ids = [format_func((component.id, f"{i}", "i")) for i in range(input_bit_size)]
        add_arcs(arcs, component, curr_input_bit_ids, input_bit_size, intermediate_output_arcs, previous_output_bit_ids)

    return arcs, intermediate_output_arcs


def get_single_key_scenario_format_for_fixed_values(_cipher):
    """
    Return a list of dictionary in standard format representing the fixed values in a single key scenario.

    .. SEEALSO::

        :py:meth:`~cipher_modules.models.utils.set_fixed_variables`

    EXAMPLES::

        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.utils import get_single_key_scenario_format_for_fixed_values
        sage: speck = SpeckBlockCipher(number_of_rounds=4)
        sage: fixed_values = get_single_key_scenario_format_for_fixed_values(speck)
        sage: fixed_values[0]["constraint_type"]
        'equal'
        sage: fixed_values[1]["constraint_type"]
        'not_equal'
    """
    fixed_variables = []
    if INPUT_KEY in _cipher.inputs:
        input_size = _cipher.inputs_bit_size[_cipher.inputs.index(INPUT_KEY)]
        list_of_0s = [0] * input_size
        fixed_variable = set_fixed_variables(INPUT_KEY, "equal", list(range(input_size)), list_of_0s)
        fixed_variables.append(fixed_variable)
    possible_inputs = {INPUT_PLAINTEXT, INPUT_MESSAGE, INPUT_STATE}
    for cipher_input in set(_cipher.inputs).intersection(possible_inputs):
        input_size = _cipher.inputs_bit_size[_cipher.inputs.index(cipher_input)]
        list_of_0s = [0] * input_size
        fixed_variable = set_fixed_variables(cipher_input, "not_equal", list(range(input_size)), list_of_0s)
        fixed_variables.append(fixed_variable)

    return fixed_variables


def get_related_key_scenario_format_for_fixed_values(_cipher):
    """
    Return a list of dictionary in standard format representing the fixed values in a related key scenario.

    .. SEEALSO::

        :py:meth:`~cipher_modules.models.utils.set_fixed_variables`

    EXAMPLES::

        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.utils import get_related_key_scenario_format_for_fixed_values
        sage: speck = SpeckBlockCipher(number_of_rounds=4)
        sage: fixed_values = get_related_key_scenario_format_for_fixed_values(speck)
        sage: fixed_values[0]["constraint_type"]
        'not_equal'
    """
    fixed_variables = []
    for input_index, input_name in enumerate(_cipher.inputs):
        if input_name == INPUT_KEY:
            input_size = _cipher.inputs_bit_size[input_index]
            list_bits_to_avoid = [0] * input_size
            fixed_variable = set_fixed_variables(input, "not_equal", list(range(input_size)), list_bits_to_avoid)
            fixed_variables.append(fixed_variable)

    return fixed_variables


def _number_to_n_bit_binary_string(number, n_bits):
    """Converts a number to an n-bit binary string with leading zero padding."""
    return format(number, f"0{n_bits}b")


def _extract_bit_positions_msb(binary_str, bits_to_consider=("0", "1")):
    """Return positions (MSB first) of all determined bits in a pattern string."""
    return [index for index, bit in enumerate(binary_str) if bit in bits_to_consider]


def _extract_bits_msb(columns, positions):
    """Extract bits assuming position 0 corresponds to the MSB of byte 0."""
    positions = np.array(positions)
    byte_indices = positions // 8
    bit_indices = 7 - (positions % 8)
    if np.any(byte_indices < 0) or np.any(byte_indices >= columns.shape[0]):
        raise IndexError("Byte index out of range.")
    bytes_at_positions = columns[byte_indices][:, :]
    return (bytes_at_positions >> bit_indices[:, np.newaxis]) & 1


def _repeat_input_difference_msb(input_difference, num_samples, num_bytes):
    """Repeat an input difference keeping bit position 0 at the MSB."""
    return _repeat_input_difference(input_difference, num_samples, num_bytes)


def _repeat_input_difference(input_difference, num_samples, num_bytes):
    """Function to repeat the input difference for a large sample size."""
    bytes_array = np.frombuffer(input_difference.to_bytes(num_bytes, "big"), dtype=np.uint8)
    repeated_array = np.broadcast_to(bytes_array[:, np.newaxis], (num_bytes, num_samples))
    return repeated_array


# ---------------------------------------------------------------------------
# Module-level worker functions (must be picklable for ProcessPoolExecutor)
# Each returns the "count" statistic for its chunk; the caller aggregates.
# ---------------------------------------------------------------------------

def _w_diff_linear_sk(args):
    cipher, input_difference, output_mask, state_num_bytes, key_num_bytes, fixed_key, chunk_size, seed = args
    rng = np.random.default_rng(seed)
    fk = _repeat_input_difference(fixed_key, chunk_size, key_num_bytes)
    id_ = _repeat_input_difference(input_difference, chunk_size, state_num_bytes)
    p1 = rng.integers(0, 256, size=(state_num_bytes, chunk_size), dtype=np.uint8)
    p2 = p1 ^ id_
    c1 = cipher.evaluate_vectorized([p1, fk])
    c2 = cipher.evaluate_vectorized([p2, fk])
    c3 = c1[0] ^ c2[0]
    bit_pos = _extract_bit_positions_msb(output_mask, ("1",))
    ccc = _extract_bits_msb(c3.T, bit_pos)
    parities = np.bitwise_xor.reduce(ccc, axis=0)
    return int(np.count_nonzero(parities == 0))


def _w_linear_sk(args):
    cipher, input_mask, output_mask, state_num_bytes, key_num_bytes, fixed_key, chunk_size, seed = args
    rng = np.random.default_rng(seed)
    fk = _repeat_input_difference(fixed_key, chunk_size, key_num_bytes)
    plaintext = rng.integers(0, 256, size=(state_num_bytes, chunk_size), dtype=np.uint8)
    return _linear_parity_count(cipher, [plaintext, fk], input_mask, output_mask)


def _linear_parity_count(cipher, inputs, input_mask, output_mask):
    """Number of samples on which ``input_mask . inputs[0]`` and ``output_mask . cipher(inputs)`` have the same parity."""
    plaintext = inputs[0]
    number_of_samples = plaintext.shape[1]
    output = cipher.evaluate_vectorized(inputs)[0]
    in_pos = _extract_bit_positions_msb(input_mask, ("1",))
    out_pos = _extract_bit_positions_msb(output_mask, ("1",))
    in_par = np.bitwise_xor.reduce(_extract_bits_msb(plaintext, in_pos), axis=0) if len(in_pos) > 0 else np.zeros(number_of_samples, dtype=np.uint8)
    out_par = np.bitwise_xor.reduce(_extract_bits_msb(output.T, out_pos), axis=0) if len(out_pos) > 0 else np.zeros(number_of_samples, dtype=np.uint8)
    return int(np.count_nonzero((in_par ^ out_par) == 0))


def _w_diff_perm(args):
    cipher, input_difference, output_difference, num_bytes, chunk_size, seed = args
    rng = np.random.default_rng(seed)
    id_ = _repeat_input_difference(input_difference, chunk_size, num_bytes)
    od_ = _repeat_input_difference(output_difference, chunk_size, num_bytes)
    p1 = rng.integers(0, 256, size=(num_bytes, chunk_size), dtype=np.uint8)
    p2 = p1 ^ id_
    c1 = cipher.evaluate_vectorized([p1])
    c2 = cipher.evaluate_vectorized([p2])
    return int(np.count_nonzero(np.all(c1[0] ^ c2[0] == od_.T, axis=1)))


def _w_diff_trunc_perm(args):
    cipher, input_difference, output_difference, num_bytes, chunk_size, seed = args
    rng = np.random.default_rng(seed)
    id_ = _repeat_input_difference_msb(input_difference, chunk_size, num_bytes)
    p1 = rng.integers(0, 256, size=(num_bytes, chunk_size), dtype=np.uint8)
    p2 = p1 ^ id_
    c1 = cipher.evaluate_vectorized([p1])
    c2 = cipher.evaluate_vectorized([p2])
    diff = c1[0] ^ c2[0]
    bit_pos = _extract_bit_positions_msb(output_difference)
    known = _extract_bits_msb(diff.T, bit_pos)
    filled = np.array([int(output_difference[p]) for p in bit_pos], dtype=np.uint8)[:, np.newaxis]
    return int(np.all(known == filled, axis=0).sum())


def _w_diff_trunc_sk(args):
    cipher, input_difference, output_difference, num_bytes, key_num_bytes, fixed_key, chunk_size, seed = args
    rng = np.random.default_rng(seed)
    fk = _repeat_input_difference(fixed_key, chunk_size, key_num_bytes)
    id_ = _repeat_input_difference(input_difference, chunk_size, num_bytes)
    p1 = rng.integers(0, 256, size=(num_bytes, chunk_size), dtype=np.uint8)
    p2 = p1 ^ id_
    c1 = cipher.evaluate_vectorized([p1, fk])
    c2 = cipher.evaluate_vectorized([p2, fk])
    diff = c1[0] ^ c2[0]
    bit_pos = _extract_bit_positions_msb(output_difference)
    known = _extract_bits_msb(diff.T, bit_pos)
    filled = np.array([int(b) for b in output_difference if b in ("0", "1")], dtype=np.uint8)[:, np.newaxis]
    return int(np.all(known == filled, axis=0).sum())


def _w_sdpi_diff_perm(args):
    cipher, input_difference, output_difference, num_bytes, chunk_size, seed = args
    rng = np.random.default_rng(seed)
    id_ = _repeat_input_difference(input_difference, chunk_size, num_bytes)
    od_ = _repeat_input_difference(output_difference, chunk_size, num_bytes)
    p1 = rng.integers(0, 256, size=(num_bytes, chunk_size), dtype=np.uint8)
    p2 = p1 ^ id_
    p11 = rng.integers(0, 256, size=(num_bytes, chunk_size), dtype=np.uint8)
    p22 = p11 ^ id_
    c1 = cipher.evaluate_vectorized([p1])
    c2 = cipher.evaluate_vectorized([p2])
    c11 = cipher.evaluate_vectorized([p11])
    c22 = cipher.evaluate_vectorized([p22])
    return int(np.count_nonzero(np.all(c1[0] ^ c2[0] ^ c11[0] ^ c22[0] == od_.T, axis=1)))


def _w_sdpi_diff_linear_perm(args):
    cipher, input_difference, output_mask, num_bytes, chunk_size, seed = args
    rng = np.random.default_rng(seed)
    id_ = _repeat_input_difference(input_difference, chunk_size, num_bytes)
    bcf1 = rng.integers(0, 256, size=(num_bytes, chunk_size), dtype=np.uint8)
    bcf2 = rng.integers(0, 256, size=(num_bytes, chunk_size), dtype=np.uint8)
    p1 = rng.integers(0, 256, size=(num_bytes, chunk_size), dtype=np.uint8)
    p2 = p1 ^ id_
    p11 = rng.integers(0, 256, size=(num_bytes, chunk_size), dtype=np.uint8)
    p22 = p11 ^ id_
    c1 = cipher.evaluate_vectorized([bcf1, p1])
    c2 = cipher.evaluate_vectorized([bcf1, p2])
    c11 = cipher.evaluate_vectorized([bcf2, p11])
    c22 = cipher.evaluate_vectorized([bcf2, p22])
    c3 = c1[0] ^ c2[0] ^ c11[0] ^ c22[0]
    bit_pos = _extract_bit_positions_msb(output_mask, ("1",))
    ccc = _extract_bits_msb(c3.T, bit_pos)
    parities = np.bitwise_xor.reduce(ccc, axis=0)
    return int(np.count_nonzero(parities == 0))


def _w_diff_trunc_perm_io(args):
    cipher, input_trunc_diff, output_trunc_diff, state_size, num_bytes, chunk_size, seed = args
    rng = np.random.default_rng(seed)
    p1 = rng.integers(0, 256, size=(num_bytes, chunk_size), dtype=np.uint8)
    mask = _sample_truncated_difference_from_string(input_trunc_diff, chunk_size, state_size, rng)
    p2 = p1 ^ mask
    c1 = cipher.evaluate_vectorized([p1])[0]
    c2 = cipher.evaluate_vectorized([p2])[0]
    diff = c1 ^ c2
    bit_pos = _extract_bit_positions_msb(output_trunc_diff)
    if not bit_pos:
        return chunk_size
    known = _extract_bits_msb(diff.T, bit_pos)
    filled = np.array([int(output_trunc_diff[p]) for p in bit_pos], dtype=np.uint8)[:, None]
    return int(np.all(known == filled, axis=0).sum())


def _w_trunc_diff_linear_perm(args):
    cipher, input_trunc_diff, output_mask, state_size, num_bytes, chunk_size, seed = args
    rng = np.random.default_rng(seed)
    p1 = rng.integers(0, 256, size=(num_bytes, chunk_size), dtype=np.uint8)
    mask = _sample_truncated_difference_from_string(input_trunc_diff, chunk_size, state_size, rng)
    p2 = p1 ^ mask
    c1 = cipher.evaluate_vectorized([p1])
    c2 = cipher.evaluate_vectorized([p2])
    c3 = c1[0] ^ c2[0]
    bit_pos = _extract_bit_positions_msb(output_mask, ("1",))
    ccc = _extract_bits_msb(c3.T, bit_pos)
    parities = np.bitwise_xor.reduce(ccc, axis=0)
    return int(np.count_nonzero(parities == 0))


def _parallel_dispatch(worker_func, fixed_args, number_of_samples, num_workers, seed):
    """Split samples into chunks, run worker_func on each in parallel, return (total_count, total_samples)."""
    base_chunk = number_of_samples // num_workers
    remainder = number_of_samples % num_workers
    rng = np.random.default_rng(seed)
    seeds = rng.integers(0, 2 ** 31, size=num_workers).tolist()
    args_list = [
        fixed_args + (base_chunk + (1 if i < remainder else 0), int(s))
        for i, s in enumerate(seeds)
    ]
    with ProcessPoolExecutor(max_workers=num_workers) as executor:
        counts = list(executor.map(worker_func, args_list))
    return sum(counts), number_of_samples


def differential_linear_checker_for_block_cipher_single_key(
    cipher, input_difference, output_mask, number_of_samples, block_size, key_size, fixed_key, seed=None,
    num_workers=1
):
    """
    Verify experimentally differential-linear distinguishers for block ciphers using the vectorized evaluator.

    INPUT:

    - ``cipher`` -- **Cipher object**; cipher instance providing ``evaluate_vectorized``
    - ``input_difference`` -- **integer**; input XOR difference
    - ``output_mask`` -- **string**; output linear mask as a bitstring of length ``block_size``
    - ``number_of_samples`` -- **integer**; number of random plaintext pairs
    - ``block_size`` -- **integer**; block size in bits (must be multiple of 8)
    - ``key_size`` -- **integer**; key size in bits (must be multiple of 8)
    - ``fixed_key`` -- **integer**; fixed key value for the single-key scenario
    - ``seed`` -- **integer** (default: `None`); seed for reproducible random sampling
    - ``num_workers`` -- **integer** (default: `1`); number of parallel worker processes

    OUTPUT:

    - This method returns a **float**; the empirical correlation in the interval ``[-1, 1]``
    """
    if block_size % 8 != 0:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)
    if key_size % 8 != 0:
        raise ValueError(KEY_SIZE_MULTIPLE_OF_8_ERROR)
    state_num_bytes = int(block_size / 8)
    key_num_bytes = int(key_size / 8)
    if num_workers > 1:
        count, total = _parallel_dispatch(
            _w_diff_linear_sk,
            (cipher, input_difference, output_mask, state_num_bytes, key_num_bytes, fixed_key),
            number_of_samples, num_workers, seed,
        )
        return 2 * count / total - 1.0
    rng = np.random.default_rng(seed)
    fixed_key_data = _repeat_input_difference(fixed_key, number_of_samples, key_num_bytes)
    input_difference_data = _repeat_input_difference(input_difference, number_of_samples, state_num_bytes)
    plaintext1 = rng.integers(low=0, high=256, size=(state_num_bytes, number_of_samples), dtype=np.uint8)
    plaintext2 = plaintext1 ^ input_difference_data
    ciphertext1 = cipher.evaluate_vectorized([plaintext1, fixed_key_data])
    ciphertext2 = cipher.evaluate_vectorized([plaintext2, fixed_key_data])
    ciphertext3 = ciphertext1[0] ^ ciphertext2[0]
    bit_positions_ciphertext = _extract_bit_positions_msb(output_mask, ("1",))
    ccc = _extract_bits_msb(ciphertext3.T, bit_positions_ciphertext)
    parities = np.bitwise_xor.reduce(ccc, axis=0)
    count = np.count_nonzero(parities == 0)
    corr = 2 * count / number_of_samples * 1.0 - 1
    return corr


def linear_checker_for_block_cipher_single_key(
    cipher, input_mask, output_mask, number_of_samples, block_size, key_size, fixed_key, seed=None,
    num_workers=1
):
    """
    Verify experimentally linear distinguishers for block ciphers in a single-key scenario.

    INPUT:

    - ``cipher`` -- **Cipher object**; cipher instance providing ``evaluate_vectorized``
    - ``input_mask`` -- **string**; input linear mask as a bitstring of length ``block_size``
    - ``output_mask`` -- **string**; output linear mask as a bitstring of length ``block_size``
    - ``number_of_samples`` -- **integer**; number of random plaintext samples
    - ``block_size`` -- **integer**; block size in bits (must be multiple of 8)
    - ``key_size`` -- **integer**; key size in bits (must be multiple of 8)
    - ``fixed_key`` -- **integer**; fixed key value for the single-key scenario
    - ``seed`` -- **integer** (default: `None`); seed for reproducible random sampling
    - ``num_workers`` -- **integer** (default: `1`); number of parallel worker processes

    OUTPUT:

    - This method returns a **float**; the empirical correlation in the interval ``[-1, 1]``
    """
    if block_size % 8 != 0:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)
    if key_size % 8 != 0:
        raise ValueError(KEY_SIZE_MULTIPLE_OF_8_ERROR)
    if len(input_mask) != block_size:
        raise ValueError("Input mask length must be equal to block_size.")
    if len(output_mask) != block_size:
        raise ValueError("Output mask length must be equal to block_size.")

    state_num_bytes = int(block_size / 8)
    key_num_bytes = int(key_size / 8)

    if num_workers > 1:
        count, total = _parallel_dispatch(
            _w_linear_sk,
            (cipher, input_mask, output_mask, state_num_bytes, key_num_bytes, fixed_key),
            number_of_samples, num_workers, seed,
        )
        return 2 * count / total - 1.0

    rng = np.random.default_rng(seed)
    fixed_key_data = _repeat_input_difference(fixed_key, number_of_samples, key_num_bytes)
    plaintext = rng.integers(low=0, high=256, size=(state_num_bytes, number_of_samples), dtype=np.uint8)
    count = _linear_parity_count(cipher, [plaintext, fixed_key_data], input_mask, output_mask)
    return 2 * count / number_of_samples - 1.0


def linear_checker_permutation(
    cipher, input_mask, output_mask, number_of_samples, state_size, seed=None, num_workers=1
):
    """
    Verify experimentally linear approximations of permutations using the vectorized evaluator.

    Keyless counterpart of ``linear_checker_for_block_cipher_single_key``: the cipher must have a single input (the
    state). The correlation of ``input_mask . x + output_mask . P(x)`` is estimated on random states ``x``.

    INPUT:

    - ``cipher`` -- **Cipher object**; permutation instance providing ``evaluate_vectorized``
    - ``input_mask`` -- **integer** or **string**; input linear mask, as an integer or as a bitstring of length ``state_size``
    - ``output_mask`` -- **integer** or **string**; output linear mask, as an integer or as a bitstring of length ``state_size``
    - ``number_of_samples`` -- **integer**; number of random state samples
    - ``state_size`` -- **integer**; permutation state size in bits (must be multiple of 8)
    - ``seed`` -- **integer** (default: `None`); seed for reproducible random sampling
    - ``num_workers`` -- **integer** (default: `1`); number of parallel worker processes

    OUTPUT:

    - This method returns a **float**; the empirical correlation in the interval ``[-1, 1]``

    EXAMPLES::

        sage: from claasp.ciphers.permutations.keccak_sbox_permutation import KeccakSboxPermutation
        sage: from claasp.cipher_modules.models.utils import linear_checker_permutation
        sage: keccak = KeccakSboxPermutation(number_of_rounds=1, word_size=8)
        sage: input_mask = 0x404040c0404040404000222222222200020000008181818181
        sage: output_mask = 0x101
        sage: correlation = linear_checker_permutation(keccak, input_mask, output_mask, 1 << 12, 200, seed=1)
        sage: abs(abs(correlation) - 0.5) < 0.05
        True
    """
    # Sage doctests pass Sage Integers; numpy's generator and shapes need Python ints.
    number_of_samples, state_size, num_workers = int(number_of_samples), int(state_size), int(num_workers)
    seed = None if seed is None else int(seed)
    if state_size % 8 != 0:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)
    if len(cipher.inputs) != 1:
        raise ValueError("linear_checker_permutation needs a cipher with a single input; use "
                         "linear_checker_for_block_cipher_single_key for keyed ciphers.")
    if cipher.inputs_bit_size[0] != state_size:
        raise ValueError("state_size must be equal to the cipher input size.")
    input_mask = _mask_as_binary_string(input_mask, state_size, "Input")
    output_mask = _mask_as_binary_string(output_mask, state_size, "Output")

    state_num_bytes = int(state_size / 8)

    if num_workers > 1:
        count, total = _parallel_dispatch(
            _w_linear_perm,
            (cipher, input_mask, output_mask, state_num_bytes),
            number_of_samples, num_workers, seed,
        )
        return 2 * count / total - 1.0

    rng = np.random.default_rng(seed)
    state = rng.integers(low=0, high=256, size=(state_num_bytes, number_of_samples), dtype=np.uint8)
    count = _linear_parity_count(cipher, [state], input_mask, output_mask)
    return 2 * count / number_of_samples - 1.0


def _mask_as_binary_string(mask, size, label):
    if isinstance(mask, str):
        if len(mask) != size:
            raise ValueError(f"{label} mask length must be equal to state_size.")
        if set(mask) - {"0", "1"}:
            raise ValueError(f"{label} mask must be a bitstring of 0s and 1s.")
        return mask
    mask = int(mask)
    if mask < 0 or mask >= (1 << size):
        raise ValueError(f"{label} mask must fit in state_size bits.")
    return _number_to_n_bit_binary_string(mask, size)


def _w_linear_perm(args):
    cipher, input_mask, output_mask, state_num_bytes, chunk_size, seed = args
    rng = np.random.default_rng(seed)
    state = rng.integers(0, 256, size=(state_num_bytes, chunk_size), dtype=np.uint8)
    return _linear_parity_count(cipher, [state], input_mask, output_mask)


def _w_boomerang_sk(args):
    (cipher, inverse, input_difference, output_difference, state_num_bytes, key_num_bytes,
     fixed_key, exclude_returning_quartets, chunk_size, seed) = args
    rng = np.random.default_rng(seed)
    fk = _repeat_input_difference(fixed_key, chunk_size, key_num_bytes)
    delta_col = _repeat_input_difference(input_difference, chunk_size, state_num_bytes)      # (sb, n)
    nabla_row = _repeat_input_difference(output_difference, chunk_size, state_num_bytes).T   # (n, sb)
    plaintext_0 = rng.integers(0, 256, size=(state_num_bytes, chunk_size), dtype=np.uint8)
    plaintext_1 = plaintext_0 ^ delta_col
    ciphertext_0 = cipher.evaluate_vectorized([plaintext_0, fk])[0]                          # (n, sb)
    ciphertext_1 = cipher.evaluate_vectorized([plaintext_1, fk])[0]
    plaintext_2 = inverse.evaluate_vectorized([(ciphertext_0 ^ nabla_row).T, fk])[0]         # (n, sb)
    plaintext_3 = inverse.evaluate_vectorized([(ciphertext_1 ^ nabla_row).T, fk])[0]
    returned = plaintext_2 ^ plaintext_3
    matches = np.all(returned == delta_col.T, axis=1)
    if exclude_returning_quartets:
        matches &= np.any(plaintext_2 != plaintext_0.T, axis=1)
        matches &= np.any(plaintext_2 != plaintext_1.T, axis=1)
    return int(np.count_nonzero(matches))


def boomerang_checker_for_block_cipher_single_key(
    cipher, input_difference, output_difference, number_of_samples, block_size, key_size, fixed_key, seed=None,
    num_workers=1, exclude_returning_quartets=False, return_counts=False
):
    """
    Verify experimentally boomerang (BCT) distinguishers for block ciphers using the vectorized evaluator.

    The sandwich/boomerang is checked directly: with a random plaintext ``P0`` and a fixed key,
    ``P1 = P0 ^ input_difference``; the pair is encrypted, the ``output_difference`` is applied to both
    ciphertexts, they are decrypted with the cipher's inverse, and the run is a success when the two
    returned plaintexts differ exactly by ``input_difference``. The forward direction uses
    ``cipher.evaluate_vectorized`` and the backward direction uses ``cipher.cipher_inverse()``.

    INPUT:

    - ``cipher`` -- **Cipher object**; invertible cipher providing ``evaluate_vectorized`` and ``cipher_inverse``
    - ``input_difference`` -- **integer**; input XOR difference (delta)
    - ``output_difference`` -- **integer**; output XOR difference (nabla)
    - ``number_of_samples`` -- **integer**; number of random plaintext pairs
    - ``block_size`` -- **integer**; block size in bits (must be multiple of 8)
    - ``key_size`` -- **integer**; key size in bits (must be multiple of 8)
    - ``fixed_key`` -- **integer**; fixed key value for the single-key scenario
    - ``seed`` -- **integer** (default: `None`); seed for reproducible random sampling
    - ``num_workers`` -- **integer** (default: `1`); number of parallel worker processes
    - ``exclude_returning_quartets`` -- **boolean** (default: ``False``); omit two-point returns
    - ``return_counts`` -- **boolean** (default: ``False``); return ``(successes, trials)`` instead of a probability

    OUTPUT:

    - By default, this method returns a **float** in ``[0, 1]``. With ``return_counts=True`` it returns
      the integer pair ``(successes, trials)``.

    EXAMPLES::

        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.utils import boomerang_checker_for_block_cipher_single_key
        sage: speck = SpeckBlockCipher(number_of_rounds=5)
        sage: input_difference = 0
        sage: output_difference = 0
        sage: boomerang_checker_for_block_cipher_single_key(
        ....:     speck,
        ....:     input_difference=input_difference,
        ....:     output_difference=output_difference,
        ....:     number_of_samples=1024,
        ....:     block_size=32,
        ....:     key_size=64,
        ....:     fixed_key=0,
        ....: )
        1.0
    """
    if block_size % 8 != 0:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)
    if key_size % 8 != 0:
        raise ValueError(KEY_SIZE_MULTIPLE_OF_8_ERROR)
    state_num_bytes = int(block_size / 8)
    key_num_bytes = int(key_size / 8)
    # cast to Python int so `.to_bytes` / float division work when called with Sage Integers
    input_difference = int(input_difference)
    output_difference = int(output_difference)
    fixed_key = int(fixed_key)
    number_of_samples = int(number_of_samples)
    if seed is not None:
        seed = int(seed)
    inverse = cipher.cipher_inverse()
    fixed_args = (
        cipher, inverse, input_difference, output_difference, state_num_bytes, key_num_bytes, fixed_key,
        exclude_returning_quartets,
    )
    if num_workers > 1:
        count, total = _parallel_dispatch(_w_boomerang_sk, fixed_args, number_of_samples, num_workers, seed)
        return (count, total) if return_counts else count / total
    count = _w_boomerang_sk(fixed_args + (number_of_samples, seed))
    return (count, number_of_samples) if return_counts else count / number_of_samples


def _w_boomerang_permutation(args):
    """Count keyless boomerang returns in bounded vectorized batches."""
    (cipher, inverse, input_difference, output_difference, state_num_bytes,
     exclude_returning_quartets, number_of_samples, seed) = args
    rng = np.random.default_rng(seed)
    delta = np.frombuffer(input_difference.to_bytes(state_num_bytes, "big"), dtype=np.uint8).reshape(-1, 1)
    nabla = np.frombuffer(output_difference.to_bytes(state_num_bytes, "big"), dtype=np.uint8).reshape(1, -1)
    batch_size = max(1, min(4096, 65536 // state_num_bytes))
    count = 0
    for offset in range(0, number_of_samples, batch_size):
        samples = min(batch_size, number_of_samples - offset)
        plaintext_0 = rng.integers(0, 256, size=(state_num_bytes, samples), dtype=np.uint8)
        plaintext_1 = plaintext_0 ^ delta
        ciphertext_0 = cipher.evaluate_vectorized([plaintext_0])[0]
        ciphertext_1 = cipher.evaluate_vectorized([plaintext_1])[0]
        plaintext_2 = inverse.evaluate_vectorized([(ciphertext_0 ^ nabla).T])[0]
        plaintext_3 = inverse.evaluate_vectorized([(ciphertext_1 ^ nabla).T])[0]
        matches = np.all((plaintext_2 ^ plaintext_3) == delta.T, axis=1)
        if exclude_returning_quartets:
            matches &= np.any(plaintext_2 != plaintext_0.T, axis=1)
            matches &= np.any(plaintext_2 != plaintext_1.T, axis=1)
        count += int(np.count_nonzero(matches))
    return count


def _resolve_permutation_inverse(cipher, inverse_cipher, state_size):
    if inverse_cipher is None:
        try:
            inverse_cipher = cipher.cipher_inverse()
        except ValueError as exc:
            raise ValueError(
                "CLAASP cannot construct this permutation's inverse; supply inverse_cipher"
            ) from exc
    if (
        len(inverse_cipher.inputs) != 1
        or inverse_cipher.inputs_bit_size[0] != state_size
        or inverse_cipher.output_bit_size != state_size
    ):
        raise ValueError("inverse_cipher must have one input and the same state size")
    return inverse_cipher


def boomerang_checker_for_permutation(
    cipher, input_difference, output_difference, number_of_samples, state_size,
    seed=None, num_workers=1, exclude_returning_quartets=False, return_counts=False,
    inverse_cipher=None,
):
    """Measure a boomerang event on an invertible keyless permutation.

    The checker encrypts random pairs differing by input_difference, XORs
    output_difference into both outputs, decrypts them, and counts returned
    pairs with the original input difference. Set
    exclude_returning_quartets=True to omit two-point returns. Samples are
    processed in bounded vectorized batches, including within each worker.
    CLAASP can construct inverses for AsconSboxSigmaPermutation and
    KeccakInvertiblePermutation. The older KeccakSboxPermutation graph does
    not invert automatically; a caller can supply a compatible vectorized
    inverse using inverse_cipher.

    INPUT:

    - cipher -- keyless permutation with vectorized forward and inverse evaluation
    - input_difference -- integer input XOR difference
    - output_difference -- integer output XOR difference
    - number_of_samples -- positive number of random starting states
    - state_size -- permutation width in bits, divisible by eight
    - seed -- optional reproducible random seed
    - num_workers -- positive number of worker processes
    - exclude_returning_quartets -- omit two-point returns
    - return_counts -- return (successes, trials) instead of a probability
    - inverse_cipher -- optional explicit inverse when CLAASP cannot construct one

    OUTPUT:

    - The observed success probability, or integer success and trial counts.
      This is a sampled measurement; a zero count does not prove zero probability.

    A zero output difference is a control: every input pair returns.

    EXAMPLES::

        sage: from claasp.ciphers.permutations.ascon_sbox_sigma_permutation import AsconSboxSigmaPermutation
        sage: from claasp.cipher_modules.models.utils import boomerang_checker_for_permutation
        sage: ascon = AsconSboxSigmaPermutation(number_of_rounds=1)
        sage: boomerang_checker_for_permutation(ascon, 1, 0, 8, 320, seed=1, return_counts=True)
        (8, 8)
    """
    number_of_samples, state_size, num_workers = int(number_of_samples), int(state_size), int(num_workers)
    if number_of_samples <= 0 or num_workers <= 0:
        raise ValueError("number_of_samples and num_workers must be positive")
    if state_size <= 0 or state_size % 8:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)
    if len(cipher.inputs) != 1 or cipher.inputs_bit_size[0] != state_size or cipher.output_bit_size != state_size:
        raise ValueError("cipher must be a keyless permutation with the specified input and output size")
    input_difference, output_difference = int(input_difference), int(output_difference)
    if not (0 <= input_difference < 1 << state_size) or not (0 <= output_difference < 1 << state_size):
        raise ValueError("boomerang differences must fit in state_size bits")
    seed = None if seed is None else int(seed)
    inverse = _resolve_permutation_inverse(cipher, inverse_cipher, state_size)
    fixed_args = (
        cipher, inverse, input_difference, output_difference, state_size // 8,
        exclude_returning_quartets,
    )
    if num_workers > 1:
        count, total = _parallel_dispatch(
            _w_boomerang_permutation, fixed_args, number_of_samples,
            min(num_workers, number_of_samples), seed,
        )
    else:
        count, total = _w_boomerang_permutation(fixed_args + (number_of_samples, seed)), number_of_samples
    return (count, total) if return_counts else count / total


def differential_checker_permutation(
    cipher, input_difference, output_difference, number_of_samples, state_size, seed=None, num_workers=1
):
    """
    Verify experimentally differential distinguishers for permutations using the vectorized evaluator.

    INPUT:

    - ``cipher`` -- **Cipher object**; permutation instance providing ``evaluate_vectorized``
    - ``input_difference`` -- **integer**; input XOR difference
    - ``output_difference`` -- **integer**; expected output XOR difference
    - ``number_of_samples`` -- **integer**; number of random plaintext pairs
    - ``state_size`` -- **integer**; permutation state size in bits (must be multiple of 8)
    - ``seed`` -- **integer** (default: `None`); seed for reproducible random sampling
    - ``num_workers`` -- **integer** (default: `1`); number of parallel worker processes

    OUTPUT:

    - This method returns a **float**; the empirical probability weight ``log2(matches / number_of_samples)``,
      or ``-inf`` when no match is observed
    """
    if state_size % 8 != 0:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)
    num_bytes = int(state_size / 8)

    if num_workers > 1:
        total, n = _parallel_dispatch(
            _w_diff_perm,
            (cipher, input_difference, output_difference, num_bytes),
            number_of_samples, num_workers, seed,
        )
        return math.log(total / n, 2) if total else float("-inf")

    rng = np.random.default_rng(seed)
    input_difference_data = _repeat_input_difference(input_difference, number_of_samples, num_bytes)
    output_difference_data = _repeat_input_difference(output_difference, number_of_samples, num_bytes)
    plaintext1 = rng.integers(low=0, high=256, size=(num_bytes, number_of_samples), dtype=np.uint8)
    plaintext2 = plaintext1 ^ input_difference_data

    ciphertext1 = cipher.evaluate_vectorized([plaintext1])
    ciphertext2 = cipher.evaluate_vectorized([plaintext2])
    rows_all_true = np.all((ciphertext1[0] ^ ciphertext2[0] == output_difference_data.T), axis=1)
    total = np.count_nonzero(rows_all_true)

    total_prob_weight = math.log(total / number_of_samples, 2) if total else float("-inf")
    return total_prob_weight


def differential_truncated_checker_permutation(
    cipher, input_difference, output_difference, number_of_samples, state_size, seed=None, num_workers=1
):
    """
    Verify experimentally differential-truncated distinguishers for permutations.

    INPUT:

    - ``cipher`` -- **Cipher object**; permutation instance providing ``evaluate_vectorized``
    - ``input_difference`` -- **integer**; input XOR difference
    - ``output_difference`` -- **string**; truncated output pattern over ``{'0','1','?','2'}``
    - ``number_of_samples`` -- **integer**; number of random plaintext pairs
    - ``state_size`` -- **integer**; permutation state size in bits (must be multiple of 8)
    - ``seed`` -- **integer** (default: `None`); seed for reproducible random sampling
    - ``num_workers`` -- **integer** (default: `1`); number of parallel worker processes

    OUTPUT:

    - This method returns a **float**; the empirical probability weight, or ``-inf`` if no match is found
    """
    if state_size % 8 != 0:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)
    num_bytes = int(state_size / 8)

    if num_workers > 1:
        total, n = _parallel_dispatch(
            _w_diff_trunc_perm,
            (cipher, input_difference, output_difference, num_bytes),
            number_of_samples, num_workers, seed,
        )
        if total == 0:
            print(f"\nWARNING: No matches found out of {n} samples!")
            return float("-inf")
        return math.log(total / n, 2)

    rng = np.random.default_rng(seed)

    input_diff_data = _repeat_input_difference_msb(input_difference, number_of_samples, num_bytes)
    plaintext_data1 = rng.integers(low=0, high=256, size=(num_bytes, number_of_samples), dtype=np.uint8)
    plaintext_data2 = plaintext_data1 ^ input_diff_data

    ciphertext1 = cipher.evaluate_vectorized([plaintext_data1])
    ciphertext2 = cipher.evaluate_vectorized([plaintext_data2])
    diff_ciphertext = ciphertext1[0] ^ ciphertext2[0]

    bit_positions = _extract_bit_positions_msb(output_difference)
    known_bits = _extract_bits_msb(diff_ciphertext.T, bit_positions)
    np.set_printoptions(linewidth=400)

    filled_bits = np.array([int(output_difference[pos]) for pos in bit_positions], dtype=np.uint8)[:, np.newaxis]
    total = int(np.all(known_bits == filled_bits, axis=0).sum())

    if total == 0:
        print(f"\nWARNING: No matches found out of {number_of_samples} samples!")
        return float("-inf")

    prob_weight = math.log(total / number_of_samples, 2)
    return prob_weight


def differential_truncated_checker_single_key(
    cipher, input_difference, output_difference, number_of_samples, state_size, fixed_key, key_size, seed=None,
    num_workers=1
):
    """
    Verify experimentally differential-truncated distinguishers for block ciphers in the single-key scenario.

    INPUT:

    - ``cipher`` -- **Cipher object**; cipher instance providing ``evaluate_vectorized``
    - ``input_difference`` -- **integer**; input XOR difference
    - ``output_difference`` -- **string**; truncated output pattern over ``{'0','1','?','2'}``
    - ``number_of_samples`` -- **integer**; number of random plaintext pairs
    - ``state_size`` -- **integer**; block size in bits (must be multiple of 8)
    - ``fixed_key`` -- **integer**; fixed key value for the single-key scenario
    - ``key_size`` -- **integer**; key size in bits (must be multiple of 8)
    - ``seed`` -- **integer** (default: `None`); seed for reproducible random sampling
    - ``num_workers`` -- **integer** (default: `1`); number of parallel worker processes

    OUTPUT:

    - This method returns a **float**; the empirical probability weight ``log2(matches / number_of_samples)``
    """
    if state_size % 8 != 0:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)
    num_bytes = int(state_size / 8)
    key_num_bytes = int(key_size / 8)

    if num_workers > 1:
        total, n = _parallel_dispatch(
            _w_diff_trunc_sk,
            (cipher, input_difference, output_difference, num_bytes, key_num_bytes, fixed_key),
            number_of_samples, num_workers, seed,
        )
        if total == 0:
            return float("-inf")
        return math.log(total / n, 2)

    rng = np.random.default_rng(seed)

    fixed_key_data = _repeat_input_difference(fixed_key, number_of_samples, key_num_bytes)
    input_diff_data = _repeat_input_difference(input_difference, number_of_samples, num_bytes)
    plaintext_data1 = rng.integers(low=0, high=256, size=(num_bytes, number_of_samples), dtype=np.uint8)
    plaintext_data2 = plaintext_data1 ^ input_diff_data

    ciphertext1 = cipher.evaluate_vectorized([plaintext_data1, fixed_key_data])
    ciphertext2 = cipher.evaluate_vectorized([plaintext_data2, fixed_key_data])
    diff_ciphertext = ciphertext1[0] ^ ciphertext2[0]
    bit_positions = _extract_bit_positions_msb(output_difference)
    known_bits = _extract_bits_msb(diff_ciphertext.T, bit_positions)

    filled_bits = np.array([int(bit) for bit in output_difference if bit in ("0", "1")], dtype=np.uint8)[:, np.newaxis]
    total = int(np.all(known_bits == filled_bits, axis=0).sum())

    if total == 0:
        return float("-inf")
    prob_weight = math.log(total / number_of_samples, 2)
    return prob_weight


def shared_difference_paired_input_differential_checker_permutation(
    cipher, input_difference, output_difference, number_of_samples, state_size, seed=None, num_workers=1
):
    """
    Verify experimentally shared-difference paired-input differential distinguishers for permutations.

    INPUT:

    - ``cipher`` -- **Cipher object**; permutation instance providing ``evaluate_vectorized``
    - ``input_difference`` -- **integer**; paired input XOR difference
    - ``output_difference`` -- **integer**; expected paired output XOR difference
    - ``number_of_samples`` -- **integer**; number of sampled paired inputs
    - ``state_size`` -- **integer**; permutation state size in bits (must be multiple of 8)
    - ``seed`` -- **integer** (default: `None`); seed for reproducible random sampling
    - ``num_workers`` -- **integer** (default: `1`); number of parallel worker processes

    OUTPUT:

    - This method returns a **float**; the empirical probability weight ``log2(matches / number_of_samples)``
    """
    if state_size % 8 != 0:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)
    num_bytes = int(state_size / 8)

    if num_workers > 1:
        total, n = _parallel_dispatch(
            _w_sdpi_diff_perm,
            (cipher, input_difference, output_difference, num_bytes),
            number_of_samples, num_workers, seed,
        )
        return math.log(total / n, 2) if total else float("-inf")

    rng = np.random.default_rng(seed)
    input_difference_data = _repeat_input_difference(input_difference, number_of_samples, num_bytes)
    output_difference_data = _repeat_input_difference(output_difference, number_of_samples, num_bytes)
    plaintext1 = rng.integers(low=0, high=256, size=(num_bytes, number_of_samples), dtype=np.uint8)
    plaintext2 = plaintext1 ^ input_difference_data

    plaintext11 = rng.integers(low=0, high=256, size=(num_bytes, number_of_samples), dtype=np.uint8)
    plaintext22 = plaintext11 ^ input_difference_data

    ciphertext1 = cipher.evaluate_vectorized([plaintext1])
    ciphertext2 = cipher.evaluate_vectorized([plaintext2])

    ciphertext11 = cipher.evaluate_vectorized([plaintext11])
    ciphertext22 = cipher.evaluate_vectorized([plaintext22])

    rows_all_true = np.all(
        (ciphertext1[0] ^ ciphertext2[0] ^ ciphertext11[0] ^ ciphertext22[0] == output_difference_data.T), axis=1
    )
    total = np.count_nonzero(rows_all_true)

    total_prob_weight = math.log(total / number_of_samples, 2) if total else float("-inf")
    return total_prob_weight


def shared_difference_paired_input_differential_linear_checker_permutation(
    cipher, input_difference, output_mask, number_of_samples, state_size, seed=None, num_workers=1
):
    """
    Verify experimentally shared-difference paired-input differential-linear distinguishers for permutations.

    INPUT:

    - ``cipher`` -- **Cipher object**; permutation instance providing ``evaluate_vectorized``
    - ``input_difference`` -- **integer**; paired input XOR difference
    - ``output_mask`` -- **string**; output linear mask as a bitstring of length ``state_size``
    - ``number_of_samples`` -- **integer**; number of sampled paired inputs
    - ``state_size`` -- **integer**; permutation state size in bits (must be multiple of 8)
    - ``seed`` -- **integer** (default: `None`); seed for reproducible random sampling
    - ``num_workers`` -- **integer** (default: `1`); number of parallel worker processes

    OUTPUT:

    - This method returns a **float**; the empirical correlation in the interval ``[-1, 1]``
    """
    if state_size % 8 != 0:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)
    num_bytes = int(state_size / 8)

    if num_workers > 1:
        count, n = _parallel_dispatch(
            _w_sdpi_diff_linear_perm,
            (cipher, input_difference, output_mask, num_bytes),
            number_of_samples, num_workers, seed,
        )
        return 2 * count / n - 1.0

    rng = np.random.default_rng(seed)
    input_difference_data = _repeat_input_difference(input_difference, number_of_samples, num_bytes)
    bottom_ciphertext_final1 = rng.integers(low=0, high=256, size=(num_bytes, number_of_samples), dtype=np.uint8)
    bottom_ciphertext_final2 = rng.integers(low=0, high=256, size=(num_bytes, number_of_samples), dtype=np.uint8)
    plaintext1 = rng.integers(low=0, high=256, size=(num_bytes, number_of_samples), dtype=np.uint8)
    plaintext2 = plaintext1 ^ input_difference_data

    plaintext11 = rng.integers(low=0, high=256, size=(num_bytes, number_of_samples), dtype=np.uint8)
    plaintext22 = plaintext11 ^ input_difference_data

    ciphertext1 = cipher.evaluate_vectorized([bottom_ciphertext_final1, plaintext1])
    ciphertext2 = cipher.evaluate_vectorized([bottom_ciphertext_final1, plaintext2])

    ciphertext11 = cipher.evaluate_vectorized([bottom_ciphertext_final2, plaintext11])
    ciphertext22 = cipher.evaluate_vectorized([bottom_ciphertext_final2, plaintext22])

    ciphertext3 = ciphertext1[0] ^ ciphertext2[0] ^ ciphertext11[0] ^ ciphertext22[0]
    bit_positions_ciphertext = _extract_bit_positions_msb(output_mask, ("1",))
    ccc = _extract_bits_msb(ciphertext3.T, bit_positions_ciphertext)
    parities = np.bitwise_xor.reduce(ccc, axis=0)
    count = np.count_nonzero(parities == 0)
    corr = 2 * count / number_of_samples * 1.0 - 1
    return corr


def _sample_truncated_difference_from_string(pattern, num_samples, state_size, rng):
    """
    Build a (state_size // 8, num_samples) uint8 matrix with per-sample input differences
    that satisfy the truncated pattern.

    Pattern is a string of length = state_size over {'0','1','2','?'}:
      - '0' or '1': fixed bit value
      - '2' or '?': unconstrained (random)

    Bit index 0 corresponds to the MSB of the state (MSB-first ordering).

    Bits are packed into bytes using big-endian order, i.e., index 0 becomes
    the MSB of byte 0.

    Returns:
        A (state_size // 8, num_samples) array of dtype uint8.
    """
    if len(pattern) != state_size:
        raise ValueError(f"pattern length ({len(pattern)}) must equal state_size ({state_size}).")
    if any(c not in ('0','1','2','?') for c in pattern):
        raise ValueError("pattern may only contain '0', '1', '2', or '?'.")

    if state_size % 8 != 0:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)

    # Fixed positions & values (MSB-first indexing)
    indices = np.arange(state_size)
    fixed_mask = np.array([ch in ('0', '1') for ch in pattern], dtype=bool)
    fixed_pos = indices[fixed_mask]
    fixed_vals = np.array([int(ch) for ch in pattern if ch in ('0', '1')], dtype=np.uint8)

    # Generate random bits for all positions, then overwrite fixed ones
    bits = rng.integers(0, 2, size=(num_samples, state_size), dtype=np.uint8)
    if fixed_pos.size:
        bits[:, fixed_pos] = fixed_vals  # broadcast per column

    # Pack bit rows into bytes (big-endian: position 0 = MSB of byte 0)
    input_diff_samples = np.packbits(bits, axis=1, bitorder='big')

    return input_diff_samples.T


def differential_truncated_checker_permutation_input_and_output_truncated(
    cipher,
    input_trunc_diff,
    output_trunc_diff,
    number_of_samples,
    state_size,
    seed=None,
    num_workers=1,
):
    """
    Verify experimentally differential-truncated distinguishers for permutations with truncated input and output.

    INPUT:

    - ``cipher`` -- **Cipher object**; permutation instance providing ``evaluate_vectorized``
    - ``input_trunc_diff`` -- **string**; input truncated pattern over ``{'0','1','2','?'}``
    - ``output_trunc_diff`` -- **string**; output truncated pattern over ``{'0','1','2','?'}``
    - ``number_of_samples`` -- **integer**; number of random plaintext pairs
    - ``state_size`` -- **integer**; permutation state size in bits (must be multiple of 8)
    - ``seed`` -- **integer** (default: `None`); seed for reproducible random sampling
    - ``num_workers`` -- **integer** (default: `1`); number of parallel worker processes

    OUTPUT:

    - This method returns a **float**; the empirical probability weight, or ``-inf`` if no match is found
    """
    if state_size % 8 != 0:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)
    if len(input_trunc_diff) != state_size or len(output_trunc_diff) != state_size:
        raise ValueError("Both truncated differences must have length == state_size.")

    num_bytes = state_size // 8

    if num_workers > 1:
        total, n = _parallel_dispatch(
            _w_diff_trunc_perm_io,
            (cipher, input_trunc_diff, output_trunc_diff, state_size, num_bytes),
            number_of_samples, num_workers, seed,
        )
        if total == 0:
            return float("-inf")
        return math.log(total / n, 2)

    rng = np.random.default_rng(seed)

    plaintext_data1 = rng.integers(low=0, high=256, size=(num_bytes, number_of_samples), dtype=np.uint8)
    input_mask = _sample_truncated_difference_from_string(input_trunc_diff, number_of_samples, state_size, rng)
    plaintext_data2 = plaintext_data1 ^ input_mask

    ciphertext1 = cipher.evaluate_vectorized([plaintext_data1])[0]
    ciphertext2 = cipher.evaluate_vectorized([plaintext_data2])[0]

    diff_ciphertext = ciphertext1 ^ ciphertext2

    bit_positions = _extract_bit_positions_msb(output_trunc_diff)
    if len(bit_positions) == 0:
        total = number_of_samples
    else:
        known_bits = _extract_bits_msb(diff_ciphertext.T, bit_positions)
        filled_bits = np.array([int(output_trunc_diff[pos]) for pos in bit_positions], dtype=np.uint8)[:, None]
        matches = np.all(known_bits == filled_bits, axis=0)
        total = int(matches.sum())

    if total == 0:
        return float("-inf")
    prob_weight = math.log(total / number_of_samples, 2)
    return prob_weight


def truncated_differential_linear_checker_permutation(
    cipher,
    input_trunc_diff,
    output_mask,
    number_of_samples,
    state_size,
    seed=None,
    num_workers=1,
):
    """
    Verify experimentally truncated-differential-linear distinguishers for permutations.

    INPUT:

    - ``cipher`` -- **Cipher object**; permutation instance providing ``evaluate_vectorized``
    - ``input_trunc_diff`` -- **string**; input truncated pattern over ``{'0','1','2','?'}``
    - ``output_mask`` -- **string**; output linear mask as a bitstring of length ``state_size``
    - ``number_of_samples`` -- **integer**; number of random plaintext pairs
    - ``state_size`` -- **integer**; permutation state size in bits (must be multiple of 8)
    - ``seed`` -- **integer** (default: `None`); seed for reproducible random sampling
    - ``num_workers`` -- **integer** (default: `1`); number of parallel worker processes

    OUTPUT:

    - This method returns a **float**; the empirical correlation in the interval ``[-1, 1]``
    """
    if state_size % 8 != 0:
        raise ValueError(STATE_SIZE_MULTIPLE_OF_8_ERROR)
    if len(input_trunc_diff) != state_size or len(output_mask) != state_size:
        raise ValueError("Both truncated differences must have length == state_size.")

    num_bytes = state_size // 8

    if num_workers > 1:
        count, n = _parallel_dispatch(
            _w_trunc_diff_linear_perm,
            (cipher, input_trunc_diff, output_mask, state_size, num_bytes),
            number_of_samples, num_workers, seed,
        )
        return 2 * count / n - 1.0

    rng = np.random.default_rng(seed)

    plaintext_data1 = rng.integers(low=0, high=256, size=(num_bytes, number_of_samples), dtype=np.uint8)
    input_mask = _sample_truncated_difference_from_string(input_trunc_diff, number_of_samples, state_size, rng)
    plaintext_data2 = plaintext_data1 ^ input_mask

    ciphertext1 = cipher.evaluate_vectorized([plaintext_data1])
    ciphertext2 = cipher.evaluate_vectorized([plaintext_data2])

    ciphertext3 = ciphertext1[0] ^ ciphertext2[0]
    bit_positions_ciphertext = _extract_bit_positions_msb(output_mask, ("1",))
    ccc = _extract_bits_msb(ciphertext3.T, bit_positions_ciphertext)
    parities = np.bitwise_xor.reduce(ccc, axis=0)
    count = np.count_nonzero(parities == 0)
    corr = 2 * count / number_of_samples * 1.0 - 1
    return corr
