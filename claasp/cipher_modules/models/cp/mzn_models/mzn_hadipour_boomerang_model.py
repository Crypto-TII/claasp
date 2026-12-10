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

import math
import secrets
import time
from copy import deepcopy
from datetime import timedelta
from decimal import Decimal, InvalidOperation
from hashlib import sha256
from operator import index
from types import SimpleNamespace

from minizinc import Instance, Model, Solver, Status

from claasp.cipher_modules.graph_normalization import binary_modadd_copy
from claasp.cipher_modules.models.cp.minizinc_utils.mzn_approx_logarithm_predicate import (
    get_approx_logarithm_operation,
)
from claasp.cipher_modules.models.cp.minizinc_utils.mzn_bct_predicates import (
    get_bct_operations,
)
from claasp.cipher_modules.models.cp.minizinc_utils.mzn_boomerang_value_constraints import (
    build_boomerang_value_constraints,
)
from claasp.cipher_modules.models.cp.minizinc_utils.mzn_ebct_predicates import (
    get_ebct_operations,
)
from claasp.cipher_modules.models.cp.minizinc_utils.mzn_evaluation_bct_predicate import (
    get_evaluation_bct_operations,
)
from claasp.cipher_modules.models.cp.minizinc_utils.mzn_evaluation_ebct_predicate import (
    get_evaluation_ebct_operations,
)
from claasp.cipher_modules.models.cp.minizinc_utils.mzn_evaluation_lbct_predicate import (
    get_evaluation_lbct_operations,
)
from claasp.cipher_modules.models.cp.minizinc_utils.mzn_evaluation_ubct_predicate import (
    get_evaluation_ubct_operations,
)
from claasp.cipher_modules.models.cp.minizinc_utils.mzn_lbct_predicates import (
    get_lbct_operations,
)
from claasp.cipher_modules.models.cp.minizinc_utils.mzn_sbox_switch_tables import (
    minizinc_sbox_switch_table,
)
from claasp.cipher_modules.models.cp.minizinc_utils.mzn_ubct_predicates import (
    get_ubct_operations,
)
from claasp.cipher_modules.models.cp.mzn_model import MznModel
from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model import (
    update_and_or_ddt_valid_probabilities,
)
from claasp.cipher_modules.models.cp.solvers import GECODE, SOLVER_DEFAULT
from claasp.cipher_modules.models.utils import convert_solver_solution_to_dictionary
from claasp.name_mappings import (
    CONSTANT,
    INPUT_KEY,
    INPUT_PLAINTEXT,
    SBOX,
    WORD_OPERATION,
)

_UPPER = "upper"
_LOWER = "lower"
_UPPER_PREFIX = _UPPER + "_"
_LOWER_PREFIX = _LOWER + "_"
_MODEL_TYPE = "boomerang"
_MODULAR_OPERATIONS = ("MODADD", "MODSUB")
_UPPER_WEIGHT_LABEL = "Upper weight"
_MIDDLE_WEIGHT_LABEL = "Middle weight"
_LOWER_WEIGHT_LABEL = "Lower weight"
_TRAIL_WEIGHT_LABEL = "Trail weight"

_SWITCH_PREDICATES = {
    "bct": (get_bct_operations, get_evaluation_bct_operations),
    "ubct": (get_ubct_operations, get_evaluation_ubct_operations),
    "lbct": (get_lbct_operations, get_evaluation_lbct_operations),
    "ebct": (get_ebct_operations, get_evaluation_ebct_operations),
}


def _probability_from_weight(weight):
    """Convert a bit weight without representing float underflow as zero."""
    return 2 ** -weight if math.isfinite(weight) and weight <= 1074 else None


def _boomerang_probability_factors(weights, middle_model):
    factors = {
        "p": _probability_from_weight(weights[_UPPER_WEIGHT_LABEL]),
        "q": _probability_from_weight(weights[_LOWER_WEIGHT_LABEL]),
        "r": None,
        "p_squared_q_squared_r": None,
        "log2_p_squared_q_squared_r": None,
        "kind": "middle_probability_unavailable",
    }
    if middle_model == "local":
        factors["r"] = _probability_from_weight(weights[_MIDDLE_WEIGHT_LABEL])
        factors["p_squared_q_squared_r"] = _probability_from_weight(
            weights[_TRAIL_WEIGHT_LABEL]
        )
        factors["log2_p_squared_q_squared_r"] = -weights[_TRAIL_WEIGHT_LABEL]
        factors["kind"] = "local_characteristic_estimate"
        if None in (
            factors["p"], factors["q"], factors["r"],
            factors["p_squared_q_squared_r"],
        ):
            factors["reason"] = "below_float_range; use the bit weights"
    return factors


def _subseed(seed, position):
    """Derive distinct reproducible per-key seeds, or use OS entropy."""
    if seed is None:
        return secrets.randbits(64)
    material = f"claasp-boomerang-subseed:{int(seed)}:{position}".encode()
    return int.from_bytes(sha256(material).digest()[:8], "big")


class MznHadipourBoomerangModel(MznModel):
    """Search single-key boomerang characteristics of ARX, AND, and S-box ciphers.

    The cipher is split into E0, Em, E1. Upper differences propagate through
    E0 and Em; lower differences are constrained by their output through E1 and Em.
    The upper and lower characteristics use forward component equations: fixing the lower output is
    equivalent to backward propagation, without constructing an inverse graph.
    BCT/UBCT/LBCT/EBCT constraints connect the two characteristics in Em.
    Exact-middle mode replaces local middle tables by four complete executions;
    its weight contains only the outer differential weights.
    Block-cipher key inputs have zero differences. For permutation models
    such as ChaCha, use ``fixed_values`` to fix the constant/key portion of
    the state when targeting a particular stream-cipher setting.

    A named plaintext input is placed first in an internal copy. This supports
    key-first descriptions such as CHAM without changing the supplied cipher.
    Exact-middle mode also supports two-input OR differential constraints, using the
    same DDT as AND. It also supports S-box differential constraints in the upper
    and lower characteristics.
    Their DDT weights use CLAASP's rounded centibit scale and rank retained
    characteristics; they are not full external probabilities. Local S-box
    switches use exact local BCT, UBCT, LBCT, and EBCT quartet counts for
    bijective S-boxes of at most eight bits. Their centibit weights estimate
    a characteristic under the same local independence assumptions as the
    other switch predicates.

    The local-middle objective is
    ``2 * upper_weight + middle_weight + 2 * lower_weight``.
    A solved candidate reports ``boomerang_probability_factors`` with
    ``p = 2^-upper_weight``, ``q = 2^-lower_weight``,
    ``r = 2^-middle_weight``, and ``p_squared_q_squared_r``. These are
    characteristic estimates, not a measured full-cipher probability.
    Exact-middle mode reports ``p`` and ``q`` but leaves ``r`` and the
    product as ``None``, because a quartet witness does not determine the
    middle connection probability. If a local estimate is too small for a
    Python float, its value is ``None``; the reported log2 product and bit
    weights retain its magnitude.
    It is a characteristic estimate under the usual independence assumptions,
    not the sum of all characteristics with the same external differences.
    Component ``weight`` entries are raw differential weights in each characteristic;
    the overlap is accounted for by ``middle_weight``, so summing component
    weights does not give the objective.
    Local-middle switch compatibility is imposed component by component. Valid boomerangs
    relying on cancellation between nonlinear terms combined by XOR may be
    excluded. Local table products also retain independence assumptions; they
    are not a proof of compatibility across the entire cipher.
    Modular connectivity restricts half-size transitions to half the word size,
    a search heuristic. The logarithm approximation saturates at 32 bits for
    probabilities at most 0.001021453702391378; its precision is not 0.01 bits.
    Modular-addition switch probabilities use the piecewise approximation in
    :func:`get_approx_logarithm_operation`; optimality refers to that model.

    References: Cid et al., *Boomerang Connectivity Table*, EUROCRYPT 2018,
    https://doi.org/10.1007/978-3-319-78375-8_22; Wang, Wang and Sun,
    *SAT-aided Automatic Search of Boomerang Distinguishers for ARX Ciphers*,
    ToSC 2023(1), https://doi.org/10.46586/tosc.v2023.i1.152-191; and
    Boukerrou et al., *On the Feistel Counterpart of the Boomerang Connectivity
    Table: Introduction and Analysis of the FBCT*, ToSC 2020(1),
    https://doi.org/10.13154/tosc.v2020.i1.331-362; and Yu and Teh,
    *Revisiting boomerang attacks on lightweight ARX and AND-RX ciphers with
    applications to KATAN, SIMON and CHAM*, JISA 89 (2025),
    https://doi.org/10.1016/j.jisa.2024.103950.

    INPUT:

    - ``cipher`` -- CLAASP cipher; local switches support two-input
      MODADD/MODSUB and AND, plus bijective S-boxes of up to eight input bits.
      Exact-middle mode also supports two-input OR constraints and middle
      components with exact CP encoders.
    - ``boomerang_structure`` -- dictionary containing nonnegative integer
      ``top_part_number_of_rounds``, positive ``middle_part_number_of_rounds``,
      and nonnegative ``bottom_part_number_of_rounds``. Their sum must equal
      ``cipher.number_of_rounds``. The upper and lower characteristics may have zero rounds.

    - ``enforce_value_compatibility`` -- bool (default: False). If True, add
      four exact forward executions sharing the actual master key and all other
      non-data inputs. SAT results include endpoint ``quartet_values`` that can
      be replayed with the original cipher, and ``value_compatibility`` equals
      ``'full_cipher'``. This certifies a retained quartet's existence, not its
      probability. It intersects the restricted local search space and can be
      substantially more expensive. The named plaintext is the data input;
      otherwise the first input is used as the state. Every original component
      must have an exact CP model. Fix actual
      input values through IDs such as ``quartet_0_key`` in ``fixed_values``.
      Other executions share the same non-data inputs automatically.
      Permutation key/constant words inside the first input must be fixed
      explicitly in each execution for a restricted oracle setting.
      All-solution enumeration is not supported in this mode: it would enumerate
      value witnesses instead of distinct difference trails.

    - ``middle_model`` -- ``'local'`` (default) retains componentwise switches.
      ``'exact'`` omits all middle difference propagation and local switch tables
      and enables four exact executions. This admits cancellation between middle
      components. Only the outer characteristics and external differences are
      retained. The objective is twice the sum of outer differential weights,
      an ordering heuristic, not a probability estimate. Results identify it as
      ``weight_type='outer_characteristic_weight'`` and set ``middle_weight=None``. Returned
      ``retained_difference_bits`` identifies physically anchored component bits;
      unretained auxiliary differences are omitted from ``components_values``.
      Fixing such auxiliary bits raises ValueError. Exact middle components need
      value encoders but do not need differential or connectivity encoders.

    - ``exclude_returning_quartets`` -- bool (default: False). If True, enable
      exact value compatibility and require ``X0 != X3``. Since both external
      differences are nonzero, all four plaintexts are then distinct. This
      excludes returning two-point quartets and certifies existence of a
      nondegenerate quartet, not its probability. Value-mode results record
      this option as ``exclude_returning_quartets``. Enumeration is unavailable
      with the value layer, including when enabled through this option.

    - ``fixed_parameters`` -- optional dictionary of actual non-data input
      values, for example ``{'key': 0}``. Names refer to the original graph.
      Values must fit their input widths; plaintext cannot be fixed here. This
      enables the exact value layer and holds these parameters equal to the
      specified values in all four executions. Difference constraints still
      describe XOR differences. A result for a chosen key does not establish
      an all-key or uniformly averaged probability.

    OUTPUT: a model. Construction does not change ``cipher`` or write files.

    EXAMPLES::

        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
        sage: structure = dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1)
        sage: model = MznHadipourBoomerangModel(SpeckBlockCipher(number_of_rounds=3), structure)
        sage: model.build_hadipour_boomerang_model(weight=4)
        sage: 'constraint weight = 400;' in model.model_constraints
        True
        sage: result = model.find_one_boomerang_trail(solver_name='gecode', timeout_in_seconds=3)  # optional - minizinc
        sage: exact = MznHadipourBoomerangModel(SpeckBlockCipher(number_of_rounds=3), structure, enforce_value_compatibility=True)
        sage: exact.build_hadipour_boomerang_model(weight=None)
        sage: 'quartet_0_key' in exact.assemble_model()
        True
        sage: joint = MznHadipourBoomerangModel(SpeckBlockCipher(number_of_rounds=3), structure, middle_model='exact')
        sage: joint.build_hadipour_boomerang_model(weight=None)
        sage: joint.enforce_value_compatibility
        True
        sage: proper = MznHadipourBoomerangModel(SpeckBlockCipher(number_of_rounds=3), structure, exclude_returning_quartets=True)
        sage: proper.enforce_value_compatibility, proper.exclude_returning_quartets
        (True, True)
        sage: fixed = MznHadipourBoomerangModel(SpeckBlockCipher(number_of_rounds=3), structure, middle_model='exact', fixed_parameters={'key': 0})
        sage: fixed.fixed_parameters
        {'key': 0}

    """

    def __init__(
        self,
        cipher,
        boomerang_structure,
        enforce_value_compatibility=False,
        middle_model="local",
        exclude_returning_quartets=False,
        fixed_parameters=None,
    ):
        if middle_model not in ("local", "exact"):
            raise ValueError("middle_model must be local or exact")
        self.middle_model = middle_model
        self.fixed_parameters = self._validate_fixed_parameters(cipher, fixed_parameters)
        self._value_difference_bits = {}
        if not isinstance(enforce_value_compatibility, bool):
            raise ValueError("enforce_value_compatibility must be a boolean")
        if not isinstance(exclude_returning_quartets, bool):
            raise ValueError("exclude_returning_quartets must be a boolean")
        self.exclude_returning_quartets = exclude_returning_quartets
        self.enforce_value_compatibility = (
            enforce_value_compatibility
            or middle_model == "exact"
            or exclude_returning_quartets
            or bool(self.fixed_parameters)
        )
        self._value_witness_names = []
        self._native_counter_cache = None
        self._differential_counters = {}
        keys = (
            "top_part_number_of_rounds",
            "middle_part_number_of_rounds",
            "bottom_part_number_of_rounds",
        )
        if set(boomerang_structure) != set(keys):
            raise ValueError(
                "boomerang_structure must specify top, middle and bottom round counts"
            )
        try:
            counts = [index(boomerang_structure[key]) for key in keys]
        except TypeError as exc:
            raise ValueError("Round counts must be nonnegative integers") from exc
        if any(isinstance(boomerang_structure[key], bool) for key in keys) or any(
            n < 0 for n in counts
        ):
            raise ValueError("Round counts must be nonnegative integers")
        if counts[1] == 0 or sum(counts) != cipher.number_of_rounds:
            raise ValueError(
                "The middle must be nonempty and round counts must sum to the cipher rounds"
            )
        self.boomerang_structure = dict(zip(keys, counts))
        (
            self.top_part_number_of_rounds,
            self.middle_part_number_of_rounds,
            self.bottom_part_number_of_rounds,
        ) = counts
        self.original_cipher = self._data_first_copy(cipher)
        unified = self._unify_cipher(self.original_cipher)
        super().__init__(unified)
        self.c_upper = self.c_lower = 0
        self._middle_probabilities = {}

    def _measure_boomerang(self, trail, trials, key, seed, fixed_input_bits,
                           exclude_returning_quartets, inverse_cipher, include_trail):
        """Run the shared quartet event and format its public measurements."""
        started = time.perf_counter()
        from claasp.cipher_modules.models.candidate_validation import (
            _prepare_characteristic_request,
            validate_boomerang_trail,
        )

        if trail.get("model_type") != _MODEL_TYPE:
            raise ValueError("Expected a solved boomerang trail")
        if trials != "exhaustive":
            trials = int(trials)
        if key is not None:
            key = int(key)
        if seed is not None:
            seed = int(seed)
        _prepare_characteristic_request(self.original_cipher, trail, trials, key, seed)
        options = {
            "fixed_key": key, "seed": seed,
            "exclude_returning_quartets": exclude_returning_quartets,
            "inverse_cipher": inverse_cipher,
        }
        measured = validate_boomerang_trail(
            self.original_cipher, trail, trials,
            fixed_input_bits=fixed_input_bits, include_trail=include_trail, **options,
        )
        measured["input_pair_difference"] = measured.pop("input_difference")
        measured["output_cross_pair_difference"] = measured.pop("output_difference")
        measured["elapsed_seconds"] = time.perf_counter() - started
        return measured

    def _measure_native_differential(
        self, input_pair_difference, output_cross_pair_difference, trials,
        seed, key, exclude_returning_quartets,
    ):
        """Count the external quartet with a cached CLAASP-generated C++ circuit."""
        from claasp.cipher_modules.models.candidate_validation import (
            _boomerang_baseline,
            _boomerang_measurement,
        )
        from claasp.cipher_modules.models.native_boomerang_counter import NativeCounter

        alpha = int(input_pair_difference)
        beta = int(output_cross_pair_difference)
        if self._native_counter_cache is None:
            self._native_counter_cache = NativeCounter(self.original_cipher)
        fixed = {INPUT_KEY: int(key)} if key is not None else None
        count = self._native_counter_cache.count(
            alpha, beta, trials=int(trials), seed=0 if seed is None else int(seed),
            fixed_parameters=fixed,
        )
        hits = (count["nondegenerate_hits"] if exclude_returning_quartets
                else count["full_hits"])
        result = {
            "input_pair_difference": alpha,
            "output_cross_pair_difference": beta,
            "trials": count["trials"],
            "sampling": ("random_plaintexts" if key is not None
                         or INPUT_KEY not in self.original_cipher.inputs
                         else "random_keys_and_plaintexts"),
            "fixed_key": key,
            "seed": count["seed"],
            "fixed_input_bits": None,
            "exclude_returning_quartets": exclude_returning_quartets,
            "differential": _boomerang_measurement(hits, count["trials"], False),
            "full_quartets": count["full_hits"],
            "nondegenerate_quartets": count["nondegenerate_hits"],
            "returning_quartets": count["returning_hits"],
            "native_counter": count,
        }
        baseline = _boomerang_baseline(
            alpha, beta, 1 << self._native_counter_cache.width,
            exclude_returning_quartets,
        )
        if baseline is not None:
            result["random_permutation_baseline_probability"] = baseline[1]
            result["differential_advantage_over_baseline"] = (
                result["differential"]["probability"] - baseline[1]
            )
        return result

    def measure_boomerang_differential(
        self, input_pair_difference, output_cross_pair_difference, trials,
        seed=0, fixed_key=None, exclude_returning_quartets=False,
        evaluator="numpy", batch_size=None,
    ):
        """Measure an external boomerang event with NumPy or CUDA.

        A fixed ``fixed_key`` samples plaintexts under that master key; omit
        it to sample a fresh uniform key on every trial of a block cipher.
        Keyless permutations require no key. ``evaluator='numpy'`` is the
        default reference path. ``evaluator='cuda'`` uses the fused quartet
        kernel from :class:`CudaBoomerangCounter`, with one compilation per
        cipher and batch size. ``evaluator='native'`` retains the C++ sampler.
        Each evaluator samples its own documented seeded stream; probabilities
        are comparable, but equal seeds need not select equal plaintexts.
        This method measures the endpoint event, not an internal trail.

        The result contains full and nondegenerate counts, a selected-event
        probability, the raw counter output, and separate compilation and
        sampling times. For CUDA, a positive witness is independently replayed
        through CLAASP's C evaluator.
        """
        from claasp.cipher_modules.models.candidate_validation import (
            _boomerang_baseline, _boomerang_measurement,
        )

        started = time.perf_counter()
        cipher = self.original_cipher
        keyed = INPUT_KEY in cipher.inputs
        if fixed_key is not None and not keyed:
            raise ValueError("A keyless permutation has no fixed_key")
        if self.fixed_parameters:
            raise ValueError("This measurement requires no model fixed parameters")
        choices = {"numpy", "cuda", "native"}
        if evaluator not in choices:
            raise ValueError(f"evaluator must be one of {sorted(choices)}")
        if batch_size is None:
            batch_size = (1 << 14) if evaluator == "numpy" else (1 << 20)
        if evaluator == "native" and batch_size != 1 << 20:
            raise ValueError("The native evaluator has no batch_size option")
        cache_key = (evaluator, batch_size)
        cold = cache_key not in self._differential_counters
        if cold:
            if evaluator == "numpy":
                from claasp.cipher_modules.models.numpy_boomerang_counter import NumpyBoomerangCounter
                counter = NumpyBoomerangCounter(cipher, batch_size=batch_size)
            elif evaluator == "cuda":
                from claasp.cipher_modules.models.cuda_boomerang_counter import CudaBoomerangCounter
                counter = CudaBoomerangCounter(cipher, batch_size=batch_size)
            else:
                from claasp.cipher_modules.models.native_boomerang_counter import NativeCounter
                counter = NativeCounter(cipher)
            self._differential_counters[cache_key] = counter
        counter = self._differential_counters[cache_key]
        fixed = {INPUT_KEY: int(fixed_key)} if fixed_key is not None else None
        counting_started = time.perf_counter()
        raw = counter.count(
            int(input_pair_difference), int(output_cross_pair_difference),
            trials=int(trials), seed=int(seed), fixed_parameters=fixed,
        )
        counted = time.perf_counter()
        hits = (raw["nondegenerate_hits"] if exclude_returning_quartets
                else raw["full_hits"])
        probability = _boomerang_measurement(hits, raw["trials"], False)
        baseline = _boomerang_baseline(
            int(input_pair_difference), int(output_cross_pair_difference),
            1 << counter.width, exclude_returning_quartets,
        )
        compilation = raw["compiler"].get(
            "quartet_compile_seconds", raw["compiler"].get("compile_seconds", 0.0)
        )
        compilation = compilation if cold else 0.0
        setup = max(0.0, counting_started - started - compilation)
        verification = max(0.0, counted - counting_started - raw["sampling_seconds"])
        result = {
            "input_pair_difference": int(input_pair_difference),
            "output_cross_pair_difference": int(output_cross_pair_difference),
            "trials": raw["trials"], "seed": raw["seed"],
            "fixed_key": fixed_key,
            "sampling": "random_plaintexts" if fixed_key is not None or not keyed
                        else "random_keys_and_plaintexts",
            "evaluator": evaluator,
            "exclude_returning_quartets": exclude_returning_quartets,
            "differential": probability,
            "full_quartets": raw["full_hits"],
            "nondegenerate_quartets": raw["nondegenerate_hits"],
            "returning_quartets": raw["returning_hits"],
            "compile_seconds": compilation,
            "setup_seconds": setup,
            "sampling_seconds": raw["sampling_seconds"],
            "verification_seconds": verification,
            "elapsed_seconds": time.perf_counter() - started,
            "counter": raw,
        }
        if baseline is not None:
            result["random_permutation_baseline_probability"] = baseline[1]
            result["differential_advantage_over_baseline"] = probability["probability"] - baseline[1]
        return result

    def _endpoint_trail(self, input_pair_difference, output_cross_pair_difference):
        """Build a trail retaining only the two specified endpoint differences."""
        from claasp.cipher_modules.models.candidate_validation import _data_input
        from claasp.name_mappings import CIPHER_OUTPUT

        cipher = self.original_cipher
        alpha, beta = int(input_pair_difference), int(output_cross_pair_difference)
        data = _data_input(cipher)
        width = cipher.inputs_bit_size[cipher.inputs.index(data)]
        if not 0 <= alpha < 1 << width or not 0 <= beta < 1 << cipher.output_bit_size:
            raise ValueError("Boomerang differences do not fit the cipher widths")
        output = next(component.id for component in reversed(cipher.all_components())
                      if component.type == CIPHER_OUTPUT)
        return {"model_type": _MODEL_TYPE, "components_values": {
            f"upper_{data}": {"value": hex(alpha)},
            f"lower_{output}": {"value": hex(beta)},
        }}

    def _require_key_mode(self, keyed):
        """Reject a keyed operation on a permutation or vice versa."""
        from claasp.name_mappings import INPUT_KEY

        if (INPUT_KEY in self.original_cipher.inputs) != keyed:
            raise ValueError("This method requires a keyed cipher" if keyed
                             else "This method requires a keyless permutation")

    def validate_boomerang_trail_for_fixed_key(
        self, trail, key, trials, seed=None, fixed_input_bits=None,
        exclude_returning_quartets=False, inverse_cipher=None,
    ):
        """Sample the boomerang differential and retained trail for one key.

        ``trail`` is a solved boomerang search result; ``key`` is the fixed
        master key; ``trials`` is a positive sample count or ``'exhaustive'``
        for at most 16 free input bits. ``seed`` reproduces sampling.
        ``fixed_input_bits`` is an optional ``mask``/``value``/``scope`` dict;
        scope is ``'initial_pair'`` or ``'quartet'``. The optional inverse
        overrides CLAASP's automatic inverse. Set
        ``exclude_returning_quartets`` to discard two-point returns.
        The result has ``differential`` and ``trail`` counts and probabilities,
        and ``elapsed_seconds`` for the shared validation run.
        These are sampled fixed-key quantities, not an all-key guarantee.
        See Kidmose and Tiessen, ToSC 2022, DOI 10.46586/tosc.v2022.i1.88-109.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: cipher = SpeckBlockCipher(block_bit_size=16, key_bit_size=32, number_of_rounds=2)
            sage: model = MznHadipourBoomerangModel(cipher, {'top_part_number_of_rounds': 0, 'middle_part_number_of_rounds': 1, 'bottom_part_number_of_rounds': 1})
            sage: output = next(c.id for c in cipher.all_components() if c.type == 'cipher_output')
            sage: trail = {'model_type': 'boomerang', 'components_values': {'upper_plaintext': {'value': '0x1'}, f'lower_{output}': {'value': '0x63e'}}}
            sage: result = model.validate_boomerang_trail_for_fixed_key(trail, key=0, trials=8, seed=1)
            sage: result['trail']['successes'] == result['differential']['successes']
            True
        """
        self._require_key_mode(True)
        return self._measure_boomerang(
            trail, trials, key, seed, fixed_input_bits,
            exclude_returning_quartets, inverse_cipher, True,
        )

    def validate_boomerang_trail_for_permutation(
        self, trail, trials, seed=None, fixed_input_bits=None,
        exclude_returning_quartets=False, inverse_cipher=None,
    ):
        """Measure a keyless permutation's endpoint event and retained trail.

        Arguments and result follow :meth:`validate_boomerang_trail_for_fixed_key`,
        except that no key is supplied. ``fixed_input_bits`` constrains the
        permutation input using an explicit mask, value and scope.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: from claasp.cipher import Cipher
            sage: toy = Cipher('tiny', 'permutation', ['plaintext'], [4], 4)
            sage: toy.add_round()
            sage: _ = toy.add_cipher_output_component(['plaintext'], [list(range(4))], 4)
            sage: model = MznHadipourBoomerangModel(toy, {'top_part_number_of_rounds': 0, 'middle_part_number_of_rounds': 1, 'bottom_part_number_of_rounds': 0})
            sage: trail = {'model_type': 'boomerang', 'components_values': {'upper_plaintext': {'value': '0x1'}, 'lower_cipher_output_0_0': {'value': '0x1'}}}
            sage: model.validate_boomerang_trail_for_permutation(trail, 'exhaustive')['trail']['successes']
            16
        """
        self._require_key_mode(False)
        return self._measure_boomerang(
            trail, trials, None, seed, fixed_input_bits,
            exclude_returning_quartets, inverse_cipher, True,
        )

    def measure_boomerang_differential_for_fixed_key(
        self, input_pair_difference, output_cross_pair_difference, key, trials,
        seed=None, fixed_input_bits=None, exclude_returning_quartets=False,
        inverse_cipher=None, backend="python",
    ):
        """Measure only the boomerang endpoint event for one fixed master key.

        Differences are integers at the plaintext pair and crossed ciphertext
        pair. Other arguments follow :meth:`validate_boomerang_trail_for_fixed_key`.
        The result contains ``differential`` counts, not a trail count.
        ``backend='native'`` uses a compiled 64-lane value evaluator generated
        from the CLAASP graph and its inverse. It supports sampled positive
        differences and fixed keys but not ``fixed_input_bits`` or a supplied
        inverse. The native sampler uses MT19937-64, so equal seeds do not
        identify the same plaintext stream as the Python backend. Both count
        the exact external quartet event; their sample estimates may differ.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: cipher = SpeckBlockCipher(block_bit_size=16, key_bit_size=32, number_of_rounds=2)
            sage: model = MznHadipourBoomerangModel(cipher, {'top_part_number_of_rounds': 0, 'middle_part_number_of_rounds': 1, 'bottom_part_number_of_rounds': 1})
            sage: result = model.measure_boomerang_differential_for_fixed_key(1, 0x63e, key=0, trials=8, seed=1)
            sage: result['differential']['successes'] <= result['trials']
            True
        """
        self._require_key_mode(True)
        if backend not in ("python", "native"):
            raise ValueError("backend must be python or native")
        if backend == "native":
            if self.fixed_parameters:
                raise ValueError("native backend requires no model fixed parameters")
            if fixed_input_bits is not None or inverse_cipher is not None:
                raise ValueError("native backend does not support fixed input bits or a supplied inverse")
            if trials == "exhaustive":
                raise ValueError("native fixed-key measurement requires a sample count")
            return self._measure_native_differential(
                input_pair_difference, output_cross_pair_difference, trials,
                seed, int(key), exclude_returning_quartets,
            )
        trail = self._endpoint_trail(input_pair_difference, output_cross_pair_difference)
        return self._measure_boomerang(
            trail, trials, key, seed, fixed_input_bits,
            exclude_returning_quartets, inverse_cipher, False,
        )

    def measure_boomerang_differential_for_permutation(
        self, input_pair_difference, output_cross_pair_difference, trials,
        seed=None, fixed_input_bits=None, exclude_returning_quartets=False,
        inverse_cipher=None, backend="python",
    ):
        """Measure only the endpoint event of a keyless permutation.

        Differences, trial count, sampling constraints and result follow
        :meth:`measure_boomerang_differential_for_fixed_key`, without a key.
        Set ``backend='native'`` for sampled, unconstrained measurements on
        a supported invertible CLAASP graph. Its 64-lane value evaluator is
        generated from the graph; it does not estimate a trail probability.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: from claasp.cipher import Cipher
            sage: toy = Cipher('tiny', 'permutation', ['plaintext'], [4], 4)
            sage: toy.add_round()
            sage: _ = toy.add_cipher_output_component(['plaintext'], [list(range(4))], 4)
            sage: model = MznHadipourBoomerangModel(toy, {'top_part_number_of_rounds': 0, 'middle_part_number_of_rounds': 1, 'bottom_part_number_of_rounds': 0})
            sage: model.measure_boomerang_differential_for_permutation(1, 1, 'exhaustive')['differential']['successes']
            16
        """
        self._require_key_mode(False)
        if backend not in ("python", "native"):
            raise ValueError("backend must be python or native")
        if backend == "native":
            if self.fixed_parameters:
                raise ValueError("native backend requires no model fixed parameters")
            if fixed_input_bits is not None or inverse_cipher is not None:
                raise ValueError("native backend does not support fixed input bits or a supplied inverse")
            if trials == "exhaustive":
                raise ValueError("native permutation measurement requires a sample count")
            return self._measure_native_differential(
                input_pair_difference, output_cross_pair_difference, trials,
                seed, None, exclude_returning_quartets,
            )
        trail = self._endpoint_trail(input_pair_difference, output_cross_pair_difference)
        return self._measure_boomerang(
            trail, trials, None, seed, fixed_input_bits,
            exclude_returning_quartets, inverse_cipher, False,
        )

    def validate_boomerang_trail_over_keys(
        self, trail, keys, trials_per_key, seed=None, fixed_input_bits=None,
        exclude_returning_quartets=False, inverse_cipher=None,
    ):
        """Measure one retained trail separately for each supplied key.

        ``keys`` must be a nonempty sequence of distinct master keys.
        ``trials_per_key`` is applied to each; ``seed`` derives independent
        reproducible plaintext samples. Returns per-key results and the
        arithmetic mean of their measured probabilities. No all-key claim
        follows unless the supplied keys exhaust the key space. An optional
        ``inverse_cipher`` follows the fixed-key method's precondition.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: cipher = SpeckBlockCipher(block_bit_size=16, key_bit_size=32, number_of_rounds=2)
            sage: model = MznHadipourBoomerangModel(cipher, {'top_part_number_of_rounds': 0, 'middle_part_number_of_rounds': 1, 'bottom_part_number_of_rounds': 1})
            sage: output = next(c.id for c in cipher.all_components() if c.type == 'cipher_output')
            sage: trail = {'model_type': 'boomerang', 'components_values': {'upper_plaintext': {'value': '0x1'}, f'lower_{output}': {'value': '0x63e'}}}
            sage: model.validate_boomerang_trail_over_keys(trail, [0, 1], 8, seed=1)['number_of_keys']
            2
        """
        return self._measure_over_keys(
            keys, seed,
            lambda key, key_seed: self.validate_boomerang_trail_for_fixed_key(
                trail, key, trials_per_key, seed=key_seed,
                fixed_input_bits=fixed_input_bits,
                exclude_returning_quartets=exclude_returning_quartets,
                inverse_cipher=inverse_cipher,
            ),
            ("differential", "trail"),
        )

    def estimate_boomerang_trail_probability_for_fixed_key(
        self, trail, key, fixed_input_bits=None, exclude_returning_quartets=False,
        epsilon=0.3, delta=0.05, seed=1, timeout_in_seconds=120,
        inverse_cipher=None,
    ):
        """Count a retained trail's complete quartets under one fixed key.

        This uses four exact SAT cipher executions and projected ApproxMC
        counting; it does not multiply component probabilities. ``trail`` is
        a solved boomerang trail with physical upper/lower differences.
        ``key`` is the actual master key. ``fixed_input_bits`` and
        ``exclude_returning_quartets`` follow
        :meth:`validate_boomerang_trail_for_fixed_key`. ``epsilon`` is the
        relative counting tolerance, ``delta`` the failure probability,
        and ``seed`` makes counting reproducible. ``timeout_in_seconds``
        bounds the counting phase; a timeout returns no probability. The result contains a
        count, probability, base-two weight and counter settings. The
        guarantee concerns counter randomness, not sampling of keys.
        ``inverse_cipher`` may supply an inverse from an equivalent CLAASP
        graph when automatic inversion fails. Deterministic round trips are
        checked, but the caller must establish all-input equivalence.
        Requires the optional ``pyapproxmc`` package and exact SAT encoders
        for every cipher component. See Chakraborty, Meel and Vardi,
        *A Scalable Approximate Model Counter*, CP 2013, DOI
        10.1007/978-3-642-40627-0_18, and Kidmose and Tiessen,
        *A Formal Analysis of Boomerang Probabilities*, ToSC 2022(1),
        DOI 10.46586/tosc.v2022.i1.88-109.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: cipher = SpeckBlockCipher(block_bit_size=16, key_bit_size=32, number_of_rounds=2)
            sage: model = MznHadipourBoomerangModel(cipher, dict(top_part_number_of_rounds=0, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: trail = {'components_values': {'upper_plaintext': {'value': '0x1'}, 'lower_cipher_output_1_12': {'value': '0x63e'}}}
            sage: result = model.estimate_boomerang_trail_probability_for_fixed_key(trail, key=0)  # optional - pyapproxmc
            sage: result['probability'] >= 0  # optional - pyapproxmc
            True
        """
        from claasp.cipher_modules.models.sat.sat_models.sat_boomerang_quartet_model import (
            SatBoomerangQuartetModel,
        )

        self._require_key_mode(True)
        return SatBoomerangQuartetModel(
            self.original_cipher, inverse_cipher=inverse_cipher,
        ).count(
            trail, fixed_key=key, fixed_input_bits=fixed_input_bits,
            exclude_returning_quartets=exclude_returning_quartets,
            epsilon=epsilon, delta=delta, seed=seed,
            timeout_in_seconds=timeout_in_seconds,
        )

    def estimate_boomerang_trail_probability_for_permutation(
        self, trail, fixed_input_bits=None, exclude_returning_quartets=False,
        epsilon=0.3, delta=0.05, seed=1, timeout_in_seconds=120,
        inverse_cipher=None,
    ):
        """Count a keyless permutation's retained trail with four exact paths.

        Arguments and result follow
        :meth:`estimate_boomerang_trail_probability_for_fixed_key`, except
        that no key is supplied. ``fixed_input_bits`` can hold specified
        state bits constant; its scope controls whether the returned inputs
        must retain them. The denominator is the number of free initial
        inputs. An optional ``inverse_cipher`` has the fixed-key method's
        all-input equivalence precondition. See the citations above.

        EXAMPLES::

            sage: from claasp.cipher import Cipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: toy = Cipher('identity', 'permutation', ['plaintext'], [4], 4)
            sage: toy.add_round()
            sage: _ = toy.add_cipher_output_component(['plaintext'], [list(range(4))], 4)
            sage: model = MznHadipourBoomerangModel(toy, dict(top_part_number_of_rounds=0, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=0))
            sage: trail = {'components_values': {'upper_plaintext': {'value': '0x1'}, 'lower_cipher_output_0_0': {'value': '0x1'}}}
            sage: model.estimate_boomerang_trail_probability_for_permutation(trail)['probability']  # optional - pyapproxmc
            1.0
        """
        from claasp.cipher_modules.models.sat.sat_models.sat_boomerang_quartet_model import (
            SatBoomerangQuartetModel,
        )

        self._require_key_mode(False)
        return SatBoomerangQuartetModel(
            self.original_cipher, inverse_cipher=inverse_cipher,
        ).count(
            trail, fixed_input_bits=fixed_input_bits,
            exclude_returning_quartets=exclude_returning_quartets,
            epsilon=epsilon, delta=delta, seed=seed,
            timeout_in_seconds=timeout_in_seconds,
        )

    def estimate_boomerang_trail_probability_over_keys(
        self, trail, keys, fixed_input_bits=None,
        exclude_returning_quartets=False, epsilon=0.3, delta=0.05, seed=1,
        timeout_in_seconds=120, inverse_cipher=None,
    ):
        """Count a trail separately under supplied keys and average the rates.

        ``keys`` is a nonempty sequence of distinct actual master keys.
        Other inputs follow
        :meth:`estimate_boomerang_trail_probability_for_fixed_key`.
        ``timeout_in_seconds`` applies separately to each key; if any key
        times out, no mean probability is reported.
        Each key gets counting failure probability ``delta/len(keys)``;
        the reported mean is within the same ``1+epsilon`` factor of the
        true mean over these supplied keys with confidence at least
        ``1-delta``. This is not an all-key average unless all keys are
        supplied. An optional ``inverse_cipher`` has the fixed-key method's
        all-input equivalence precondition. See the cited works above.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: cipher = SpeckBlockCipher(block_bit_size=16, key_bit_size=32, number_of_rounds=2)
            sage: model = MznHadipourBoomerangModel(cipher, dict(top_part_number_of_rounds=0, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: trail = {'components_values': {'upper_plaintext': {'value': '0x1'}, 'lower_cipher_output_1_12': {'value': '0x63e'}}}
            sage: result = model.estimate_boomerang_trail_probability_over_keys(trail, [0, 1])  # optional - pyapproxmc
            sage: result['number_of_keys']  # optional - pyapproxmc
            2
        """
        self._require_key_mode(True)
        keys = [int(key) for key in keys]
        epsilon, delta = float(epsilon), float(delta)
        if not keys or len(keys) != len(set(keys)):
            raise ValueError("keys must be nonempty and distinct")
        if not 0 < delta < 1:
            raise ValueError("delta must lie strictly between zero and one")
        per_key = [
            self.estimate_boomerang_trail_probability_for_fixed_key(
                trail, key, fixed_input_bits=fixed_input_bits,
                exclude_returning_quartets=exclude_returning_quartets,
                epsilon=epsilon, delta=delta / len(keys),
                seed=_subseed(seed, position),
                timeout_in_seconds=timeout_in_seconds,
                inverse_cipher=inverse_cipher,
            )
            for position, key in enumerate(keys)
        ]
        if any(item["status"] == "TIMEOUT" for item in per_key):
            return {"status": "TIMEOUT", "number_of_keys": len(keys),
                    "keys": [int(key) for key in keys], "per_key": per_key,
                    "mean_probability_over_supplied_keys": None}
        mean = sum(item["probability"] for item in per_key) / len(per_key)
        return {
            "status": "ESTIMATED", "method": "four_execution_projected_model_count",
            "number_of_keys": len(keys), "keys": [int(key) for key in keys],
            "per_key": per_key, "mean_probability_over_supplied_keys": mean,
            "mean_weight_over_supplied_keys": -math.log2(mean) if mean else None,
            "epsilon": epsilon, "delta": delta,
            "confidence_at_least": 1 - delta,
        }

    def _find_and_count_boomerang_trail(
        self, count_trail, fixed_values, solver_name, search_timeout_in_seconds,
        processes, optimize_round_split,
    ):
        """Search by model weight, then count the returned trail."""
        trail = self.find_lowest_weight_boomerang_trail(
            fixed_values=fixed_values, solver_name=solver_name,
            timeout_in_seconds=search_timeout_in_seconds,
            processes=processes, optimize_round_split=optimize_round_split,
        )
        model_probability = None
        if trail.get("weight_type") == "local_characteristic_weight_estimate":
            model_probability = _probability_from_weight(float(trail["total_weight"]))
        result = {
            "trail": trail, "model_probability_estimate": model_probability,
            "model_weight": trail.get("total_weight"),
            "probability": None, "count": None,
            "search_status": trail.get("solver_status"),
        }
        if trail.get("status") != "SATISFIABLE":
            return {**result, "status": trail.get("status", "UNKNOWN")}
        counted = count_trail(trail)
        probability = counted.get("probability", counted.get("mean_probability_over_supplied_keys"))
        return {**result, "status": counted["status"], "count": counted,
                "probability": probability}

    def find_and_estimate_boomerang_trail_for_fixed_key(
        self, key, fixed_values=None, solver_name=None,
        search_timeout_in_seconds=None, count_timeout_in_seconds=120,
        processes=None, optimize_round_split=False, fixed_input_bits=None,
        exclude_returning_quartets=False, epsilon=0.3, delta=0.05, seed=1,
        inverse_cipher=None,
    ):
        """Search for a trail and count its four-execution probability at one key.

        The search minimizes the model weight; it does not optimize the counted
        probability over all trails. ``probability`` in the returned dictionary
        is the projected SAT count estimate, or ``None`` if counting times out.
        ``model_probability_estimate`` and ``model_weight`` remain separate
        search diagnostics. ``trail`` contains the full solved result and
        ``count`` contains the counter settings and uncertainty. A proved
        model optimum is not a proof of the best counted trail.

        ``key`` is the actual master key. ``fixed_values``, ``solver_name``,
        ``processes`` and ``optimize_round_split`` are passed to
        :meth:`find_lowest_weight_boomerang_trail`.
        ``search_timeout_in_seconds`` bounds each search; the independent
        ``count_timeout_in_seconds`` bounds counting. The other arguments
        follow :meth:`estimate_boomerang_trail_probability_for_fixed_key`.
        This uses the search models of Wang, Wang and Sun (ToSC 2023/1) and
        projected approximate counting as in Chakraborty, Meel and Vardi
        (CP 2013), now applied to the four boomerang executions.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: cipher = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=3)
            sage: model = MznHadipourBoomerangModel(cipher, dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: result = model.find_and_estimate_boomerang_trail_for_fixed_key(0, solver_name='gecode', search_timeout_in_seconds=5)  # optional - minizinc pyapproxmc
            sage: result['probability'] == result['count']['probability']  # optional - minizinc pyapproxmc
            True
        """
        self._require_key_mode(True)
        return self._find_and_count_boomerang_trail(
            lambda trail: self.estimate_boomerang_trail_probability_for_fixed_key(
                trail, key, fixed_input_bits=fixed_input_bits,
                exclude_returning_quartets=exclude_returning_quartets,
                epsilon=epsilon, delta=delta, seed=seed,
                timeout_in_seconds=count_timeout_in_seconds,
                inverse_cipher=inverse_cipher,
            ), fixed_values, solver_name, search_timeout_in_seconds,
            processes, optimize_round_split,
        )

    def find_and_estimate_boomerang_trail_for_permutation(
        self, fixed_values=None, solver_name=None,
        search_timeout_in_seconds=None, count_timeout_in_seconds=120,
        processes=None, optimize_round_split=False, fixed_input_bits=None,
        exclude_returning_quartets=False, epsilon=0.3, delta=0.05, seed=1,
        inverse_cipher=None,
    ):
        """Search and count one trail of a keyless permutation.

        Arguments and result follow
        :meth:`find_and_estimate_boomerang_trail_for_fixed_key`, except that
        no key is supplied. Fixed input bits can restrict the state domain.
        The same SAT search and projected counting references apply.

        EXAMPLES::

            sage: from claasp.cipher import Cipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: cipher = Cipher('identity', 'permutation', ['plaintext'], [4], 4)
            sage: cipher.add_round(); _ = cipher.add_cipher_output_component(['plaintext'], [list(range(4))], 4)
            sage: model = MznHadipourBoomerangModel(cipher, dict(top_part_number_of_rounds=0, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=0))
            sage: result = model.find_and_estimate_boomerang_trail_for_permutation(solver_name='gecode', search_timeout_in_seconds=5)  # optional - minizinc pyapproxmc
            sage: result['probability'] == result['count']['probability']  # optional - minizinc pyapproxmc
            True
        """
        self._require_key_mode(False)
        return self._find_and_count_boomerang_trail(
            lambda trail: self.estimate_boomerang_trail_probability_for_permutation(
                trail, fixed_input_bits=fixed_input_bits,
                exclude_returning_quartets=exclude_returning_quartets,
                epsilon=epsilon, delta=delta, seed=seed,
                timeout_in_seconds=count_timeout_in_seconds,
                inverse_cipher=inverse_cipher,
            ), fixed_values, solver_name, search_timeout_in_seconds,
            processes, optimize_round_split,
        )

    def find_and_estimate_boomerang_trail_over_keys(
        self, keys, fixed_values=None, solver_name=None,
        search_timeout_in_seconds=None, count_timeout_in_seconds=120,
        processes=None, optimize_round_split=False, fixed_input_bits=None,
        exclude_returning_quartets=False, epsilon=0.3, delta=0.05, seed=1,
        inverse_cipher=None,
    ):
        """Search once and count the same retained trail under supplied keys.

        ``keys`` is a nonempty sequence of distinct master keys. The primary
        ``probability`` is the mean counted probability over precisely these
        keys. The search still minimizes the key-independent model weight,
        so it does not prove the best counted mean. Other arguments and
        returned fields follow
        :meth:`find_and_estimate_boomerang_trail_for_fixed_key` and
        :meth:`estimate_boomerang_trail_probability_over_keys`. The same
        boomerang-search and projected-counting citations apply.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: cipher = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=3)
            sage: model = MznHadipourBoomerangModel(cipher, dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: result = model.find_and_estimate_boomerang_trail_over_keys([0, 1], solver_name='gecode', search_timeout_in_seconds=5)  # optional - minizinc pyapproxmc
            sage: result['probability'] == result['count']['mean_probability_over_supplied_keys']  # optional - minizinc pyapproxmc
            True
        """
        self._require_key_mode(True)
        return self._find_and_count_boomerang_trail(
            lambda trail: self.estimate_boomerang_trail_probability_over_keys(
                trail, keys, fixed_input_bits=fixed_input_bits,
                exclude_returning_quartets=exclude_returning_quartets,
                epsilon=epsilon, delta=delta, seed=seed,
                timeout_in_seconds=count_timeout_in_seconds,
                inverse_cipher=inverse_cipher,
            ), fixed_values, solver_name, search_timeout_in_seconds,
            processes, optimize_round_split,
        )

    def measure_boomerang_differential_over_keys(
        self, input_pair_difference, output_cross_pair_difference, keys,
        trials_per_key, seed=None, fixed_input_bits=None,
        exclude_returning_quartets=False, inverse_cipher=None,
        backend="python",
    ):
        """Measure one boomerang endpoint event separately for supplied keys.

        Inputs and per-key summary follow
        :meth:`validate_boomerang_trail_over_keys`; no internal trail is checked.
        An optional ``inverse_cipher`` follows the fixed-key method's precondition.
        Set ``backend='native'`` to reuse one compiled CLAASP graph across all
        supplied fixed keys. Native-backend restrictions follow the fixed-key
        method. Each key retains its own count and Wilson 95% interval.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: cipher = SpeckBlockCipher(block_bit_size=16, key_bit_size=32, number_of_rounds=2)
            sage: model = MznHadipourBoomerangModel(cipher, {'top_part_number_of_rounds': 0, 'middle_part_number_of_rounds': 1, 'bottom_part_number_of_rounds': 1})
            sage: model.measure_boomerang_differential_over_keys(1, 0x63e, [0, 1], 8, seed=1)['number_of_keys']
            2
        """
        return self._measure_over_keys(
            keys, seed,
            lambda key, key_seed: self.measure_boomerang_differential_for_fixed_key(
                input_pair_difference, output_cross_pair_difference, key,
                trials_per_key, seed=key_seed, fixed_input_bits=fixed_input_bits,
                exclude_returning_quartets=exclude_returning_quartets,
                inverse_cipher=inverse_cipher,
                backend=backend,
            ),
            ("differential",),
        )

    def measure_boomerang_differential_over_random_keys(
        self, input_pair_difference, output_cross_pair_difference, trials,
        seed=0, exclude_returning_quartets=False,
    ):
        """Measure the external boomerang differential over random actual keys.

        Every trial draws a fresh plaintext and master key from their full
        domains, evaluates the complete forward-and-inverse quartet, and
        reports the observed probability with a Wilson 95% interval. The
        C++17 evaluator is generated from the original CLAASP cipher graph
        and its inverse, with 64 independent trials per machine word. This is
        Monte Carlo measurement, not a model trail weight, a SAT count, or an
        all-key bound. As in Wagner's boomerang construction (FSE 1999), the
        input pair has ``input_pair_difference`` and the ciphertext cross
        pairs have ``output_cross_pair_difference``. Returning quartets can be
        excluded to measure only four-distinct-plaintext events. The native
        sampler uses MT19937-64 and requires a C++17 compiler and a supported
        invertible square CLAASP graph.

        INPUT: the two positive block-width XOR differences, a positive
        ``trials`` count below ``2^64``, an optional 64-bit ``seed``, and
        ``exclude_returning_quartets`` (default: False).

        OUTPUT: a dictionary with full, nondegenerate and returning counts,
        the selected differential probability and 95% interval, random
        permutation baseline, source/compiler hashes, and a replayed witness
        when one was found. A zero-hit sample has an upper bound, not a zero
        probability claim.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: cipher = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=3)
            sage: model = MznHadipourBoomerangModel(cipher, dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: measured = model.measure_boomerang_differential_over_random_keys(1, 1, 64, seed=7)  # optional - c++
            sage: measured['trials']  # optional - c++
            64
        """
        self._require_key_mode(True)
        if self.fixed_parameters:
            raise ValueError("Random-key measurement requires all non-data inputs free")
        return self._measure_native_differential(
            input_pair_difference, output_cross_pair_difference, trials,
            seed, None, exclude_returning_quartets,
        )

    @staticmethod
    def _measure_over_keys(keys, seed, measure, quantities):
        """Preserve per-key measurements before computing an equal-key mean."""
        keys = list(keys)
        if not keys or len(keys) != len(set(keys)):
            raise ValueError("keys must be nonempty and distinct")
        per_key = [measure(key, _subseed(seed, position))
                   for position, key in enumerate(keys)]
        return {
            "per_key": per_key,
            "number_of_keys": len(per_key),
            "trials_per_key": per_key[0]["trials"],
            "mean_probability_over_supplied_keys": {
                name: sum(row[name]["probability"] for row in per_key) / len(per_key)
                for name in quantities
            },
        }

    @staticmethod
    def _validate_fixed_parameters(cipher, fixed_parameters):
        if fixed_parameters is None:
            return {}
        if not isinstance(fixed_parameters, dict):
            raise ValueError("fixed_parameters must map non-data input names to integers")
        data = INPUT_PLAINTEXT if INPUT_PLAINTEXT in cipher.inputs else cipher.inputs[0]
        widths = dict(zip(cipher.inputs, cipher.inputs_bit_size))
        result = {}
        for name, value in fixed_parameters.items():
            if name not in widths or name == data or isinstance(value, bool):
                raise ValueError("Only named non-data parameters can be fixed")
            try:
                value = index(value)
            except TypeError as exc:
                raise ValueError("Fixed parameters must be nonnegative width-sized integers") from exc
            if not 0 <= value < 1 << widths[name]:
                raise ValueError("Fixed parameter does not fit its input width")
            result[name] = value
        return result

    @staticmethod
    def _data_first_copy(cipher):
        result = binary_modadd_copy(cipher)
        if INPUT_PLAINTEXT in cipher.inputs:
            data_index = cipher.inputs.index(INPUT_PLAINTEXT)
            order = [data_index] + [
                i for i in range(len(cipher.inputs)) if i != data_index
            ]
            result.inputs[:] = [cipher.inputs[i] for i in order]
            result.inputs_bit_size[:] = [
                cipher.inputs_bit_size[i] for i in order
            ]
        return result

    def _unify_cipher(self, cipher):
        top = self.top_part_number_of_rounds
        middle = self.middle_part_number_of_rounds
        bottom = self.bottom_part_number_of_rounds
        upper = deepcopy(cipher).get_partial_cipher(
            0, top + middle - 1, keep_key_schedule=False
        )
        lower = deepcopy(cipher).get_partial_cipher(
            top, cipher.number_of_rounds - 1, keep_key_schedule=False
        )
        self._data_inputs = {
            _UPPER_PREFIX + upper.inputs[0],
            _LOWER_PREFIX + lower.inputs[0],
        }
        self._external_differences = {
            _UPPER_PREFIX + upper.inputs[0],
            _LOWER_PREFIX + lower.all_components_ids()[-1],
        }
        upper.add_prefix(_UPPER_PREFIX)
        lower.add_prefix(_LOWER_PREFIX)
        for round_number in range(top, cipher.number_of_rounds):
            upper.rounds.round_at(round_number).components.extend(
                lower.rounds.round_at(round_number).components
            )
        upper.inputs.extend(lower.inputs)
        upper.inputs_bit_size.extend(lower.inputs_bit_size)
        upper.upper_rounds, upper.middle_rounds, upper.lower_rounds = (
            top,
            middle,
            bottom,
        )
        upper.rounds._invalidate_indexes()
        return upper

    @staticmethod
    def _scaled_weight(weight):
        try:
            scaled = Decimal(str(weight)) * 100
        except InvalidOperation as exc:
            raise ValueError(
                "Weight must be a finite nonnegative multiple of 0.01"
            ) from exc
        if not scaled.is_finite() or scaled < 0 or scaled != scaled.to_integral_value():
            raise ValueError("Weight must be a finite nonnegative multiple of 0.01")
        return int(scaled)

    def _arm_differential_constraints(self, component):
        side = _UPPER if component.id.startswith(_UPPER_PREFIX) else _LOWER
        counter = "c_" + side
        characteristic_model = SimpleNamespace(
            c=getattr(self, counter),
            modadd_twoterms_mant=self.modadd_twoterms_mant,
            component_and_probability={},
            sbox_cache=self.sbox_cache,
        )
        declarations, constraints = (
            component.cp_xor_differential_propagation_constraints(characteristic_model)
        )
        self.component_and_probability.update(
            {
                name: [indices] if isinstance(indices, int) else indices
                for name, indices in characteristic_model.component_and_probability.items()
            }
        )
        setattr(self, counter, characteristic_model.c)
        # Replace only probability identifiers, preserving every component bit index.
        constraints = [
            line.replace("p[", side + "_p[").replace(
                "and2inputs_DDT", side + "_and2inputs_DDT"
            )
            for line in constraints
        ]
        return declarations, constraints

    def _differential_components(self):
        end = self.top_part_number_of_rounds + self.middle_part_number_of_rounds
        for number, round_ in enumerate(self._cipher.rounds_as_list):
            for component in round_.components:
                if (
                    self.middle_model == "local"
                    or number < self.top_part_number_of_rounds
                    or number >= end
                    or component.type == CONSTANT
                ):
                    yield component

    def _component_constraints(self, component):
        operation = component.description[0]
        if component.type == SBOX:
            if component.input_bit_size > 8:
                raise NotImplementedError(
                    "S-box differential tables support at most eight input bits"
                )
            return self._arm_differential_constraints(component)
        if operation == "OR" and self.middle_model != "exact":
            raise NotImplementedError("OR differential constraints require middle_model='exact'")
        if component.type == WORD_OPERATION and operation in (
            "OR",
            "MODADD",
            "MODSUB",
            "AND",
        ):
            if component.description[1] != 2:
                raise NotImplementedError(
                    "Boomerang nonlinear components must have two operands"
                )
            return self._arm_differential_constraints(component)
        method = getattr(component, "cp_xor_differential_propagation_constraints", None)
        if method is None:
            raise NotImplementedError(
                f"Unsupported boomerang component: {component.id}"
            )
        return method(self)

    def _build_components(self):
        for component in self._differential_components():
            declarations, constraints = self._component_constraints(component)
            self._variables_list.extend(declarations)
            self._model_constraints.extend(constraints)

    def _declare_bits_and_characteristic_weights(self):
        declarations = [
            f"array[0..{size - 1}] of var 0..1: {name};"
            for name, size in zip(self._cipher.inputs, self._cipher.inputs_bit_size)
        ]
        declarations.extend(
            f"array[0..{component.output_bit_size - 1}] of var 0..1: {component.id};"
            for component in self._cipher.all_components()
            if component.type != CONSTANT
        )
        for side in (_UPPER, _LOWER):
            probabilities = {0}
            tables = []
            already_added = []
            for component in self._differential_components():
                if (
                    component.id.startswith(side + "_")
                    and component.type == WORD_OPERATION
                    and component.description[0] in ("AND", "OR")
                ):
                    update_and_or_ddt_valid_probabilities(
                        already_added, component, tables, probabilities
                    )
            declarations.extend(
                line.replace("and2inputs_DDT", side + "_and2inputs_DDT")
                for line in tables
            )
            max_weight = 100 * max(
                component.output_bit_size for component in self._cipher.all_components()
            )
            declarations.append(
                f"array[0..{getattr(self, 'c_' + side) - 1}] of var 0..{max_weight}: {side}_p;"
            )
        return declarations

    def _middle_keys(self):
        upper = {
            key.removeprefix(_UPPER_PREFIX)
            for key in self.component_and_probability
            if key.startswith(_UPPER_PREFIX)
        }
        lower = {
            key.removeprefix(_LOWER_PREFIX)
            for key in self.component_and_probability
            if key.startswith(_LOWER_PREFIX)
        }
        return sorted(
            upper & lower, key=lambda key: tuple(map(int, key.split("_")[1:]))
        )

    def _add_and_switch(self, key, kind, start):
        """Apply the local quadratic switch to each bitwise AND output.

        ``a,b`` are the upper input-difference bits of the two operands;
        ``c,d`` are their lower input-difference bits. The surrounding DDT
        constraints already link each direction to its output difference and
        its one-bit differential weight. This routine adds the cross-direction
        compatibility and the BCT/UBCT/LBCT/EBCT middle weight. It treats
        AND components separately, so XOR cancellation between components
        requires the exact four-execution layer instead.
        """
        upper = self._cipher.component_from_id(_UPPER_PREFIX + key)
        lower = self._cipher.component_from_id(_LOWER_PREFIX + key)
        inputs = []
        for component in (upper, lower):
            bits = [
                f"{link}[{bit}]"
                for link, positions in zip(
                    component.input_id_links, component.input_bit_positions
                )
                for bit in positions
            ]
            inputs.append(
                (bits[: component.output_bit_size], bits[component.output_bit_size :])
            )
        for bit in range(upper.output_bit_size):
            a, b = inputs[0][0][bit], inputs[0][1][bit]
            c, d = inputs[1][0][bit], inputs[1][1][bit]
            upper_weight = f"upper_p[{self.component_and_probability[upper.id][bit]}]"
            lower_weight = f"lower_p[{self.component_and_probability[lower.id][bit]}]"
            self._model_constraints.extend(
                self._and_switch_constraints(
                    a,
                    b,
                    c,
                    d,
                    f"{upper.id}[{bit}]",
                    f"{lower.id}[{bit}]",
                    upper_weight,
                    lower_weight,
                    f"middle_p[{start + bit}]",
                    kind,
                )
            )

    @staticmethod
    def _and_switch_constraints(
        a, b, c, d, upper_output, lower_output, upper_weight, lower_weight, target, kind
    ):
        """Return the one-bit AND switch condition and local weight.

        For ``f(x,y)=x*y``, the four-path closure equation is
        ``D_(a,b) D_(c,d) f = a*d xor b*c = 0``. With both directions
        nonzero, that equation makes them equal, so an EBCT entry additionally
        requires equal upper and lower output differences. The BCT has no
        retained output and contributes zero middle weight. UBCT retains the
        upper output and uses its DDT weight; LBCT does the same below; EBCT
        uses the common nonzero direction's weight. Existing DDT constraints
        reject nonzero output differences for zero input directions.

        This is exact for one isolated AND bit under those DDT constraints.
        Applied componentwise in a circuit, it is a restricted local model:
        multiple AND contributions can cancel after an XOR.
        """
        constraints = [f"constraint {a} * {d} = {b} * {c};"]
        if kind == "ebct":
            constraints.append(
                f"constraint ({a} + {b} > 0 /\\ {c} + {d} > 0) -> "
                f"({upper_output} = {lower_output});"
            )
            weight = f"max([{upper_weight}, {lower_weight}])"
        else:
            weight = {"ubct": upper_weight, "lbct": lower_weight}.get(kind, "0")
        constraints.append(f"constraint {target} = {weight};")
        return constraints

    def _add_modular_switch(self, key, kind, index):
        """Connect and weigh one lifted modular-addition switch.

        The referenced BCT, UBCT and LBCT tables describe the permutation
        ``F(L,R)=(L+R mod 2^n,R)``. The first four argument arrays are the
        upper differences of ``L,R`` and the lower differences of the
        lifted output ``L+R,R``. UBCT additionally fixes the upper sum
        difference; LBCT additionally fixes the lower difference of the
        first input operand. ``only_large_switch_*_enum`` enforces the
        source-published restricted connectivity condition, then
        ``*_compute`` evaluates its local table weight. These local weights
        are not a count of the complete cipher's boomerang quartets.

        Subtraction is the inverse lifted permutation, so its input/output
        roles and UBCT/LBCT labels exchange. See Wang, Wang and Sun,
        *SAT-aided Automatic Search of Boomerang Distinguishers for ARX
        Ciphers*, ToSC 2023(1), DOI 10.46586/tosc.v2023.i1.152-191,
        Definitions 3--4 and Appendix A.
        """
        upper, lower = _UPPER_PREFIX + key, _LOWER_PREFIX + key
        component = self._cipher.component_from_id(upper)
        size = component.output_bit_size
        if size < 2:
            raise NotImplementedError("Modular switches require at least two bits")
        args = [f"pre_{upper}_0", f"pre_{upper}_1", lower, f"pre_{lower}_1"]
        upper_output, lower_input = upper, f"pre_{lower}_0"
        if component.description[0] == "MODSUB":
            # The triangular subtraction permutation is addition's inverse.
            # BCT(F^-1)(a,b)=BCT(F)(b,a); upper/lower conditions exchange roles.
            args = args[2:] + args[:2]
            upper_output, lower_input = lower_input, upper_output
            kind = {"ubct": "lbct", "lbct": "ubct"}.get(kind, kind)
        if kind in ("ubct", "ebct"):
            args.append(upper_output)
        if kind in ("lbct", "ebct"):
            args.append(lower_input)
        self._model_constraints.extend(self._switch_constraint(kind, args, size))
        self._model_constraints.extend(self._switch_constraint(kind, args, size, index))
        return kind, size

    def _add_sbox_switch(self, key, kind, index, declared_tables):
        upper = self._cipher.component_from_id(_UPPER_PREFIX + key)
        lower = self._cipher.component_from_id(_LOWER_PREFIX + key)
        if (
            upper.output_bit_size != upper.input_bit_size
            or lower.output_bit_size != lower.input_bit_size
        ):
            raise NotImplementedError("Local S-box switches require square S-boxes")
        name, declaration = minizinc_sbox_switch_table(upper.description, kind)
        if name not in declared_tables:
            self._model_constraints.append(declaration)
            declared_tables.add(name)
        upper_input = [
            f"{link}[{bit}]"
            for link, positions in zip(upper.input_id_links, upper.input_bit_positions)
            for bit in positions
        ]
        lower_input = [
            f"{link}[{bit}]"
            for link, positions in zip(lower.input_id_links, lower.input_bit_positions)
            for bit in positions
        ]
        differences = {
            "upper_input": upper_input,
            "upper_output": [
                f"{upper.id}[{bit}]" for bit in range(upper.output_bit_size)
            ],
            "lower_input": lower_input,
            "lower_output": [
                f"{lower.id}[{bit}]" for bit in range(lower.output_bit_size)
            ],
        }
        order = {
            "bct": ("upper_input", "lower_output"),
            "ubct": ("upper_input", "upper_output", "lower_output"),
            "lbct": ("upper_input", "lower_input", "lower_output"),
            "ebct": ("upper_input", "upper_output", "lower_input", "lower_output"),
        }[kind]
        values = [bit for difference in order for bit in differences[difference]]
        values.append(f"middle_p[{index}]")
        self._model_constraints.append(
            f"constraint table([{', '.join(values)}], {name});"
        )

    @staticmethod
    def _switch_constraint(kind, ids, size, index=None):
        indices = range(size) if index is not None else reversed(range(size))
        indices = list(indices)
        arrays = [
            f"array1d(0..{size}-1, [" + ",".join(f"{name}[{i}]" for i in indices) + "])"
            for name in ids
        ]
        if index is None:
            suffix = f", {size // 2}, {size}) = true;"
            predicate = f"only_large_switch_{kind}_enum"
        else:
            suffix = f", {size}, middle_p[{index}]);"
            predicate = kind + "_compute"
        return ["constraint " + predicate + "(" + ", ".join(arrays) + suffix]

    def _switch_kind(self, round_number):
        if self.middle_part_number_of_rounds == 1:
            return "bct"
        last_middle_round = (
            self.top_part_number_of_rounds + self.middle_part_number_of_rounds - 1
        )
        return {self.top_part_number_of_rounds: "ubct", last_middle_round: "lbct"}.get(
            round_number, "ebct"
        )

    def _build_switches(self):
        keys = self._middle_keys()
        index = 0
        predicates = {}
        declared_tables = set()
        for key in keys:
            round_number = int(key.split("_")[1])
            kind = self._switch_kind(round_number)
            component = self._cipher.component_from_id(_UPPER_PREFIX + key)
            count = (
                component.output_bit_size if component.description[0] == "AND" else 1
            )
            self._middle_probabilities[key] = list(range(index, index + count))
            if component.description[0] == "AND":
                self._add_and_switch(key, kind, index)
            elif component.type == SBOX:
                self._add_sbox_switch(key, kind, index, declared_tables)
            else:
                kind, size = self._add_modular_switch(key, kind, index)
                if predicates and size not in predicates.values():
                    raise NotImplementedError(
                        "Modular switches must have the same word size"
                    )
                predicates[kind] = size
            index += count
        self._variables_list.append(f"array[0..{index - 1}] of var 0..3200: middle_p;")
        for kind, size in predicates.items():
            connectivity, evaluation = _SWITCH_PREDICATES[kind]
            self._model_constraints.extend([connectivity(), evaluation(size)])
        if predicates:
            self._model_constraints.append(get_approx_logarithm_operation())
        return keys

    def _weight_constraints(self, middle_keys):
        for side in (_UPPER, _LOWER):
            terms = [
                f"{side}_p[{index}]"
                for key, indices in self.component_and_probability.items()
                if key.startswith(side + "_")
                and key.removeprefix(side + "_") not in middle_keys
                for index in indices
            ]
            self._variables_list.append(
                f"var int: {side}_weight = " + (" + ".join(terms) or "0") + ";"
            )
        self._variables_list.extend(
            [
                "var int: middle_weight = sum(middle_p);",
                "var int: weight = 2 * upper_weight + middle_weight + 2 * lower_weight;",
            ]
        )

    def _output_constraints(self):
        lines = []
        for name in (
            self._cipher.inputs
            + self._cipher.all_components_ids()
            + self._value_witness_names
        ):
            if (
                self.middle_model == "exact"
                and name not in self._value_difference_bits
                and name not in self._value_witness_names
            ):
                continue
            lines.append(f'"{name} = " ++ show({name}) ++ "\\n"')
        for name, indices in self.component_and_probability.items():
            side = name.split("_")[0]
            expression = " + ".join(f"{side}_p[{index}]" for index in indices) or "0"
            lines.append(f'"weight {name} = " ++ show(({expression})/100) ++ "\\n"')
        for label, variable in [
            (_UPPER_WEIGHT_LABEL, "upper_weight"),
            (_MIDDLE_WEIGHT_LABEL, "middle_weight"),
            (_LOWER_WEIGHT_LABEL, "lower_weight"),
            (_TRAIL_WEIGHT_LABEL, "weight"),
        ]:
            lines.append(f'"{label} = " ++ show({variable}/100) ++ "\\n"')
        return "output [" + " ++ ".join(lines) + "];"

    def build_hadipour_boomerang_model(self, weight=-1, fixed_variables=None):
        """Build the constraints without invoking a solver or writing a file.

        INPUT:

        - ``weight`` -- local estimated weight, or outer-characteristic weight in exact-middle
          mode; -1 minimizes the weight,
          None finds any trail; otherwise fixes it to a nonnegative multiple
          of 0.01 bits.
        - ``fixed_variables`` -- optional list from ``set_fixed_variables``.
          IDs refer to the unified cipher (e.g. ``upper_plaintext`` and
          ``lower_cipher_output_2_12``). Keys default to zero differences;
          both external state differences must be nonzero. With exact value
          compatibility enabled, ``quartet_0_`` input IDs fix actual values
          (e.g. ``quartet_0_key``), rather than differences.

        OUTPUT: None; access ``model_constraints`` or ``assemble_model()``.
        For the assumptions and references see the class documentation.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: model = MznHadipourBoomerangModel(SpeckBlockCipher(number_of_rounds=3), dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: model.build_hadipour_boomerang_model(4)
            sage: 'solve satisfy;' in model.model_constraints
            True
        """
        scaled = None if weight in (-1, None) else self._scaled_weight(weight)
        self.initialise_model()
        self._variables_list = []
        self.c_upper = self.c_lower = 0
        self._middle_probabilities = {}
        self._build_components()
        self._variables_list.extend(self._declare_bits_and_characteristic_weights())
        middle_keys = self._build_switches()
        self._weight_constraints(middle_keys)
        self._model_constraints.extend(
            self.fix_variables_value_constraints(fixed_variables or [])
        )
        for name in self._cipher.inputs:
            if name not in self._data_inputs:
                self._model_constraints.append(f"constraint sum({name}) = 0;")
        for name in sorted(self._external_differences):
            self._model_constraints.append(f"constraint sum({name}) > 0;")
        if weight is None:
            self._model_constraints.append("solve satisfy;")
        elif scaled is None:
            self._model_constraints.append("solve minimize weight;")
        else:
            self._model_constraints.extend(
                [f"constraint weight = {scaled};", "solve satisfy;"]
            )
        self._value_witness_names = []
        if self.enforce_value_compatibility:
            value_constraints, self._value_witness_names = (
                build_boomerang_value_constraints(self)
            )
            self._model_constraints.extend(value_constraints)
            if self.exclude_returning_quartets:
                data = self.original_cipher.inputs[0]
                width = self.original_cipher.inputs_bit_size[0]
                self._model_constraints.append(
                    f"constraint exists(i in 0..{width - 1})(quartet_0_{data}[i] != quartet_3_{data}[i]);"
                )
            if self.middle_model == "exact":
                self._validate_retained_fixed_values(fixed_variables or [])
        self._model_constraints = (
            self._variables_list
            + self._model_constraints
            + [self._output_constraints()]
        )

    def _validate_retained_fixed_values(self, fixed_variables):
        for fixed in fixed_variables:
            name = fixed["component_id"]
            if name.startswith(("upper_", "lower_")) and not (
                name in self._cipher.inputs and name not in self._data_inputs
            ):
                retained = self._value_difference_bits.get(name, set())
                if not set(fixed["bit_positions"]).issubset(retained):
                    raise ValueError(
                        f"Cannot fix unretained middle difference bits: {name}"
                    )

    def _parse_boomerang_solution(self, solution, status, solver_name, statistics):
        components = {}
        weights = {}
        for line in solution.__dict__["_output_item"].splitlines():
            name, separator, value = line.partition(" = ")
            if not separator:
                continue
            if value.startswith("["):
                bits = "".join(value.strip("[]").replace(",", " ").split())
                components[name] = {
                    "value": "0x"
                    + format(int(bits, 2), f"0{math.ceil(len(bits) / 4)}x"),
                    "weight": 0,
                }
            elif name.startswith("weight "):
                components[name[7:]]["weight"] = float(value)
            elif name.endswith("weight"):
                weights[name] = float(value)
        elapsed = statistics.get("time", timedelta()).total_seconds()
        result = convert_solver_solution_to_dictionary(
            self.original_cipher,
            _MODEL_TYPE,
            solver_name,
            elapsed,
            statistics.get("peakMem", -1),
            components,
            str(weights[_TRAIL_WEIGHT_LABEL]),
        )
        result.update(
            status="SATISFIABLE",
            solver_status=str(status),
            upper_weight=weights[_UPPER_WEIGHT_LABEL],
            middle_weight=weights[_MIDDLE_WEIGHT_LABEL],
            lower_weight=weights[_LOWER_WEIGHT_LABEL],
            boomerang_structure=dict(self.boomerang_structure),
        )
        result["boomerang_probability_factors"] = _boomerang_probability_factors(
            weights, self.middle_model
        )
        if self.enforce_value_compatibility:
            result["quartet_values"] = {
                name: components.pop(name) for name in self._value_witness_names
            }
            result["value_compatibility"] = "full_cipher"
            result["exclude_returning_quartets"] = self.exclude_returning_quartets
            result["retained_difference_bits"] = {
                name: sorted(bits) for name, bits in self._value_difference_bits.items()
            }
        if self.middle_model == "exact":
            self._retain_exact_components(components)
            result["middle_weight"] = None
            result["weight_type"] = "outer_characteristic_weight"
        else:
            if self.enforce_value_compatibility:
                for name, item in components.items():
                    item["retained_bit_positions"] = sorted(
                        self._value_difference_bits.get(name, ())
                    )
            result["weight_type"] = "local_characteristic_weight_estimate"
        return result

    def _retain_exact_components(self, components):
        """Keep only differences constrained by the exact quartet values."""
        for name in [*components]:
            if name not in self._value_difference_bits:
                del components[name]
            else:
                components[name]["retained_bit_positions"] = sorted(
                    self._value_difference_bits[name]
                )

    def _search(
        self,
        weight,
        fixed_values,
        solver_name,
        timeout_in_seconds,
        processes,
        all_solutions=False,
        max_weight=None,
        min_weight=0,
    ):
        start = time.perf_counter()
        self.build_hadipour_boomerang_model(weight, fixed_values)
        if max_weight is not None:
            lower, upper = (
                self._scaled_weight(min_weight),
                self._scaled_weight(max_weight),
            )
            if lower > upper:
                raise ValueError("min_weight must not exceed max_weight")
            self._model_constraints.extend(
                [
                    f"constraint weight >= {lower};",
                    f"constraint weight <= {upper};",
                ]
            )
        build_time = time.perf_counter() - start
        result = self.solve(
            solver_name=solver_name,
            timeout_in_seconds_=timeout_in_seconds,
            processes_=processes,
            all_solutions_=all_solutions,
        )
        for solution in result if isinstance(result, list) else [result]:
            solution["building_time_seconds"] = build_time
        return result

    @staticmethod
    def _solver_options(timeout_in_seconds, processes, all_solutions):
        options = {"all_solutions": all_solutions}
        if timeout_in_seconds is not None:
            if timeout_in_seconds <= 0:
                raise ValueError("timeout_in_seconds must be positive")
            options["timeout"] = timedelta(seconds=float(timeout_in_seconds))
        if processes is not None:
            if processes <= 0:
                raise ValueError("processes must be positive")
            options["processes"] = index(processes)
        return options

    def _default_solver(self, solver_name):
        if solver_name is not None:
            return solver_name
        modular = any(
            component.type == WORD_OPERATION
            and component.description[0] in _MODULAR_OPERATIONS
            for component in self._cipher.all_components()
        )
        return GECODE if modular and self.middle_model == "local" else SOLVER_DEFAULT

    def _solver_result(self, result, solver_name, multiple, intermediate):
        if result.status == Status.ERROR:
            raise RuntimeError(f"MiniZinc solver {solver_name} reported ERROR")
        no_solution = result.solution is None or (
            isinstance(result.solution, list) and not result.solution
        )
        if no_solution:
            if multiple:
                return []
            status = (
                "UNSATISFIABLE" if result.status == Status.UNSATISFIABLE else "UNKNOWN"
            )
            empty = convert_solver_solution_to_dictionary(
                self.original_cipher,
                _MODEL_TYPE,
                solver_name,
                result.statistics.get("time", timedelta()).total_seconds(),
                -1,
                {},
                None,
            )
            empty.update(status=status, solver_status=str(result.status))
            return empty
        solutions = (
            result.solution if isinstance(result.solution, list) else [result.solution]
        )
        parsed = [
            self._parse_boomerang_solution(
                solution, result.status, solver_name, result.statistics
            )
            for solution in solutions
        ]
        if intermediate:
            for solution in parsed[:-1]:
                solution["solver_status"] = str(Status.SATISFIED)
        return parsed if multiple else parsed[-1]

    def solve(
        self,
        model_type=_MODEL_TYPE,
        solve_external=False,
        solver_name=None,
        timeout_in_seconds_=None,
        processes_=None,
        nr_solutions_=None,
        random_seed_=None,
        all_solutions_=False,
        intermediate_solutions_=False,
        free_search_=False,
        optimisation_level_=None,
    ):
        """Solve a built boomerang model through the CLAASP solver interface.

        INPUT:

        - ``model_type`` -- ``'boomerang'`` (default); other models are rejected.
        - ``solve_external`` -- bool compatibility flag (default: False).
          Both modes use MiniZinc's CLI through its Python client and the same
          boomerang parser; neither requires manual terminal output parsing.
        - ``solver_name`` -- installed MiniZinc solver ID. None selects gecode
          for modular switches and CLAASP's default for AND-only models.
        - ``timeout_in_seconds_`` -- optional positive time limit in seconds.
        - ``processes_`` -- optional positive integer solver process count.
        - ``nr_solutions_`` -- optional number of satisfaction solutions to find.
        - ``random_seed_`` -- optional integer solver random seed.
        - ``all_solutions_`` -- bool (default: False); enumerate a satisfaction model.
        - ``intermediate_solutions_`` -- bool (default: False); return optimization
          incumbents as a list. Only the final entry can be proven optimal.
        - ``free_search_`` -- bool (default: False); let the solver choose its search.
        - ``optimisation_level_`` -- optional MiniZinc compiler level, 0 through 5.

        OUTPUT: a CLAASP solution dictionary, or a list when requesting multiple
        solutions, enumerating, or requesting optimization incumbents. Weights are in bits. Check ``status``
        and ``solver_status`` for satisfiability and completion. A timeout without
        a solution is UNKNOWN; list searches return an empty list if none were
        found. A solver-reported ERROR raises RuntimeError rather than being
        reported as UNKNOWN. Solver options depend on the selected backend's capabilities.
        Call ``build_hadipour_boomerang_model`` first. See the class documentation
        for probability assumptions and references.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: model = MznHadipourBoomerangModel(SimonBlockCipher(number_of_rounds=3), dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: model.build_hadipour_boomerang_model(weight=None)
            sage: result = model.solve(solver_name='gecode', timeout_in_seconds_=1)  # optional - minizinc
        """
        if self.enforce_value_compatibility and all_solutions_:
            raise NotImplementedError(
                "Exact value compatibility currently supports single-trail search; "
                "enumeration would enumerate value witnesses instead of distinct trails"
            )
        if model_type != _MODEL_TYPE:
            raise ValueError("This model only solves boomerang characteristics")
        if not isinstance(solve_external, bool):
            raise ValueError("solve_external must be a boolean")
        if not self._model_constraints:
            raise ValueError("Build the boomerang model before solving")
        solver_name = self._default_solver(solver_name)
        model = Model()
        model.add_string(self.assemble_model())
        options = self._solver_options(timeout_in_seconds_, processes_, all_solutions_)
        options.update(
            nr_solutions=nr_solutions_,
            random_seed=random_seed_,
            intermediate_solutions=intermediate_solutions_,
            free_search=free_search_,
            optimisation_level=optimisation_level_,
        )
        result = Instance(Solver.lookup(solver_name), model).solve(**options)
        multiple = (
            all_solutions_
            or intermediate_solutions_
            or (nr_solutions_ is not None and nr_solutions_ > 1)
        )
        return self._solver_result(
            result, solver_name, multiple, intermediate_solutions_
        )

    def find_one_boomerang_trail(
        self,
        fixed_values=None,
        solver_name=None,
        timeout_in_seconds=None,
        processes=None,
    ):
        """Find one characteristic using MiniZinc.

        INPUT:

        - ``fixed_values`` -- optional list from ``set_fixed_variables``;
          component IDs include ``upper_`` or ``lower_``. Defaults to the
          single-key setting and nonzero external state differences.
        - ``solver_name`` -- installed MiniZinc solver ID. By default, gecode is used
          for modular switches and CLAASP's default solver for AND-only models.
          Local modular probability predicates require float support (e.g. gecode).
          Exact-middle mode uses CLAASP's default integer solver instead.
        - ``timeout_in_seconds`` -- optional positive time limit, including
          flattening. A time limit may leave optimality unproved.
        - ``processes`` -- optional positive number of solver processes.

        OUTPUT: CLAASP solution dictionary with hexadecimal component values,
        ``total_weight``, ``upper_weight``, ``middle_weight``, ``lower_weight``,
        ``boomerang_probability_factors`` with ``p``, ``q``, ``r``, and
        ``p_squared_q_squared_r`` (the last two are ``None`` in exact-middle mode),
        solver statistics, build time, and ``solver_status``. ``status`` is
        SATISFIABLE, UNSATISFIABLE or UNKNOWN (e.g. a timeout without a solution).
        Check ``solver_status`` for proof of optimality. See the class
        documentation for assumptions and citations.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: model = MznHadipourBoomerangModel(SimonBlockCipher(number_of_rounds=3), dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: result = model.find_one_boomerang_trail(solver_name='gecode', timeout_in_seconds=1)  # optional - minizinc
        """
        return self._search(
            None,
            fixed_values,
            solver_name,
            timeout_in_seconds,
            processes,
            all_solutions=False,
        )

    def find_one_boomerang_trail_with_fixed_weight(
        self,
        weight,
        fixed_values=None,
        solver_name=None,
        timeout_in_seconds=None,
        processes=None,
    ):
        """Find one characteristic of the given weight using MiniZinc.

        INPUT:

        - ``weight`` -- estimated weight (outer-characteristic weight for exact middle), a nonnegative
          multiple of 0.01. The objective uses the class-level approximation.
        - ``fixed_values`` -- optional list from ``set_fixed_variables``;
          component IDs include ``upper_`` or ``lower_``. Defaults to the
          single-key setting and nonzero external state differences.
        - ``solver_name`` -- installed MiniZinc solver ID. By default, gecode is used
          for modular switches and CLAASP's default solver for AND-only models.
          Local modular probability predicates require float support (e.g. gecode).
          Exact-middle mode uses CLAASP's default integer solver instead.
        - ``timeout_in_seconds`` -- optional positive time limit, including
          flattening. A time limit may leave optimality unproved.
        - ``processes`` -- optional positive number of solver processes.

        OUTPUT: CLAASP solution dictionary with hexadecimal component values,
        ``total_weight``, ``upper_weight``, ``middle_weight``, ``lower_weight``,
        solver statistics, build time, and ``solver_status``. ``status`` is
        SATISFIABLE, UNSATISFIABLE or UNKNOWN (e.g. a timeout without a solution).
        Check ``solver_status`` for proof of optimality. See the class
        documentation for assumptions and citations.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: model = MznHadipourBoomerangModel(SimonBlockCipher(number_of_rounds=3), dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: result = model.find_one_boomerang_trail_with_fixed_weight(4, solver_name='gecode', timeout_in_seconds=1)  # optional - minizinc
        """
        return self._search(
            weight,
            fixed_values,
            solver_name,
            timeout_in_seconds,
            processes,
            all_solutions=False,
        )

    def find_lowest_weight_boomerang_trail(
        self,
        fixed_values=None,
        solver_name=None,
        timeout_in_seconds=None,
        processes=None,
        optimize_round_split=False,
    ):
        """Find one minimum-weight characteristic using MiniZinc.

        INPUT:

        - ``fixed_values`` -- optional list from ``set_fixed_variables``;
          component IDs include ``upper_`` or ``lower_``. Defaults to the
          single-key setting and nonzero external state differences.
        - ``solver_name`` -- installed MiniZinc solver ID. By default, gecode is used
          for modular switches and CLAASP's default solver for AND-only models.
          Local modular probability predicates require float support (e.g. gecode).
          Exact-middle mode uses CLAASP's default integer solver instead.
        - ``timeout_in_seconds`` -- optional positive time limit, including
          flattening. A time limit may leave optimality unproved.
        - ``processes`` -- optional positive number of solver processes.
        - ``optimize_round_split`` -- bool (default: False). Search every split
          with a nonempty middle and the same total number of rounds, including
          zero-round outer parts. Each split is solved separately with the given
          time limit. Only local-middle weights can be compared this way;
          exact-middle weights omit the middle probability. The returned
          ``round_split_search`` lists every result, reports ``elapsed_seconds``
          across all splits, and marks whether all splits were proved optimal or
          unsatisfiable. A timeout or an incumbent without an optimality proof
          makes that overall flag False.

        OUTPUT: CLAASP solution dictionary with hexadecimal component values,
        ``total_weight``, ``upper_weight``, ``middle_weight``, ``lower_weight``,
        solver statistics, build time, and ``solver_status``. ``status`` is
        SATISFIABLE, UNSATISFIABLE or UNKNOWN (e.g. a timeout without a solution).
        Check ``solver_status`` for proof of optimality. See the class
        documentation for assumptions and citations.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: model = MznHadipourBoomerangModel(SimonBlockCipher(number_of_rounds=3), dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: result = model.find_lowest_weight_boomerang_trail(solver_name='gecode', timeout_in_seconds=1)  # optional - minizinc
            sage: split = model.find_lowest_weight_boomerang_trail(solver_name='gecode', timeout_in_seconds=1, optimize_round_split=True)  # optional - minizinc
            sage: len(split['round_split_search']['results']) == 6  # optional - minizinc
            True
        """
        if not isinstance(optimize_round_split, bool):
            raise TypeError("optimize_round_split must be a boolean")
        if optimize_round_split:
            return self._find_optimal_round_split(
                fixed_values, solver_name, timeout_in_seconds, processes
            )
        return self._search(
            -1,
            fixed_values,
            solver_name,
            timeout_in_seconds,
            processes,
            all_solutions=False,
        )

    def _as_rectangle_trail(self, result):
        """Attach the per-quartet chosen-plaintext rectangle model estimate.

        The two plaintext pairs are independently sampled. A uniform crossing
        difference contributes 2^-n, where n is the cipher output width. The
        result remains a characteristic estimate under the boomerang model's
        local independence assumptions.
        """
        if result is None:
            return None
        if isinstance(result, list):
            return [self._as_rectangle_trail(item) for item in result]
        result = dict(result)
        factors = result.get("boomerang_probability_factors") or {}
        log2_boomerang = factors.get("log2_p_squared_q_squared_r")
        n = self.original_cipher.output_bit_size
        log2_rectangle = (log2_boomerang - n
                          if log2_boomerang is not None else None)
        result["rectangle_probability_factors"] = {
            "probability": _probability_from_weight(-log2_rectangle)
            if log2_rectangle is not None else None,
            "log2_probability": log2_rectangle,
            "weight": -log2_rectangle if log2_rectangle is not None else None,
            "crossing_difference_bits": n,
            "kind": "independent_pair_characteristic_estimate"
            if log2_rectangle is not None else "middle_probability_unavailable",
        }
        return result

    def find_one_rectangle_trail(self, fixed_values=None, solver_name=None,
                                 timeout_in_seconds=None, processes=None):
        """Find one rectangle characteristic and estimate its per-quartet probability.

        Search constraints are those of :meth:`find_one_boomerang_trail`.
        The returned ``rectangle_probability_factors`` apply the 2^-n
        independent-pair crossing factor. They are unavailable in exact-middle
        mode, where a quartet witness does not give a middle probability.
        """
        return self._as_rectangle_trail(self.find_one_boomerang_trail(
            fixed_values, solver_name, timeout_in_seconds, processes))

    def find_lowest_weight_rectangle_trail(
        self, fixed_values=None, solver_name=None, timeout_in_seconds=None,
        processes=None, optimize_round_split=False,
    ):
        """Minimize rectangle characteristic weight for a fixed cipher width.

        The rectangle weight equals the boomerang model weight plus n, so the
        optimum and solver proof status are inherited from the boomerang search.
        ``optimize_round_split`` has the same semantics as in
        :meth:`find_lowest_weight_boomerang_trail`.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: cipher = SimonBlockCipher(number_of_rounds=3)
            sage: split = dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1)
            sage: model = MznHadipourBoomerangModel(cipher, split)
            sage: result = model.find_lowest_weight_rectangle_trail(solver_name='gecode', timeout_in_seconds=10)  # optional - minizinc
            sage: result['rectangle_probability_factors']['crossing_difference_bits'] == cipher.output_bit_size  # optional - minizinc
            True
        """
        return self._as_rectangle_trail(self.find_lowest_weight_boomerang_trail(
            fixed_values, solver_name, timeout_in_seconds, processes,
            optimize_round_split))

    def _as_rectangle_count(self, counted):
        """Convert a four-path SAT projection to an independent-pair event."""
        result = dict(counted)
        n = self.original_cipher.output_bit_size
        result["event"] = "retained_independent_pair_rectangle_trail"
        result["crossing_difference_bits"] = n
        result["counted_projection"] = "first_plaintext; one matching second plaintext per first"
        if counted.get("probability") is not None:
            result["boomerang_probability"] = counted["probability"]
            result["probability"] = counted["probability"] * 2.0 ** -n
            result["input_space_size"] = counted["input_space_size"] * (1 << n)
            log2_value = counted.get("log2_probability")
            result["log2_probability"] = log2_value - n if log2_value is not None else None
            result["weight"] = -result["log2_probability"] if log2_value is not None else None
            if interval := counted.get("probability_interval_at_confidence"):
                result["probability_interval_at_confidence"] = [
                    bound * 2.0 ** -n for bound in interval]
        return result

    def estimate_rectangle_trail_probability_for_fixed_key(
        self, trail, key, epsilon=0.3, delta=0.05, seed=1,
        timeout_in_seconds=120, inverse_cipher=None,
    ):
        """SAT-count a retained rectangle trail for two independent pairs.

        The four-execution projected count is over the first plaintext. For
        each satisfying first plaintext, exactly one second plaintext gives
        the specified cross-ciphertext difference. The denominator is thus
        enlarged by 2^n. The ApproxMC tolerance and confidence are inherited
        from :meth:`estimate_boomerang_trail_probability_for_fixed_key`.
        """
        counted = self.estimate_boomerang_trail_probability_for_fixed_key(
            trail, key, epsilon=epsilon, delta=delta, seed=seed,
            timeout_in_seconds=timeout_in_seconds, inverse_cipher=inverse_cipher)
        return self._as_rectangle_count(counted)

    def estimate_rectangle_trail_probability_for_permutation(
        self, trail, epsilon=0.3, delta=0.05, seed=1,
        timeout_in_seconds=120, inverse_cipher=None,
    ):
        """SAT-count a keyless retained rectangle trail under independent pairs.

        EXAMPLES::

            sage: from claasp.cipher import Cipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: toy = Cipher('identity', 'permutation', ['plaintext'], [4], 4)
            sage: toy.add_round()
            sage: _ = toy.add_cipher_output_component(['plaintext'], [list(range(4))], 4)
            sage: model = MznHadipourBoomerangModel(toy, dict(top_part_number_of_rounds=0, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=0))
            sage: trail = {'components_values': {'upper_plaintext': {'value': '0x1'}, 'lower_cipher_output_0_0': {'value': '0x1'}}}
            sage: model.estimate_rectangle_trail_probability_for_permutation(trail)['probability']  # optional - pyapproxmc
            0.0625
        """
        counted = self.estimate_boomerang_trail_probability_for_permutation(
            trail, epsilon=epsilon, delta=delta, seed=seed,
            timeout_in_seconds=timeout_in_seconds, inverse_cipher=inverse_cipher)
        return self._as_rectangle_count(counted)

    def _measure_rectangle(self, alpha, beta, trials, key, seed, trail,
                           exclude_returning_quartets):
        from claasp.cipher_modules.models.rectangle_validation import measure_rectangle
        return measure_rectangle(
            self.original_cipher, alpha, beta, trials, key=key, seed=seed,
            trail=trail, exclude_returning_quartets=exclude_returning_quartets)

    def measure_rectangle_differential_for_fixed_key(
        self, input_pair_difference, output_cross_pair_difference, key, trials,
        seed=None, exclude_returning_quartets=False,
    ):
        """Measure a rectangle differential with independent plaintext pairs.

        Every trial evaluates four forward paths. The returned ``differential``
        rate is a measured per-pair quartet probability with a Wilson 95%
        interval; zero hits also report a one-sided upper bound.
        """
        self._require_key_mode(True)
        return self._measure_rectangle(
            input_pair_difference, output_cross_pair_difference, trials,
            key, seed, None, exclude_returning_quartets)

    def measure_rectangle_differential_for_permutation(
        self, input_pair_difference, output_cross_pair_difference, trials,
        seed=None, exclude_returning_quartets=False,
    ):
        """Measure a keyless rectangle differential with independent pairs.

        EXAMPLES::

            sage: from claasp.cipher import Cipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: toy = Cipher('identity', 'permutation', ['plaintext'], [4], 4)
            sage: toy.add_round()
            sage: _ = toy.add_cipher_output_component(['plaintext'], [list(range(4))], 4)
            sage: model = MznHadipourBoomerangModel(toy, dict(top_part_number_of_rounds=0, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=0))
            sage: result = model.measure_rectangle_differential_for_permutation(1, 1, trials=32, seed=7)
            sage: (result['trials'], result['differential']['successes'] <= 32)
            (32, True)
        """
        self._require_key_mode(False)
        return self._measure_rectangle(
            input_pair_difference, output_cross_pair_difference, trials,
            None, seed, None, exclude_returning_quartets)

    def measure_rectangle_trail_for_fixed_key(
        self, trail, key, trials, seed=None, exclude_returning_quartets=False,
    ):
        """Measure a retained rectangle trail and its endpoint differential."""
        from claasp.cipher_modules.models.candidate_validation import _as_int, _endpoints
        self._require_key_mode(True)
        _, alpha, _, beta = _endpoints(self.original_cipher, trail, "boomerang_scalar", {})
        return self._measure_rectangle(
            _as_int(alpha), _as_int(beta), trials, key, seed, trail,
            exclude_returning_quartets)

    def measure_rectangle_trail_for_permutation(
        self, trail, trials, seed=None, exclude_returning_quartets=False,
    ):
        """Measure a keyless retained rectangle trail and its differential."""
        from claasp.cipher_modules.models.candidate_validation import _as_int, _endpoints
        self._require_key_mode(False)
        _, alpha, _, beta = _endpoints(self.original_cipher, trail, "boomerang_scalar", {})
        return self._measure_rectangle(
            _as_int(alpha), _as_int(beta), trials, None, seed, trail,
            exclude_returning_quartets)

    def _find_optimal_round_split(
        self, fixed_values, solver_name, timeout_in_seconds, processes
    ):
        """Compare independently optimized local models for every valid split."""
        started = time.perf_counter()
        if self.middle_model != "local":
            raise ValueError(
                "Round-split optimization requires middle_model='local': "
                "exact-middle weights do not include the middle probability"
            )
        best = None
        fallback = None
        results = []
        all_proved = True
        for structure, model in self._round_split_models():
            result = model._search(
                -1, fixed_values, solver_name, timeout_in_seconds, processes
            )
            if fallback is None or result["status"] == "UNKNOWN":
                fallback = result
            results.append(
                {
                    "boomerang_structure": structure,
                    "status": result["status"],
                    "solver_status": result["solver_status"],
                    "total_weight": result["total_weight"],
                }
            )
            if result["solver_status"] not in (
                "OPTIMAL_SOLUTION", "UNSATISFIABLE"
            ):
                all_proved = False
            if self._better_round_split_result(result, best):
                best = result
        chosen = best if best is not None else fallback
        chosen["round_split_search"] = {
            "results": results,
            "all_splits_proven": all_proved,
            "best_split": best["boomerang_structure"] if best else None,
            "elapsed_seconds": time.perf_counter() - started,
        }
        return chosen

    def _round_split_models(self):
        """Yield every valid split with its model, reusing the current one."""
        rounds = self.original_cipher.number_of_rounds
        for top in range(rounds):
            for middle in range(1, rounds - top + 1):
                structure = {
                    "top_part_number_of_rounds": top,
                    "middle_part_number_of_rounds": middle,
                    "bottom_part_number_of_rounds": rounds - top - middle,
                }
                if structure == self.boomerang_structure:
                    yield structure, self
                else:
                    yield structure, type(self)(
                        self.original_cipher,
                        structure,
                        enforce_value_compatibility=self.enforce_value_compatibility,
                        middle_model=self.middle_model,
                        exclude_returning_quartets=self.exclude_returning_quartets,
                        fixed_parameters=self.fixed_parameters,
                    )

    @staticmethod
    def _better_round_split_result(result, best):
        """Check whether a solved split improves the current incumbent."""
        return result["status"] == "SATISFIABLE" and (
            best is None
            or float(result["total_weight"]) < float(best["total_weight"])
        )

    def find_all_boomerang_trails_with_fixed_weight(
        self,
        weight,
        fixed_values=None,
        solver_name=None,
        timeout_in_seconds=None,
        processes=None,
    ):
        """Enumerate all characteristics of the given weight using MiniZinc.

        INPUT:

        - ``weight`` -- estimated weight (outer-characteristic weight for exact middle), a nonnegative
          multiple of 0.01. The objective uses the class-level approximation.
        - ``fixed_values`` -- optional list from ``set_fixed_variables``;
          component IDs include ``upper_`` or ``lower_``. Defaults to the
          single-key setting and nonzero external state differences.
        - ``solver_name`` -- installed MiniZinc solver ID. By default, gecode is used
          for modular switches and CLAASP's default solver for AND-only models.
          Local modular probability predicates require float support (e.g. gecode).
          Exact-middle mode uses CLAASP's default integer solver instead.
        - ``timeout_in_seconds`` -- optional positive time limit, including
          flattening. A time limit may leave optimality unproved.
        - ``processes`` -- optional positive number of solver processes.

        OUTPUT: list of CLAASP solution dictionaries. Empty for an unsatisfiable
        model or a timeout before any solution; ``solver_status`` records
        completeness on returned solutions. Enumeration is of the encoded
        assignments, not aggregated external-difference probabilities.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: model = MznHadipourBoomerangModel(SimonBlockCipher(number_of_rounds=3), dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: result = model.find_all_boomerang_trails_with_fixed_weight(4, solver_name='gecode', timeout_in_seconds=1)  # optional - minizinc
        """
        return self._search(
            weight,
            fixed_values,
            solver_name,
            timeout_in_seconds,
            processes,
            all_solutions=True,
        )

    def find_all_boomerang_trails_with_weight_at_most(
        self,
        max_weight,
        min_weight=0,
        fixed_values=None,
        solver_name=None,
        timeout_in_seconds=None,
        processes=None,
    ):
        """Enumerate all characteristics up to the given weight using MiniZinc.

        INPUT:

        - ``max_weight`` -- estimated weight (outer-characteristic weight for exact middle), a nonnegative
          multiple of 0.01. The objective uses the class-level approximation.
        - ``min_weight`` -- nonnegative lower weight bound in bits (default: 0).
        - ``fixed_values`` -- optional list from ``set_fixed_variables``;
          component IDs include ``upper_`` or ``lower_``. Defaults to the
          single-key setting and nonzero external state differences.
        - ``solver_name`` -- installed MiniZinc solver ID. By default, gecode is used
          for modular switches and CLAASP's default solver for AND-only models.
          Local modular probability predicates require float support (e.g. gecode).
          Exact-middle mode uses CLAASP's default integer solver instead.
        - ``timeout_in_seconds`` -- optional positive time limit, including
          flattening. A time limit may leave optimality unproved.
        - ``processes`` -- optional positive number of solver processes.

        OUTPUT: list of CLAASP solution dictionaries. Empty for an unsatisfiable
        model or a timeout before any solution; ``solver_status`` records
        completeness on returned solutions. Enumeration is of the encoded
        assignments, not aggregated external-difference probabilities.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: model = MznHadipourBoomerangModel(SimonBlockCipher(number_of_rounds=3), dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: result = model.find_all_boomerang_trails_with_weight_at_most(4, solver_name='gecode', timeout_in_seconds=1)  # optional - minizinc
        """
        return self._search(
            None,
            fixed_values,
            solver_name,
            timeout_in_seconds,
            processes,
            all_solutions=True,
            max_weight=max_weight,
            min_weight=min_weight,
        )
