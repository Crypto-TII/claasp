"""Exact retained-bit quartet constraints and independent-pair measurement."""

from importlib import import_module
from itertools import chain
from math import expm1, log, log2

from claasp.representations.constraints.sat import BooleanCNFModel, CNFFormula
from claasp.representations.constraints.sat.encoding import resolved_selection_variable_names

_UPPER = ((0, 1), (2, 3))
_LOWER = ((0, 2), (1, 3))


def _packed(value, width, label):
    if type(value) is not int or not 0 <= value < 1 << width:
        raise ValueError(f"{label} must fit {width} bits")
    return value


class BoomerangQuartetModel:
    """Encode four concrete executions with shared fixed non-data inputs.

    Retained terms are tuples of direction, graph selection, packed value
    and bit mask. An unset bit of the mask imposes no constraint.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> model = BoomerangQuartetModel(Identity(2), 1, 2)
        >>> len(model.projection) == 2
        True
    """

    def __init__(
        self,
        primitive,
        alpha,
        beta,
        *,
        data_input=None,
        fixed_parameters=None,
        retained=(),
        fixed_input_bits=None,
        exclude_returning=False,
    ):
        graph = primitive.graph
        if data_input is None:
            data_input = (
                "plaintext" if "plaintext" in graph.input_arrays else next(iter(graph.input_arrays))
            )
        self._data = graph.input(data_input)[:]
        self._output = graph.output
        self._primitive = primitive
        self._width = self._data.array_type.encoded_bit_size
        if (
            self._width is None
            or self._output is None
            or self._output.array_type.encoded_bit_size != self._width
        ):
            raise ValueError("quartets require equal fixed data and output widths")
        self.alpha = _packed(alpha, self._width, "alpha")
        self.beta = _packed(beta, self._width, "beta")
        if not self.alpha or not self.beta:
            raise ValueError("quartet differences must be nonzero")
        self._parameters = dict(fixed_parameters or {})
        if set(self._parameters) != set(graph.input_arrays) - {data_input}:
            raise ValueError("fix each non-data input explicitly")
        self._terms = tuple(retained)
        for direction, selection, expected, mask in self._terms:
            if direction not in ("upper", "lower"):
                raise ValueError("retained direction must be upper or lower")
            width = len(self._names(selection))
            _packed(expected, width, "retained value")
            _packed(mask, width, "retained mask")
        self._fixed = fixed_input_bits
        self._exclude_returning = exclude_returning

    def _names(self, selection):
        return tuple(
            chain.from_iterable(resolved_selection_variable_names(self._primitive, selection))
        )

    @property
    def projection(self):
        """Return the first-plaintext projection in MSB-first order."""
        return tuple(f"quartet_0_{name}" for name in self._names(self._data))

    def check_feasibility(self, solver):
        """Return the solver's status and retained quartet witness, when available."""
        return solver.solve(self.cnf_formula())

    def count_projected(self, solver, *, limit=1000, rectangle=False):
        """Count projected witnesses up to a limit and report exhaustion.

        A boomerang projects the first input. An independent-pair rectangle
        projects the first and third inputs. All other variables are eliminated
        by satisfiability and each projected assignment is blocked once.
        """
        from claasp.drivers.solvers import SatStatus

        if type(limit) is not int or limit < 1:
            raise ValueError("limit must be positive")
        formula = self.cnf_formula()
        projection = self.projection
        if rectangle:
            projection += tuple(f"quartet_2_{name}" for name in self._names(self._data))
        indices = {name: index for index, name in enumerate(formula.variables, 1)}
        clauses: list[tuple[int, ...]] = []
        while len(clauses) <= limit:
            result = solver.solve(
                CNFFormula(
                    formula.variables,
                    formula.clauses + tuple(clauses),
                    formula.provenance + ("block_quartet_projection",) * len(clauses),
                )
            )
            if result.status is SatStatus.UNSATISFIABLE:
                return {"count": len(clauses), "complete": True}
            if result.status is not SatStatus.SATISFIABLE or len(clauses) == limit:
                return {"count": len(clauses), "complete": False}
            assignment = result.assignment
            if assignment is None or not formula.is_satisfied(assignment):
                raise RuntimeError("invalid quartet witness")
            clauses.append(
                tuple(-indices[name] if assignment[name] else indices[name] for name in projection)
            )
        raise AssertionError("unreachable quartet counting loop")

    def cnf_formula(self):
        """Generate clauses without invoking an exact or approximate counter."""
        source = BooleanCNFModel(self._primitive).cnf_formula()
        size = len(source.variables)
        names = [f"quartet_{i}_{name}" for i in range(4) for name in source.variables]
        indices = {name: i for i, name in enumerate(names, 1)}
        clauses = [
            tuple(literal + size * run if literal > 0 else literal - size * run for literal in row)
            for run in range(4)
            for row in source.clauses
        ]
        labels = list(source.provenance) * 4

        def add(row):
            clauses.append(row)
            labels.append("quartet_boundary")

        def fixed(selection, value, mask, executions):
            variables = self._names(selection)
            value = _packed(value, len(variables), "fixed value")
            mask = _packed(mask, len(variables), "fixed mask")
            for execution in executions:
                for position, name in enumerate(reversed(variables)):
                    if mask >> position & 1:
                        variable = indices[f"quartet_{execution}_{name}"]
                        add((variable if value >> position & 1 else -variable,))

        def difference(selection, value, mask, pairs):
            variables = self._names(selection)
            value = _packed(value, len(variables), "retained value")
            mask = _packed(mask, len(variables), "retained mask")
            for left, right in pairs:
                for position, name in enumerate(reversed(variables)):
                    if mask >> position & 1:
                        a, b = (indices[f"quartet_{i}_{name}"] for i in (left, right))
                        if value >> position & 1:
                            add((a, b))
                            add((-a, -b))
                        else:
                            add((-a, b))
                            add((a, -b))

        mask = (1 << len(self.projection)) - 1
        difference(self._data, self.alpha, mask, _UPPER)
        difference(self._output, self.beta, mask, _LOWER)
        for direction, selection, value, retained_mask in self._terms:
            pairs = {"upper": _UPPER, "lower": _LOWER}[direction]
            difference(selection, value, retained_mask, pairs)
        for name, value in self._parameters.items():
            selection = self._primitive.graph.input(name)[:]
            fixed(selection, value, (1 << len(self._names(selection))) - 1, range(4))
        if self._fixed is not None:
            retained_mask, value, scope = self._fixed
            executions = {"first_plaintext": (0,), "initial_pair": (0, 1), "quartet": range(4)}
            if scope not in executions:
                raise ValueError("unknown fixed-input scope")
            if scope != "first_plaintext" and self.alpha & retained_mask:
                raise ValueError("input pair difference changes shared fixed bits")
            fixed(self._data, value, retained_mask, executions[scope])
        if self._exclude_returning:
            for returning in (0, 1):
                bits = []
                for bit, name in enumerate(self._names(self._data)):
                    a, b = (indices[f"quartet_{i}_{name}"] for i in (returning, 2))
                    names.append(f"quartet_distinct_{returning}_{bit}")
                    d = len(names)
                    bits.append(d)
                    for row in ((-a, -b, -d), (a, b, -d), (-a, b, d), (a, -b, d)):
                        add(row)
                add(tuple(bits))
        return CNFFormula(tuple(names), tuple(clauses), tuple(labels))


def measure_rectangle(
    primitive,
    alpha,
    beta,
    *,
    trials,
    seed=0,
    fixed_parameters=None,
    retained=(),
    exclude_returning=False,
):
    """Estimate the crossed-output event from two independent plaintext pairs.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> result = measure_rectangle(Identity(2), 1, 2, trials=64, seed=7)
        >>> result["trials"], result["event"]
        (64, 'independent_pair_rectangle')
    """
    import numpy as np

    query = BoomerangQuartetModel(
        primitive,
        alpha,
        beta,
        fixed_parameters=fixed_parameters,
        retained=retained,
        exclude_returning=exclude_returning,
    )
    if type(trials) is not int or trials < 1:
        raise ValueError("trials must be positive")
    rng = np.random.default_rng(seed)
    width = len(query.projection)
    data = query._data.source.source_id
    mask = (1 << width) - 1
    hits = trail_hits = 0
    for _ in range(trials):
        x, y = (int.from_bytes(rng.bytes((width + 7) // 8), "big") & mask for _ in range(2))
        if exclude_returning and y in (x, x ^ alpha):
            continue
        inputs = tuple({**query._parameters, data: state} for state in (x, x ^ alpha, y, y ^ alpha))
        if query._terms:
            traces = tuple(primitive.evaluate_with_trace(item) for item in inputs)
            outputs = tuple(
                primitive._encode_boundary(item.output, query._output.array_type) for item in traces
            )
        else:
            traces = ()
            outputs = tuple(primitive.evaluate(item) for item in inputs)
        a, b, c, d = outputs
        if any(type(value) is not int for value in outputs):
            raise ValueError("rectangle evaluation requires packed integer outputs")
        if (a ^ c) != beta or (b ^ d) != beta:
            continue
        hits += 1
        if traces and _matches_retained(query, traces):
            trail_hits += 1
    result = {
        "event": "independent_pair_rectangle",
        "trials": trials,
        "hits": hits,
        "probability": hits / trials,
        "zero_hit_upper_95": -expm1(log(0.05) / trials) if hits == 0 else None,
        "seed": seed,
    }
    if query._terms:
        result.update(
            trail_hits=trail_hits,
            trail_probability=trail_hits / trials,
            trail_zero_hit_upper_95=-expm1(log(0.05) / trials) if trail_hits == 0 else None,
        )
    return result


def _matches_retained(query, traces):
    for direction, selection, expected, retained_mask in query._terms:
        observed = tuple(
            query._primitive._encode_boundary(
                query._primitive._resolve_selection(selection, trace.values), selection.array_type
            )
            for trace in traces
        )
        pairs = {"upper": _UPPER, "lower": _LOWER}[direction]
        if any((observed[a] ^ observed[b] ^ expected) & retained_mask for a, b in pairs):
            return False
    return True


def measure_speck_boomerang(alpha, beta, *, rounds, key, trials, seed=0, backend="numpy"):
    """Measure fixed-key SPECK32/64 endpoint quartets on NumPy or CUDA.

    Both evaluators use the same seeded NumPy plaintext stream. CUDA uses
    optional CuPy and reports an error if its runtime is unavailable.

    EXAMPLES::

        >>> result = measure_speck_boomerang(1, 2, rounds=1, key=0, trials=16)
        >>> result["trials"], result["backend"]
        (16, 'numpy')
    """
    import numpy as np

    from claasp.analysis.boomerang import _expand_key

    _packed(alpha, 32, "alpha")
    _packed(beta, 32, "beta")
    _packed(key, 64, "key")
    if not alpha or not beta:
        raise ValueError("boomerang differences must be nonzero")
    if type(rounds) is not int or not 1 <= rounds <= 22:
        raise ValueError("rounds must lie in 1..22")
    if type(trials) is not int or trials <= 0:
        raise ValueError("trials must be positive")
    if backend not in ("numpy", "cuda"):
        raise ValueError("backend must be numpy or cuda")
    try:
        xp = np if backend == "numpy" else import_module("cupy")
    except ImportError as exc:
        raise RuntimeError("CUDA measurement requires CuPy") from exc

    def left_rotate(word, amount):
        return ((word << amount) | (word >> (16 - amount))) & 65535

    key_words = tuple((key >> shift) & 65535 for shift in (48, 32, 16, 0))
    round_keys = _expand_key(key_words, rounds)

    def encrypt(words):
        left, right = words >> 16, words & 65535
        for round_key in round_keys:
            left = ((left_rotate(left, 9) + right) & 65535) ^ round_key
            right = left_rotate(right, 2) ^ left
        return (left << 16) | right

    def decrypt(words):
        left, right = words >> 16, words & 65535
        for round_key in reversed(round_keys):
            right = left_rotate(right ^ left, 14)
            left = left_rotate(((left ^ round_key) - right) & 65535, 7)
        return (left << 16) | right

    rng = np.random.default_rng(seed)
    full_hits = nondegenerate_hits = 0
    for start in range(0, trials, 16384):
        first = xp.asarray(rng.integers(0, 1 << 32, min(16384, trials - start), dtype=np.uint32))
        second = first ^ alpha
        returned_first = decrypt(encrypt(first) ^ beta)
        returned_second = decrypt(encrypt(second) ^ beta)
        full = (returned_first ^ returned_second) == alpha
        nondegenerate = full & (returned_first != first) & (returned_first != second)
        full_hits += int(xp.count_nonzero(full))
        nondegenerate_hits += int(xp.count_nonzero(nondegenerate))
    return {
        "backend": backend,
        "trials": trials,
        "seed": seed,
        "full_hits": full_hits,
        "nondegenerate_hits": nondegenerate_hits,
        "returning_hits": full_hits - nondegenerate_hits,
    }


def find_rectangle_trail(primitive, *, switch_round=None, minimize_weight=False, **options):
    """Search the restricted local switch relation shared with boomerang trails.

    Use independent-pair counting or measurement to estimate rectangle
    probability. The search objective ranks the outer characteristics.

    EXAMPLES::

        >>> callable(find_rectangle_trail)
        True
    """
    from claasp.analysis.boomerang_search import BoomerangAnalysis

    analysis = BoomerangAnalysis(primitive, switch_round=switch_round)
    search = analysis.find_lowest_weight_trail if minimize_weight else analysis.find_one_trail
    result = search(**options)
    if result.trail is None:
        return {"search": result, "characteristic_estimate": None}
    width = primitive.graph.output.array_type.encoded_bit_size
    log_probability = (
        sum(log2(probability) for _, _, probability in result.trail.switches)
        - 2 * result.trail.outer_weight
        - width
    )
    return {
        "search": result,
        "characteristic_estimate": {
            "kind": "independent_pair_characteristic_estimate",
            "crossing_difference_bits": width,
            "log2_probability": log_probability,
            "probability": 2**log_probability,
        },
    }


__all__ = [
    "BoomerangQuartetModel",
    "find_rectangle_trail",
    "measure_rectangle",
    "measure_speck_boomerang",
]
