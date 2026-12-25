"""CP encodings of local S-box transition relations."""

from typing import cast

from claasp.components import BitVectorSBox
from claasp.representations.constraints import (
    ConstraintBackend,
    ConstraintModelApplication,
    _direct_model,
    _verified_model,
)
from claasp.representations.constraints.cp.model import MiniZincModel
from claasp.semantics import XOR_DIFFERENTIAL
from claasp.semantics.cryptanalysis import (
    BoomerangSwitchTable,
    PropagationProblem,
    SBoxBoomerangSemantics,
)


class SBoxXorDifferentialCPModel:
    """Exact local feasibility model for possible and impossible differences.

    EXAMPLES::

        >>> from claasp.components import BitVectorSBox
        >>> from claasp.primitives import Present
        >>> primitive = Present(number_of_rounds=1)
        >>> sbox = next(item for item in primitive.graph.components if isinstance(item, BitVectorSBox))
        >>> problem = PropagationProblem(
        ...     primitive, XOR_DIFFERENTIAL, component_ids=(sbox.component_id,)
        ... )
        >>> model = SBoxXorDifferentialCPModel(problem, sbox.component_id, 1, 3)
        >>> query = model.cp_model()
        >>> query.constraints[-2:]
        ('constraint input_difference = 1;', 'constraint output_difference = 3;')
    """

    model_provenance = _direct_model(
        ConstraintBackend.CP,
        "SBoxXorDifferentialCPModel",
        "xor_differential",
        "exhaustive DDT table constraint",
        "The feasible rows are enumerated directly from the supplied S-box table.",
    )

    def __init__(
        self,
        problem: PropagationProblem,
        component_id: str,
        input_difference: int,
        output_difference: int,
    ) -> None:
        if problem.semantics != XOR_DIFFERENTIAL:
            raise ValueError("impossible-pair CP lowering requires XOR-differential semantics")
        component = next(
            (item for item in problem.components if item.component_id == component_id), None
        )
        if not isinstance(component, BitVectorSBox):
            raise ValueError("component_id must select a scoped bit-vector S-box")
        width = component.output_type.unit_count
        limit = 1 << width
        if not 0 <= input_difference < limit or not 0 <= output_difference < limit:
            raise ValueError("difference is outside the S-box width")
        self.problem = problem
        self.component = component
        self.input_difference = input_difference
        self.output_difference = output_difference

    def cp_model(self) -> MiniZincModel:
        """Return a table whose absence of a fixed pair proves impossibility."""

        semantics = self.problem.provider_for(self.component)
        width = self.component.output_type.unit_count
        feasible = [
            (source, target)
            for source in range(1 << width)
            for target in range(1 << width)
            if semantics.transition((source,), target).is_possible
        ]
        values = ",".join(str(item) for row in feasible for item in row)
        declarations = (
            f"array[0..{len(feasible) - 1}, 1..2] of int: transitions = "
            f"array2d(0..{len(feasible) - 1}, 1..2, [{values}]);",
            f"var 0..{(1 << width) - 1}: input_difference;",
            f"var 0..{(1 << width) - 1}: output_difference;",
        )
        constraints = (
            "constraint table([input_difference,output_difference], transitions);",
            f"constraint input_difference = {self.input_difference};",
            f"constraint output_difference = {self.output_difference};",
        )
        return MiniZincModel(
            declarations,
            constraints,
            includes=('include "table.mzn";',),
            provenance=self.problem.provenance,
            constraint_models=(
                ConstraintModelApplication(
                    self.model_provenance, (cast(str, self.component.component_id),)
                ),
            ),
        )


class SBoxBoomerangCPModel:
    """Exact BCT, UBCT, LBCT or EBCT table lowering for one bijective S-box.

    Parameters
        ``table`` selects the local switch table (default ``"bct"``).
        ``input_difference`` and ``output_difference`` optionally fix the
        upper input and lower output difference; ``upper_output_difference``
        (UBCT/EBCT) and ``lower_input_difference`` (LBCT/EBCT) fix the
        retained middle differences.

    Raises
        ``TypeError`` for a non-S-box component and ``ValueError`` for an
        unknown table, a difference outside the S-box width, or a fixed
        difference that the selected table does not retain.

    EXAMPLES::

        >>> from claasp.components import BitVectorSBox
        >>> from claasp.primitives import Present
        >>> primitive = Present(number_of_rounds=1)
        >>> sbox = next(item for item in primitive.graph.components if isinstance(item, BitVectorSBox))
        >>> model = SBoxBoomerangCPModel(sbox, input_difference=1, output_difference=2)
        >>> query = model.cp_model()
        >>> query.constraints[-2:]
        ('constraint input_difference = 1;', 'constraint output_difference = 2;')
        >>> query.solve
        'solve maximize quartet_count;'
        >>> extended = SBoxBoomerangCPModel(sbox, table="ebct", upper_output_difference=7)
        >>> extended.cp_model().constraints[0]
        'constraint table([input_difference, upper_output_difference, lower_input_difference, output_difference, quartet_count], ebct);'
        >>> entry = extended.decode({"input_difference": 1, "upper_output_difference": 7,
        ...     "lower_input_difference": 13, "output_difference": 2, "quartet_count": 4})
        >>> (entry.table.value, entry.weight)
        ('ebct', 2.0)
    """

    model_provenance = _verified_model(
        ConstraintBackend.CP,
        "SBoxBoomerangCPModel",
        "boomerang",
        "exhaustive BCT table constraint",
        "10.1007/978-3-319-78375-8_22",
        "Boomerang Connectivity Table: A New Cryptanalysis Tool",
        "section 3.1, equation (4) and Definition 3.1",
    )

    def __init__(
        self,
        component: BitVectorSBox,
        input_difference=None,
        output_difference=None,
        *,
        table="bct",
        upper_output_difference=None,
        lower_input_difference=None,
    ) -> None:
        if not isinstance(component, BitVectorSBox):
            raise TypeError("component must be a BitVectorSBox")
        semantics = SBoxBoomerangSemantics(component.table)
        try:
            selected = BoomerangSwitchTable(table)
        except ValueError as error:
            raise ValueError("table must be one of bct, ubct, lbct or ebct") from error
        fixed = {
            "input_difference": input_difference,
            "upper_output_difference": upper_output_difference,
            "lower_input_difference": lower_input_difference,
            "output_difference": output_difference,
        }
        for name, value in fixed.items():
            if value is not None and (
                not isinstance(value, int) or not 0 <= value < len(component.table)
            ):
                raise ValueError(f"{name} must fit the S-box width")
        self.component = component
        self.semantics = semantics
        self.table = selected
        self.columns = tuple(
            name
            for name in fixed
            if (name != "upper_output_difference" or selected.retains_upper_output)
            and (name != "lower_input_difference" or selected.retains_lower_input)
        )
        unused = [
            name for name, value in fixed.items() if value is not None and name not in self.columns
        ]
        if unused:
            raise ValueError(f"{unused[0]} is not retained by the {selected.value} table")
        self.fixed = {name: value for name, value in fixed.items() if value is not None}
        self.input_difference = input_difference
        self.output_difference = output_difference

    def cp_model(self) -> MiniZincModel:
        """Lower every nonzero table entry with its exact quartet count."""

        rows = sorted(self.semantics.switch_counts(self.table.value).items())
        flattened = ",".join(str(value) for key, count in rows for value in (*key, count))
        limit = len(self.component.table) - 1
        name = self.table.value
        width = len(self.columns) + 1
        declarations = (
            f"array[0..{len(rows) - 1}, 1..{width}] of int: {name} = "
            f"array2d(0..{len(rows) - 1}, 1..{width}, [{flattened}]);",
            *(f"var 0..{limit}: {column};" for column in self.columns),
            f"var 1..{len(self.component.table)}: quartet_count;",
        )
        constraints = [
            f"constraint table([{', '.join(self.columns)}, quartet_count], {name});",
            *(f"constraint {column} = {value};" for column, value in self.fixed.items()),
        ]
        return MiniZincModel(
            declarations,
            tuple(constraints),
            includes=('include "table.mzn";',),
            solve="solve maximize quartet_count;",
            provenance=(f"exact exhaustive {name.upper()} for {self.component.component_id}",),
            constraint_models=(
                ConstraintModelApplication(
                    self.model_provenance, (cast(str, self.component.component_id),)
                ),
            ),
        )

    def decode(self, assignment):
        """Decode and independently recompute the selected table entry."""

        values = {column: int(assignment[column]) for column in self.columns}
        entry = self.semantics.connectivity(
            values.pop("input_difference"), values.pop("output_difference"), **values
        )
        if entry.count != int(assignment["quartet_count"]):
            raise ValueError("MiniZinc returned an invalid boomerang table count")
        return entry


SBoxDifferenceCPModel = SBoxXorDifferentialCPModel
