from datetime import timedelta
import math
import time
from minizinc import Instance, Model, Solver, Status
from claasp.cipher_modules.models.cp.mzn_model import MznModel
from claasp.cipher_modules.models.cp.minizinc_utils.mzn_continuous_predicates import get_continuous_operations
from claasp.name_mappings import CONSTANT, INTERMEDIATE_OUTPUT, CIPHER_OUTPUT, WORD_OPERATION

class MznDifferentialTruncatedLinearModel(MznModel):
    def __init__(self, cipher):
        super().__init__(cipher)
        self.added_component_ids = set()


    def build_differential_truncated_linear_trail_model(self, fixed_values=[]):
        component_and_model_types = []
        self.added_component_ids = set() 
        operation_types = ["MODADD", "ROTATE", "XOR"]
        component_types = [CONSTANT, INTERMEDIATE_OUTPUT, CIPHER_OUTPUT, WORD_OPERATION]

        fixed_constraints = []
        if fixed_values:
            fixed_constraints = self.fix_variables_value_constraints(fixed_values)
        
        for component in self._cipher.get_all_components():
            operation = component.description[0]
            if component.type not in component_types or (
                WORD_OPERATION == component.type and operation not in operation_types
            ):
                print(f"{component.id} not yet implemented")
            else:
                component_and_model_types.append({
                    "component_object": component,
                    "model_type": "cp_truncated_differential_linear_propagation_constraints"
                })
                self.added_component_ids.add(component.id)

        self.build_generic_cp_model_from_dictionary(
            component_and_model_types, 
            fixed_variables=fixed_values
        )

        # Ensure fixed-value constraints are explicitly included even when
        # generic model builder does not prepend them.
        self._model_constraints = fixed_constraints

        self.init_input_declarations()

        self._model_constraints.extend(self.connect_components())
        self._variables_declarations.insert(0, get_continuous_operations())
        self.add_linear_mask_variables()
