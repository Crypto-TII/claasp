# cipher types
BLOCK_CIPHER = "block_cipher"
STREAM_CIPHER = "stream_cipher"
TWEAKABLE_BLOCK_CIPHER = "tweakable_block_cipher"
PERMUTATION = "permutation"
HASH_FUNCTION = "hash_function"

# cipher inputs
INPUT_KEY = "key"
INPUT_PLAINTEXT = "plaintext"
INPUT_INITIALIZATION_VECTOR = "initialization_vector"
INPUT_NONCE = "nonce"
INPUT_MESSAGE = "input_message"
INPUT_STATE = "input_state"
INPUT_BLOCK_COUNT = "input_block_count"
INPUT_TWEAK = "input_tweak"
INPUT_FRAME = "input_frame"

# component types
CIPHER_INPUT = "cipher_input"
INTERMEDIATE_OUTPUT = "intermediate_output"
CIPHER_OUTPUT = "cipher_output"
PADDING = "padding"
CONSTANT = "constant"
WORD_OPERATION = "word_operation"
MIX_COLUMN = "mix_column"
LINEAR_LAYER = "linear_layer"
PERMUTATION_COMPONENT = "permutation"
SBOX = "sbox"
FSR = "fsr"

# model types
CIPHER = "cipher"
XOR_DIFFERENTIAL = "xor_differential"
XOR_LINEAR = "xor_linear"
XOR_DIFFERENTIAL_LINEAR_ONE_SOLUTION = "xor_differential_linear_one_solution"
XOR_DIFFERENTIAL_LINEAR_OPTIMAL_SOLUTION = "xor_differential_linear_optimal_solution"
DETERMINISTIC_TRUNCATED_XOR_DIFFERENTIAL = "deterministic_truncated_xor_differential"
PROBABILISTIC_TRUNCATED_XOR_DIFFERENTIAL = "probabilistic_truncated_xor_differential"
WINDOWED_PROBABILISTIC_TRUNCATED_XOR_DIFFERENTIAL = "windowed_probabilistic_truncated_xor_differential"
PROBABILISTIC_TRUNCATED_XOR_DIFFERENTIAL_ONE_SOLUTION = "probabilistic_truncated_xor_differential_one_solution"
PROBABILISTIC_TRUNCATED_XOR_DIFFERENTIAL_OPTIMAL_SOLUTION = "probabilistic_truncated_xor_differential_optimal_solution"
IMPOSSIBLE_XOR_DIFFERENTIAL = "impossible_xor_differential"
BOOMERANG_XOR_DIFFERENTIAL = "boomerang_xor_differential"
XOR_QUASIDIFFERENTIAL = "xor_quasidifferential"
# cipher inverse
CIPHER_INVERSE_SUFFIX = "_inverse"

# the "solver_status" of a search for the lowest weight trail that may stop before proving it (as in MiniZinc):
# the trail is proved to have the lowest weight, or it is only a trail (its "status" is SATISFIABLE in both cases)
OPTIMAL_SOLUTION = "OPTIMAL_SOLUTION"
SATISFIED = "SATISFIED"

# models
SATISFIABLE = "SATISFIABLE"
UNSATISFIABLE = "UNSATISFIABLE"
# the solver stopped before finding a solution or proving that there is none: e.g. it reached a limit (time, conflicts,
# memory), was interrupted (e.g. by Ctrl+C or a job manager), or cannot prove that there is no solution. It is an
# answer, but not a proof either way; the SAT and SMT models give the reason, when known, in the "unknown_reason" of
# their solutions
UNKNOWN = "UNKNOWN"
