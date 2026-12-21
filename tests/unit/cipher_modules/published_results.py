"""
Published results against which the tests validate the trail search models of ``claasp/cipher_modules/models``:
published trails, given round by round, and the weights of the best trails of several ciphers, each with the paper it
comes from, a published quasidifferential characteristic, and the fixed values that put a published trail, or its
ends, into a model.

The SAT and MILP models are tested on the same data. The module is imported as ``published_results``: as the tests are
not packages, pytest puts the folder of ``tests/unit/cipher_modules/conftest.py``, where this module is, on the path.
"""
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT

# ---------------------------------------------------------------------------------------------------------------------
# XOR differential trails, single key
# ---------------------------------------------------------------------------------------------------------------------

# Published single-key differential trails of Speck32/64, given as the (left right) differences before the first round
# and after each round.
# Biryukov, Velichkov, "Automatic Search for Differential Trails in ARX Ciphers", CT-RSA 2014, extended version
# (https://orbilu.uni.lu/bitstream/10993/17183/1/automatic-search-arx-trails.pdf), Table 5: 9 rounds, weight 31.
SPECK32_9_ROUNDS_TRAIL_CT_RSA_2014 = (
    0x0A604205, 0x02110A04, 0x28000010, 0x00400000, 0x80008000,
    0x81008102, 0x8000840A, 0x850A9520, 0x802AD4A8, 0x00A8520B,
)
# Biryukov, Velichkov, Le Corre, "Automatic Search for the Best Trails in ARX: Application to Block Cipher Speck",
# FSE 2016: the best 9-round trail, weight 30, as stored by the authors' tool (https://github.com/vesselinux/yaarx,
# include/speck-trails.hh, g_trail_n16_best). Its input and output are the differential checked in
# test_compute_xor_differential_weight.
SPECK32_9_ROUNDS_BEST_TRAIL = (
    0x8054A900, 0x0000A402, 0xA4023408, 0x50C080E0, 0x01810203,
    0x000C0800, 0x20000000, 0x00400040, 0x80408140, 0x00400542,
)
# The weights of the best trails of Speck32 for 1 to 8 rounds and of Speck48 for 1 to 9 rounds, from the same tool
# (g_best_B_log2 and g_best_B for WORD_SIZE 16 and 24 in tests/speck-best-diff-search-tests.cc), also in Sun, Wang,
# Wang, "Accelerating the Search of Differential and Linear Characteristics with the SAT Method", ToSC 2021(1)
# (https://doi.org/10.46586/tosc.v2021.i1.269-315), Table 10, rows PrOpt.
SPECK32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS = (0, 1, 3, 5, 9, 13, 18, 24)
SPECK48_BEST_DIFFERENTIAL_TRAIL_WEIGHTS = (0, 1, 3, 6, 10, 14, 19, 26, 33)

# Zhou, Zhang, Ding, Xiang, "Improving the MILP-based Security Evaluation Algorithm against Differential/Linear
# Cryptanalysis Using A Divide-and-Conquer Approach", ToSC 2019(4) (https://doi.org/10.13154/tosc.v2019.i4.438-469),
# Table 8: the best 18-round differential trail of PRESENT, weight 78, given as the input differences of the S-boxes of
# each round. The per-round weights of its first 8 rounds are 4, 4, 4, 4, 4, 6, 4, 6, that is 36 in total.
PRESENT_18_ROUNDS_DIFFERENTIAL_TRAIL = (
    0x0000000000001001, 0x0009000000000009, 0x0000100100000000, 0x0000000009000900, 0x0000004400000000,
    0x0000030000000300, 0x0000000000000404, 0x0000000500000005, 0x0000000000000101, 0x0005000000000005,
    0x0000000000001001, 0x0009000000000009, 0x0000100100000000, 0x0900000000000900, 0x0000400400000000,
    0x0000090000000900, 0x0000040400000000, 0x0000050000000500,
)
# Delaune, Derbez, Huynh, Minier, Mollimard, Prud'homme, "SKINNY with Scalpel: Comparing Tools for Differential
# Analysis" (https://eprint.iacr.org/2020/1402), Table 5: the best 7-round single-key differential trail of SKINNY-64,
# weight 52, given as the differences before the S-boxes of each round (the four rows of the state).
SKINNY64_7_ROUNDS_TRAIL = (
    0x0040444444404400, 0x0000002002002002, 0x0010000000000001, 0x0000008000000080,
    0x0400000000040000, 0x0000020002000000, 0x0001000000110001,
)

# Sun, Wang, Wang, "Accelerating the Search of Differential and Linear Characteristics with the SAT Method",
# ToSC 2021(1) (https://doi.org/10.46586/tosc.v2021.i1.269-315): the weights of the best differential trails for 1 to 8
# rounds of Simon32 (Table 9, as in Table 1 of Kolbl, Leander, Tiessen, "Observations on the SIMON Block Cipher
# Family", CRYPTO 2015) and for 1 to 6 rounds of PRESENT (Table 3) and RECTANGLE (Table 6).
SIMON32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS = (0, 2, 4, 6, 8, 12, 14, 18)
PRESENT_BEST_DIFFERENTIAL_TRAIL_WEIGHTS = (2, 4, 8, 12, 20, 24)
RECTANGLE_BEST_DIFFERENTIAL_TRAIL_WEIGHTS = (2, 4, 7, 10, 14, 18)
# Delaune, Derbez, Huynh, Minier, Mollimard, Prud'homme, "SKINNY with Scalpel: Comparing Tools for Differential
# Analysis" (https://eprint.iacr.org/2020/1402), Table 2: the lowest numbers of active S-boxes of SKINNY-64 in the
# single-key setting for 3 to 7 rounds are 5, 8, 12, 16 and 26. Since the best probability of the S-box is 2^-2, the
# weight of a trail is at least twice its number of active S-boxes, and the best trails reach this bound: for 7 rounds
# the paper finds 2^-52 (Table 3). For 1 to 7 rounds, the lowest numbers of active S-boxes are also in Beierle et al.,
# "The SKINNY Family of Block Ciphers and its Low-Latency Variant MANTIS", CRYPTO 2016, full version
# (https://eprint.iacr.org/2016/660), Table 7, row "SK".
SKINNY64_BEST_DIFFERENTIAL_TRAIL_WEIGHTS = (2, 4, 10, 16, 24, 32, 52)

# ---------------------------------------------------------------------------------------------------------------------
# XOR differential trails, related key
# ---------------------------------------------------------------------------------------------------------------------

# Sadeghi, Rijmen, Bagheri, "Proposing an MILP-based method for the experimental verification of difference-based
# trails: application to SPECK, SIMECK", Designs, Codes and Cryptography 89(9), 2021, pp. 2113-2155, Appendix A.1:
# related-key differential trails of Speck32/64, given as
# - ``key``: the difference of the master key (l2, l1, l0, k0), that is the 64 bits of the key input;
# - ``round_keys``: the differences of the round keys k0, k1, ...;
# - ``states``: the (left, right) differences after each round. As the paper does not count the modular addition of
#   the first round, the first row is (output of the first modular addition, right difference rotated left by 2);
# - ``key_weight`` and ``data_weight``: the weights of the modular additions of the key schedule and of the rounds
#   after the first one.
# Table 11 is not used: as printed, four rounds of its key schedule and one of its data rounds are impossible.
SPECK32_10_ROUNDS_RELATED_KEY_TRAIL = {  # Table 9
    "key": (0x2800, 0x0200, 0x0080, 0x0001),
    "round_keys": (0x0001, 0x0004, 0x0010, 0x0000, 0x0000, 0x0000, 0x8000, 0x8002, 0x8008, 0x812A),
    "states": (
        (0x0204, 0x0005), (0x0205, 0x0200), (0x0800, 0x0000), (0x0000, 0x0000), (0x0000, 0x0000), (0x0000, 0x0000),
        (0x0000, 0x0000), (0x8000, 0x8000), (0x0102, 0x0100), (0x850A, 0x810A), (0x152A, 0x1100),
    ),
    "key_weight": 7,
    "data_weight": 13,
}
SPECK32_13_ROUNDS_RELATED_KEY_TRAIL = {  # Table 12
    "key": (0x4000, 0x1880, 0x0400, 0x0009),
    "round_keys": (
        0x0009, 0x0025, 0x0080, 0x0200, 0x0800, 0x0000, 0x0000, 0x0000, 0x0040, 0x01C0, 0x0140, 0x8440, 0x1543,
    ),
    "states": (
        (0x560B, 0x020A), (0x5602, 0x5408), (0x5081, 0x00A0), (0x0281, 0x0001), (0x0004, 0x0000), (0x0000, 0x0000),
        (0x0000, 0x0000), (0x0000, 0x0000), (0x0000, 0x0000), (0x0040, 0x0040), (0x8100, 0x8000), (0x8042, 0x8040),
        (0x8100, 0x8002), (0x9443, 0x9449),
    ),
    "key_weight": 23,
    "data_weight": 24,
}

# ---------------------------------------------------------------------------------------------------------------------
# XOR linear trails
# ---------------------------------------------------------------------------------------------------------------------

# Liu, Wang, Rijmen, "Automatic Search of Linear Trails in ARX with Applications to SPECK and Chaskey", ACNS 2016
# (https://www.esat.kuleuven.be/cosic/publications/article-2657.pdf).
# Table 3: a 10-round trail of Speck48 with correlation 2^-22 (Table 2), given as the (left right) masks before the
# first round and after each round.
SPECK48_10_ROUNDS_LINEAR_TRAIL = (
    0x800121158021, 0x018100200101, 0x000100000001, 0x000001000000, 0x098000080000, 0x406100406800,
    0x00024B00420A, 0x0010405E1042, 0x9082C0F082D0, 0x00001880D09B, 0xDE84DCC684DC,
)
# Table 6: the input and output masks of a 9-round linear hull of Speck32. Its best trail has correlation 2^-15 (none
# has 2^-14, the correlation of the best 9-round trail).
SPECK32_9_ROUNDS_HULL_MASKS = (0x00101400, 0x0B000800)
# Table 2: the correlation weights of the best trails of Speck32 and Speck48 for 1 to 8 rounds, also in Sun, Wang, Wang,
# ToSC 2021(1), Table 10, rows CorOpt.
SPECK32_BEST_LINEAR_TRAIL_WEIGHTS = (0, 0, 1, 3, 5, 7, 9, 12)
SPECK48_BEST_LINEAR_TRAIL_WEIGHTS = (0, 0, 1, 3, 6, 8, 12, 15)

# Zhou, Zhang, Ding, Xiang, "Improving the MILP-based Security Evaluation Algorithm against Differential/Linear
# Cryptanalysis Using A Divide-and-Conquer Approach", ToSC 2019(4) (https://doi.org/10.13154/tosc.v2019.i4.438-469),
# Table 9: the best 18-round linear trail of PRESENT, correlation 2^-34, given as the input masks of the S-boxes of each
# round. The per-round correlation weights of its first 8 rounds are 1, 2, 2, 2, 2, 2, 2, 2, that is 15 in total.
PRESENT_18_ROUNDS_LINEAR_TRAIL = (
    0x0D00000000000000, 0x0000000040000000, 0x0000008000000000, 0x0000000002000000, 0x0000004000000000,
    0x0200000000000000, 0x0000400000000000, 0x0000000008000000, 0x0000000000400000, 0x0000002000000000,
    0x0000020000000000, 0x0000000004000000, 0x0000000000400000, 0x0000000000200000, 0x0000000000200000,
    0x0020000000000000, 0x0000000020000000, 0x0080000000000000,
)

# Sun, Wang, Wang, "Accelerating the Search of Differential and Linear Characteristics with the SAT Method",
# ToSC 2021(1) (https://doi.org/10.46586/tosc.v2021.i1.269-315): the correlation weights of the best linear trails for
# 1 to 8 rounds of Simon32 (Table 9, as in Table 1 of Kolbl, Leander, Tiessen, "Observations on the SIMON Block Cipher
# Family", CRYPTO 2015, which gives the squared correlations) and for 1 to 6 rounds of PRESENT (Table 3) and RECTANGLE
# (Table 6).
SIMON32_BEST_LINEAR_TRAIL_WEIGHTS = (0, 1, 2, 3, 4, 6, 7, 9)
PRESENT_BEST_LINEAR_TRAIL_WEIGHTS = (1, 2, 4, 6, 8, 10)
RECTANGLE_BEST_LINEAR_TRAIL_WEIGHTS = (1, 2, 4, 6, 8, 10)
# Beierle et al., "The SKINNY Family of Block Ciphers and its Low-Latency Variant MANTIS", CRYPTO 2016, full version
# (https://eprint.iacr.org/2016/660), Table 7, row "SK Lin": the lowest numbers of linear active S-boxes of SKINNY-64
# in the single-key setting for 1 to 6 rounds. Since the best correlation of the S-box is 2^-1, the correlation weight
# of a trail is at least its number of active S-boxes, and the best trails reach this bound.
SKINNY64_BEST_LINEAR_TRAIL_WEIGHTS = (1, 2, 5, 8, 13, 19)

# ---------------------------------------------------------------------------------------------------------------------
# XOR quasidifferential trails
# ---------------------------------------------------------------------------------------------------------------------

# Beyne, Rijmen, "Differential Cryptanalysis in the Fixed-Key Model", CRYPTO 2022 (https://eprint.iacr.org/2022/837).
# The paper assumes independent round keys and numbers them from 1, so its k_i is the round key of round i, that is the
# input key_{i-1}_* of a cipher without its key schedule. Key masks are given as the hexadecimal value of the round key
# mask, which is also the integer CLAASP reports. The weight of a trail is -log2 of its absolute correlation.

# Appendix E, Table 24: a 6-round characteristic of Simon32, given as the input differences a_i = L <<< 1 and
# b_i = L <<< 8 and the output difference c_i of the bitwise-and of round i. Its average probability is 2^-23 if the
# operands of the bitwise-and are taken as independent, and 2^-21 exactly, since they are rotations of the same word.
SIMON32_6_ROUNDS_QUASIDIFFERENTIAL = {
    "and_differences": (
        (0x0001, 0x0080, 0x0001),
        (0x0000, 0x0000, 0x0000),
        (0x0001, 0x0080, 0x0080),
        (0x0104, 0x8200, 0x0004),
        (0x0419, 0x0C82, 0x0018),
        (0x1150, 0xA808, 0x0100),
    ),
    "independent_operands_weight": 23,
    "average_weight": 21,
}


# ---------------------------------------------------------------------------------------------------------------------
# Fixed values putting a published trail, or its ends, into a model
# ---------------------------------------------------------------------------------------------------------------------


def speck32_fixed_differences(states, rounds_to_fix):
    """Fix the differences of ``states`` (before round 1, after round 1, ...) at the given rounds, and a zero key."""
    number_of_rounds = len(states) - 1
    component_ids = (
        ["plaintext", "intermediate_output_0_6"]
        + [f"intermediate_output_{round_number}_12" for round_number in range(1, number_of_rounds - 1)]
        + [f"cipher_output_{number_of_rounds - 1}_12"]
    )
    fixed_values = [
        set_fixed_variables(component_ids[i], "equal", range(32), integer_to_bit_list(states[i], 32, "big"))
        for i in rounds_to_fix
    ]
    fixed_values.append(set_fixed_variables(INPUT_KEY, "equal", range(64), (0,) * 64))

    return fixed_values


def fixed_round_inputs(cipher, round_inputs):
    """
    Fix the plaintext to ``round_inputs[0]`` and the output of round r to ``round_inputs[r]``, which is the input of the
    S-boxes of round r + 1 when the round key adds no difference or mask before them.
    """
    component_ids = ["plaintext"] + [
        component.id
        for round_number in range(cipher.number_of_rounds)
        for component in cipher.components_in_round(round_number)
        if component.type == "intermediate_output" and component.description == ["round_output"]
    ]
    block_bit_size = cipher.output_bit_size

    return [
        set_fixed_variables(
            component_id, "equal", range(block_bit_size), integer_to_bit_list(value, block_bit_size, "big")
        )
        for component_id, value in zip(component_ids, round_inputs)
    ]


def speck32_related_key_fixed_values(trail, fix_every_round):
    """
    Fix the key difference, the start of ``trail`` (the right difference of the plaintext and the output of the first
    modular addition), and the differences after the last round or, if ``fix_every_round``, after every round with the
    differences of the round keys.
    """
    number_of_rounds = len(trail["round_keys"])
    key = 0
    for word in trail["key"]:
        key = (key << 16) | word
    first_addition_output, rotated_right = trail["states"][0]
    right = ((rotated_right >> 2) | (rotated_right << 14)) & 0xFFFF
    fixed_values = [
        set_fixed_variables(INPUT_KEY, "equal", range(64), integer_to_bit_list(key, 64, "big")),
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(16, 32), integer_to_bit_list(right, 16, "big")),
        set_fixed_variables("modadd_0_1", "equal", range(16), integer_to_bit_list(first_addition_output, 16, "big")),
    ]
    state_ids = (
        ["intermediate_output_0_6"]
        + [f"intermediate_output_{round_number}_12" for round_number in range(1, number_of_rounds - 1)]
        + [f"cipher_output_{number_of_rounds - 1}_12"]
    )
    rounds_to_fix = range(1, number_of_rounds + 1) if fix_every_round else (number_of_rounds,)
    for round_number in rounds_to_fix:
        left, right = trail["states"][round_number]
        fixed_values.append(
            set_fixed_variables(
                state_ids[round_number - 1], "equal", range(32), integer_to_bit_list((left << 16) | right, 32, "big")
            )
        )
    if fix_every_round:
        round_key_ids = ["intermediate_output_0_5"] + [
            f"intermediate_output_{round_number}_11" for round_number in range(1, number_of_rounds)
        ]
        for round_key_id, round_key in zip(round_key_ids, trail["round_keys"]):
            fixed_values.append(
                set_fixed_variables(round_key_id, "equal", range(16), integer_to_bit_list(round_key, 16, "big"))
            )

    return fixed_values


def speck_fixed_masks(block_bit_size, number_of_rounds, masks_by_round):
    """
    Fix the masks of Speck given as ``{round: mask}``: round 0 is the plaintext, round r the output of round r.

    The key is not fixed, so that the model has independent round keys, as in the paper.
    """
    component_ids = (
        ["plaintext", "intermediate_output_0_6"]
        + [f"intermediate_output_{round_number}_12" for round_number in range(1, number_of_rounds - 1)]
        + [f"cipher_output_{number_of_rounds - 1}_12"]
    )

    return [
        set_fixed_variables(
            component_ids[round_number],
            "equal",
            range(block_bit_size),
            integer_to_bit_list(mask, block_bit_size, "big"),
        )
        for round_number, mask in masks_by_round.items()
    ]


def fixed_state_differences(cipher, states):
    """
    Fix the plaintext to ``states[0]``, every state output of round r to ``states[r + 1]``, and zero differences on the
    key inputs, which are the round keys of a cipher without its key schedule.
    """
    block_bit_size = cipher.output_bit_size
    fixed_values = [
        set_fixed_variables(
            INPUT_PLAINTEXT, "equal", range(block_bit_size), integer_to_bit_list(states[0], block_bit_size, "big")
        )
    ]
    for component in cipher.all_components():
        if (
            component.description[0] in ("round_output", "cipher_output")
            and component.output_bit_size == block_bit_size
        ):
            round_number = int(component.id.split("_")[-2])
            fixed_values.append(
                set_fixed_variables(
                    component.id,
                    "equal",
                    range(block_bit_size),
                    integer_to_bit_list(states[round_number + 1], block_bit_size, "big"),
                )
            )
    for input_id, bit_size in zip(cipher.inputs, cipher.inputs_bit_size):
        if input_id.startswith(INPUT_KEY):
            fixed_values.append(set_fixed_variables(input_id, "equal", range(bit_size), (0,) * bit_size))

    return fixed_values


def simon32_states_from_and_differences(and_differences):
    """
    The (left right) differences of Simon32 before the first round and after each round, for a characteristic given
    as the differences (a_i, b_i, c_i) of the bitwise-and of each round, with a_i = L <<< 1 and a zero key difference.

    A round maps (L, R) to (R ^ (L <<< 1 & L <<< 8) ^ (L <<< 2), L).
    """
    def rotate_left(word, amount):
        return ((word << amount) | (word >> (16 - amount))) & 0xFFFF

    lefts = [rotate_left(a, 15) for a, _, _ in and_differences]
    last = and_differences[-1][2] ^ lefts[-2] ^ rotate_left(lefts[-1], 2)
    lefts.append(last)
    right = lefts[1] ^ and_differences[0][2] ^ rotate_left(lefts[0], 2)
    rights = [right] + lefts[:-1]

    return tuple((left << 16) | right for left, right in zip(lefts, rights))
