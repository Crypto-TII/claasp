"""
Published results against which the tests validate the trail search models of ``claasp/cipher_modules/models``:
published trails, given round by round, and the weights of the best trails of several ciphers, each with the paper it
comes from, the published quasidifferential trails of a few characteristics, and the fixed values that put a published
trail, or its ends, into a model.

The SAT and MILP models are tested on the same data. The module is imported as ``published_results``: as the tests are
not packages, pytest puts the folder of ``tests/unit/cipher_modules/conftest.py``, where this module is, on the path,
and ``tests/benchmark/conftest.py`` puts it there for the benchmarks.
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
# test_estimate_xor_differential_weight.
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

# Section 8.1, Table 6 and Fig. 5: the 7-round characteristic of Speck64 of Ankele and Kolbl, given as the (left right)
# differences before the first round and after each round. It has average probability 2^-21, and its best trail with a
# non-zero mask has correlation 2^-23 and a positive sign: p ~ 2^-21 + (-1)^(k1 . 18000000) 2^-23. That trail has the
# mask (18000000 00000000) after the first round and zero masks elsewhere, so it lies in the first two rounds (Fig. 5,
# correlation 2^-5 x 2^-6 = 2^-11), where the characteristic weighs 9, 21 - 23 + 11. The text names the key bits k1,28
# and k1,29, one above the bits 27 and 28 of the mask 18000000 printed in Table 6; the table is used here.
SPECK64_7_ROUNDS_QUASIDIFFERENTIAL = {
    "states": (
        0x4000409210420040, 0x8202000000120200, 0x0090000000001000, 0x0000800000000000,
        0x0000008000000080, 0x8000008080000480, 0x0080048000802084, 0x8080A0808481A4A0,
    ),
    "characteristic_weights": {2: 9, 7: 21},  # by number of rounds
    "trail_excess_weight": 2,
    "trail_mask_after_round_1": 0x1800000000000000,
    "trail_sign": 1,
    "trail_key_masks": {1: 0x18000000},
}

# Section 8.2, Table 7 row i and Table 18: the 6-round differential 0211 0a04 -> 850a 9520 of Speck32, dominated by a
# characteristic of average probability 2^-13 (rounds 2 to 8 of SPECK32_9_ROUNDS_TRAIL_CT_RSA_2014). It has two
# quasidifferential trails of correlation 2^-15 and two of correlation 2^-17, and
# p ~ (1 + (-1)^(0003 . k5) / 4) (1 + (-1)^(0180 . k5) / 4) 2^-13, keeping one of the two trails of weight 17.
SPECK32_6_ROUNDS_QUASIDIFFERENTIAL = {
    "states": SPECK32_9_ROUNDS_TRAIL_CT_RSA_2014[1:8],
    "characteristic_weight": 13,
    "trails_per_weight": {13: 1, 14: 0, 15: 2, 16: 0, 17: 2},
    "key_masks_of_weight_15": ({5: 0x0003}, {5: 0x0180}),
    "key_mask_of_weight_17": {5: 0x0183},
    "sign": 1,
}

# Section 8.2, Table 7 row iii and Table 19: the second dominant characteristic, of average probability 2^-27, of the
# 8-round differential 1488 1008 -> 850a 9520 of Speck32. Its deterministic trails make its probability zero unless
# 0600 . k2 = 0, 1800 . k3 = 1 and 0a00 . k2 = 0, that is for 7/8 of the keys, and 2^-24 for the others (8 x 2^-27).
SPECK32_8_ROUNDS_QUASIDIFFERENTIAL = {
    "states": (
        0x14881008, 0x00214001, 0x0E010E04, 0x38000010, 0x00400000, 0x80008000, 0x81008102, 0x8000840A, 0x850A9520,
    ),
    "characteristic_weight": 27,
    "weak_key_conditions": (({2: 0x0600}, 0), ({3: 0x1800}, 1), ({2: 0x0A00}, 0)),  # (round-key masks, value)
    "weak_key_weight": 24,
}

# Section 6.2, Table 4 and Table 11 (Appendix B.3): three rounds of the two dominant characteristics of the 14-round
# differential i of RECTANGLE, the three S-box layers of Table 4 (rows 18 to 24 of Table 11), where the masks of its
# trails are not zero. The rows give the state before each S-box layer, column-major as printed
# (see rectangle_paper_state). For the first characteristic the trail has correlation (-1)^(1 + kappa1) 2^-13, equal in
# absolute value to the probability of the characteristic, with
# kappa1 = k10,10 + k10,15 + k11,12 + k11,13. For the second one the trail has the same masks and the opposite sign:
# the factors printed in the paper multiply to (-1)^kappa1 2^-16, while its text reads 2^-19, a typo (the
# characteristic weighs 66 - 63 = 3 more than the first one, so 13 + 3 = 16). Since the signs are opposite, the two
# characteristics are incompatible: for every key, one of them has probability zero.
RECTANGLE_3_ROUNDS_QUASIDIFFERENTIAL = {
    # The bits of kappa1, numbered as in the paper (see rectangle_paper_state), for each round key: k10 and k11 are
    # added after the first and the second S-box layers, the inputs key_1_0 and key_2_0 of the 3-round cipher.
    "kappa1": {"key_1_0": (10, 15), "key_2_0": (12, 13)},
    "characteristics": (
        {
            "rows": (".........2....6.", "............86..", "............3...", "...............8"),
            "weight": 13,
            "trail_sign": -1,
        },
        {
            "rows": (".........2....6.", "............86..", "............3..8", "...............9"),
            "weight": 16,
            "trail_sign": 1,
        },
    ),
}

# Appendix E, Table 24: a 6-round characteristic of Simon32, given as the input differences a_i = L <<< 1 and
# b_i = L <<< 8 and the output difference c_i of the bitwise-and of round i. Its average probability is 2^-23 if the
# operands of the bitwise-and are taken as independent, and 2^-21 exactly, since they are rotations of the same word.
# Table 25, first group: the trails of absolute correlation 2^-21, grouped by their round-key masks, which are zero
# except on k5: 0000 (+1), 0400 (-1), 4000 (-1), 4400 (+1).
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
    "strongest_groups_weight": 21,
    "strongest_groups": {5: (0x0000, 0x0400, 0x4000, 0x4400)},
    "strongest_groups_signs": (1, -1, -1, 1),
}

# Beyne, Neyt, Sajjad, "Differential Cryptanalysis of ARADI", ToSC 2026(3) ([BNS2026]), Example 2: the 2-round
# differential a0 -> a2 of ARADI, with the real key schedule. It has two characteristics. The first, of key-averaged
# probability 2^-8, has two deterministic trails: (1 - (-1)^(K1 + K2)) 2^-8. The second, of key-averaged probability
# 2^-12, has eight: (1 + (-1)^K1) (1 - (-1)^K2) (1 + (-1)^K3) 2^-12. So the differential has probability 2^-7 + 2^-9
# for 2^253 keys, 2^-7 for 3 * 2^253 keys and 0 for the other 2^255. The key bits k_j are numbered as in the paper,
# from 0 to 255 (see aradi_paper_key_mask), and each condition is (key bits, value of their sum).
ARADI_2_ROUNDS_QUASIDIFFERENTIAL = {
    "input_difference": 0x00000000800010000000000080001000,
    "output_difference": 0x82801140000000000080104000000000,
    "characteristics": (
        {"weight": 8, "weak_key_conditions": (((163, 182, 239, 252), 1),)},  # K1 + K2 = 1
        {
            "weight": 12,
            "weak_key_conditions": (
                ((163, 182), 0),  # K1 = 0
                ((239, 252), 1),  # K2 = 1
                ((129, 148, 160, 179, 201, 220, 224, 243), 0),  # K3 = 0
            ),
        },
    ),
    "distribution": {0.0: (1, 2), 2.0**-7: (3, 8), 2.0**-7 + 2.0**-9: (1, 8)},  # probability: share of keys
}

# Beyne, Neyt, Sajjad, "Differential Cryptanalysis of ARADI", ToSC 2026(3) ([BNS2026]_), Example 1: a 5-round
# characteristic of ARADI with key-averaged probability 2^-50, given as the differences a_0 before the first round and
# a_i after round i. The w word is the most significant one, as in CLAASP. It has 2^8 deterministic quasidifferential
# trails, spanned by 8 linearly independent ones, and its probability is 2^-42 for 1/256 of the keys and 0 for the
# others. The benchmarks of the SAT and SMT quasidifferential models check it.
ARADI_5_ROUNDS_QUASIDIFFERENTIAL = {
    "states": (0x432800C5, 0x41000080, 0x40000000, 0x40800004, 0xC2C00485, 0x85F7EC63),
    "weight": 50,
    "basis_dimension": 8,
    "weak_key_fraction": (1, 256),
    "probability_in_class": 2.0**-42,
}

# Beyne, Rijmen, CRYPTO 2022, Section 6.2, Table 13 and Appendix B.4: the first of the two characteristics of average
# probability 2^-65 of the 14-round differential iii of RECTANGLE, given as the rows of Table 13 before each S-box layer
# (see rectangle_paper_state). Its 32 deterministic trails, spanned by 5, make its probability 2^-60 for the 1/32 of the
# keys meeting the 5 conditions of Appendix B.4, each given as (paper bits of each round key, value of their sum), and 0
# for the others. The conditions hold with Appendix B.4's round key k_r being the key input number r + 1, one more than
# in Section 6.2 (see rectangle_paper_round_key_mask). The benchmarks of the SAT and SMT quasidifferential models check it.
RECTANGLE_14_ROUNDS_QUASIDIFFERENTIAL = {
    "rows": (
        "........c....6..", "............6...", "...........2....", "..............8.", "..............1.",
        "..4..........21.", ".e5.........23..", "e5...8.....2....", ".....5....2....6", ".........6....6.",
        ".............6..", "............2...", "...............8", "...............1", "...4..........2.",
    ),
    "weight": 65,
    "weak_key_conditions": (
        ({4: (54, 4), 5: (57, 9), 6: (63, 61)}, 1),
        ({4: (9, 4), 5: (9, 8)}, 1),
        ({5: (59, 9), 6: (63, 61)}, 0),
        ({5: (58, 8), 6: (63, 61)}, 1),
        ({6: (42,)}, 0),
    ),
    "probability_in_class": 2.0**-60,
}

# Beyne, Rijmen, CRYPTO 2022, Section 8.3, Table 22 and Appendix D.3: the characteristic of average probability 2^-62 of
# the 15-round differential ii of Speck64, given as the (left right) differences before the first round and after each
# round. Its 8 deterministic trails, spanned by 3, make its probability 2^-59 for 1/8 of the keys and 0 for the others.
# The benchmarks of the SAT and SMT quasidifferential models check it.
SPECK64_15_ROUNDS_QUASIDIFFERENTIAL = {
    "states": (
        0x04092400_20040104, 0x20000820_20200001, 0x00000009_01000000, 0x08000000_00000000,
        0x00080000_00080000, 0x00080800_00480800, 0x00480008_02084008, 0x06080808_164A0848,
        0xF2400040_40104200, 0x00820200_00001202, 0x00009000_00000010, 0x00000080_00000000,
        0x80000000_80000000, 0x80800000_80800004, 0x80008004_84008020, 0x808080A0_A08481A4,
    ),
    "weight": 62,
    "basis_dimension": 3,
    "weak_key_fraction": (1, 8),
    "probability_in_class": 2.0**-59,
}

# Characteristics on which the SAT and SMT quasidifferential models are compared, given as the state differences
# before the first round and after each round, with zero key differences (see fixed_state_differences).
#
# GIFT-64 without key schedule, the first 3 rounds of the characteristic of eprint 2025/1031, of weight 14. The S-box of
# GIFT holds coefficients 3/8, not powers of two, on two of its differentials, which this characteristic avoids.
GIFT64_3_ROUNDS_CHARACTERISTIC = {
    "states": (0x0000000000000202, 0x0000000500000005, 0x0000000002020000, 0x0000005000000050),
    "weight": 14,
}
# Skinny-64/64, 3 rounds: a characteristic of the best weight, 10 (SKINNY64_BEST_DIFFERENTIAL_TRAIL_WEIGHTS), as found
# by the SAT XOR differential model.
SKINNY64_3_ROUNDS_CHARACTERISTIC = {
    "states": (0x0000C000000C00C0, 0x0000000000000800, 0x4000000000000000, 0x2000200000002000),
    "weight": 10,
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


def rectangle_paper_bits(positions):
    """
    The integer CLAASP gives to the RECTANGLE state, or round key, whose bits ``positions`` are set, numbered as in
    Beyne and Rijmen (CRYPTO 2022).

    The paper prints the 4 x 16 state column-major as 16 hexadecimal digits: the digit j from the left is the column j,
    bit i of the printed integer is the bit i % 4 of the digit 15 - i // 4, and its most significant bit is the row 0.
    CLAASP stores the state row-major, with the bit of row r and column c at position 16 r + c from the left.
    """
    value = 0
    for position in positions:
        row, column = 3 - position % 4, 15 - position // 4
        value |= 1 << (63 - (16 * row + column))

    return value


def rectangle_paper_state(row):
    """The integer CLAASP gives to a RECTANGLE state printed as in Beyne and Rijmen, with '.' for a zero digit."""
    printed = int(row.replace(".", "0"), 16)

    return rectangle_paper_bits(i for i in range(64) if (printed >> i) & 1)


def rectangle_paper_round_key_mask(cipher, bits_by_round):
    """
    The mask, as an integer of the key inputs of RECTANGLE without its key schedule in the order of ``cipher.inputs``
    (the integer that ``key`` and ``key_mask`` are read against), of the round key bits ``bits_by_round`` numbered as in
    Appendix B.4 of Beyne and Rijmen (CRYPTO 2022): ``{r: positions}``, the bits of k_r as in rectangle_paper_bits, where
    k_r is the key input number r + 1 (key_0_0 being number 0).
    """
    mask = 0
    key_inputs = [(input_id, size) for input_id, size in zip(cipher.inputs, cipher.inputs_bit_size) if input_id.startswith(INPUT_KEY)]
    for number, (_, size) in enumerate(key_inputs):
        mask = (mask << size) | rectangle_paper_bits(bits_by_round.get(number - 1, ()))

    return mask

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


def aradi_paper_key_mask(bits):
    """
    The mask, as an integer of the 256-bit ARADI key input, of the key bits ``bits`` numbered as in [BNS2026]: k_j is
    the bit j mod 32 of the key word K_(j div 32), counted from the most significant bit of the word, and CLAASP places
    K_i at the bits 32 (7 - i) to 32 (8 - i) - 1 of the key input (``get_key_word_bit_indexes``).
    """
    mask = 0
    for bit in bits:
        position = 32 * (7 - bit // 32) + bit % 32  # from the most significant bit of the key input
        mask |= 1 << (255 - position)

    return mask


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
