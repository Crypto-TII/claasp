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


from claasp.cipher import Cipher
from claasp.ciphers.permutations.util import init_latin_dances_cipher, sub_quarter_round_latin_dances
from claasp.name_mappings import INPUT_PLAINTEXT, PERMUTATION

COLUMNS = [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15]]
DIAGONALS = [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]]
ROUND_MODE_HALF = "half"
ROUND_MODE_HALF_HALF = "half_half"
ROUND_MODE_SINGLE = "single"
PARAMETERS_CONFIGURATION_LIST = [{"number_of_rounds": 20, "round_mode": ROUND_MODE_SINGLE}]
DEFAULT_SINGLE_ROUNDS = PARAMETERS_CONFIGURATION_LIST[0]["number_of_rounds"]
DEFAULT_HALF_ROUNDS = DEFAULT_SINGLE_ROUNDS * 2
DEFAULT_HALF_HALF_ROUNDS = DEFAULT_HALF_ROUNDS * 2


class ChachaPermutation(Cipher):
    """
    Construct an instance of the ChachaPermutation class.

    This class is used to store compact representations of a permutation, used to generate the corresponding cipher.
    Additionally, one can use this class to implement ChaCha toy ciphers, such as the one described in [DEY2023]_.

        INPUT:

        - ``number_of_rounds`` -- **integer** (default: `0`); Number of rounds of the permutation. When the value is
            ``0`` the permutation falls back to the default configuration (20 single rounds / 40 half-rounds).
        - ``state_of_components`` -- **list of lists of integer** (default: `None`)
        - ``cipher_family`` -- **string** (default: `chacha_permutation`)
        - ``cipher_type`` -- **string** (default: `permutation`)
        - ``inputs`` -- **list of integer** (default: `None`)
        - ``cipher_inputs_bit_size`` -- **integer** (default: `None`)
        - ``rotations`` -- *list of integer* (default: `[8, 7, 16, 12]`)
        - ``word_size`` -- **integer** (default: `32`)
        - ``start_round`` -- **tuple of strings** (default: (`odd`, `top`)); the second element selects the stage
            the permutation starts on. With ``round_mode="half_half"`` it may be one of ``"top"``
            (alias ``"top_first"``), ``"top_second"``, ``"bottom"`` (alias ``"bottom_first"``) or
            ``"bottom_second"``; otherwise it is ``"top"`` or ``"bottom"``.
        - ``round_mode`` -- **string** (default: `"single"`); selects how ``number_of_rounds`` is interpreted and
            the granularity of the generated CLAASP rounds. The ``"half"`` mode treats the value as a count of
            half-rounds (legacy behaviour), each one made of two independent modular additions. The ``"single"``
            mode treats the value as a count of full rounds, converted internally into their equivalent
            half-rounds (two half-rounds per full round). The ``"half_half"`` mode treats the value as a count of
            quarter-stages -- a single modular addition, XOR and rotation per CLAASP round, i.e. one quarter of a
            full round (four quarter-stages per full round, two per half-round).

    EXAMPLES::

        sage: from claasp.ciphers.permutations.chacha_permutation import ChachaPermutation
        sage: chacha = ChachaPermutation(number_of_rounds=2, round_mode="half")
        sage: chacha.number_of_rounds
        2

        sage: quarter = ChachaPermutation(number_of_rounds=4, round_mode="half_half")
        sage: quarter.number_of_rounds
        4
    See the original class docstring for parameter details.

    Additional parameter:
    - ``bridge_snapshots`` -- list of ``(round_index, qr_inside_round)`` pairs.  In ``half``
        mode, ``round_index`` is the HR (0..N-1) and ``qr_inside_round`` is 1 (snapshot RIGHT
        AFTER the a+=b modadd of each QR) or 2 (snapshot RIGHT AFTER the c+=d modadd).  In
        ``single`` mode, ``round_index`` is the SR (0..N_SR-1) and ``qr_inside_round`` is
        1..4 (= the 4 modadds of a full QR in sequence).  The inserted snapshot is a per-QR
        intermediate_output of the 4 current state words (a, b, c, d), placed RIGHT AFTER
        the chosen modadd (before the subsequent xor + rotate).
    """

    def __init__(
        self,
        number_of_rounds=0,
        state_of_components=None,
        cipher_family="chacha_permutation",
        cipher_type=PERMUTATION,
        inputs=None,
        cipher_inputs_bit_size=None,
        rotations=[8, 7, 16, 12],
        word_size=32,
        start_round=("odd", "top"),
        round_mode=ROUND_MODE_SINGLE,
        bridge_snapshots=None,
    ):
        if round_mode not in {ROUND_MODE_HALF, ROUND_MODE_HALF_HALF, ROUND_MODE_SINGLE}:
            raise ValueError("round_mode must be one of 'half', 'half_half' or 'single'")

        self._bridge_snapshots_hr = self._resolve_bridge_snapshots(bridge_snapshots, round_mode)
        self._current_qr_abcd = None
        self._current_sub_round_idx = None

        resolved_rounds = self._resolve_rounds(number_of_rounds, round_mode)
        round_granularity = 4 if round_mode == ROUND_MODE_HALF_HALF else 2
        init_latin_dances_cipher(
            self,
            INPUT_PLAINTEXT,
            state_of_components,
            resolved_rounds,
            start_round,
            cipher_family,
            cipher_type,
            inputs,
            cipher_inputs_bit_size,
            [COLUMNS, DIAGONALS],
            word_size,
            rotations,
            round_granularity,
        )

    @staticmethod
    def _resolve_bridge_snapshots(bridge_snapshots, round_mode):
        if not bridge_snapshots:
            return set()
        resolved = set()
        for entry in bridge_snapshots:
            rnd, qr_inside = entry
            if round_mode == ROUND_MODE_HALF:
                if qr_inside not in (1, 2):
                    raise ValueError(
                        f"bridge_snapshots: in 'half' mode, qr_inside_round must be 1 or 2, got {qr_inside}"
                    )
                resolved.add((int(rnd), int(qr_inside)))
            else:
                if qr_inside not in (1, 2, 3, 4):
                    raise ValueError(
                        f"bridge_snapshots: in 'single' mode, qr_inside_round must be 1..4, got {qr_inside}"
                    )
                hr_index = 2 * int(rnd) + (0 if qr_inside <= 2 else 1)
                sub_round_idx = int(qr_inside) if qr_inside <= 2 else int(qr_inside) - 2
                resolved.add((hr_index, sub_round_idx))
        return resolved

    @staticmethod
    def _resolve_rounds(number_of_rounds, round_mode):
        requested_rounds = number_of_rounds
        if requested_rounds == 0:
            requested_rounds = {
                ROUND_MODE_SINGLE: DEFAULT_SINGLE_ROUNDS,
                ROUND_MODE_HALF: DEFAULT_HALF_ROUNDS,
                ROUND_MODE_HALF_HALF: DEFAULT_HALF_HALF_ROUNDS,
            }[round_mode]
        if round_mode == ROUND_MODE_SINGLE:
            return requested_rounds * 2
        return requested_rounds

    def quarter_stage(self, stage, a, b, c, d, state):
        p1, p2, p3 = (a, b, d) if stage % 2 == 0 else (c, d, b)
        rotation = (self.rotation_3, self.rotation_4, self.rotation_1, self.rotation_2)[stage]
        sub_quarter_round_latin_dances(self, state, p1, p2, p3, -rotation, "chacha")

    def top_half_quarter_round(self, a, b, c, d, state):
        self._current_qr_abcd = (a, b, c, d)
        self._current_sub_round_idx = 1
        self.quarter_stage(0, a, b, c, d, state)
        self._current_sub_round_idx = 2
        self.quarter_stage(1, a, b, c, d, state)

    def bottom_half_quarter_round(self, a, b, c, d, state):
        self._current_qr_abcd = (a, b, c, d)
        self._current_sub_round_idx = 1
        self.quarter_stage(2, a, b, c, d, state)
        self._current_sub_round_idx = 2
        self.quarter_stage(3, a, b, c, d, state)

    def _after_modadd_hook(self, new_p1, p1_index, state):
        """Called by sub_quarter_round_latin_dances RIGHT AFTER the modadd, BEFORE the
        xor + rotate.  Inserts an intermediate_output snapshot if the current
        (hr_index, sub_round_idx) matches a configured bridge_snapshots entry.

        - new_p1: ComponentState wrapping the just-added modadd component
        - p1_index: 1D state-word index where this modadd's output writes (= a or c)
        - state: the 2D state-of-components array (we temporarily update it)
        """
        if not self._bridge_snapshots_hr:
            return
        hr_index = getattr(self, "_current_hr_index", None)
        if hr_index is None:
            return
        sub_round_idx = self._current_sub_round_idx
        if (hr_index, sub_round_idx) not in self._bridge_snapshots_hr:
            return
        # Update state[p1] to the new modadd output so the snapshot reads the post-modadd value
        state[p1_index // 4][p1_index % 4] = new_p1
        # MIDDLE_3BRANCH_SNAPSHOT_v2: snapshot the 3 NON-bridge state words of this QR.
        # Drops whichever slot the bridge modadd just wrote (= p1_index): for a-modadd
        # bridges (qr_inside_round=1) this drops a; for c-modadd bridges (qr_inside=2)
        # this drops c.  The bridge component's _o feeds BOTTOM directly; re-snapshotting
        # it under a separate IO slot creates a 28-bit unconstrained mass leak per bridge.
        a, b, c, d = self._current_qr_abcd
        lst_ids = []
        lst_positions = []
        for idx in (a, b, c, d):
            if idx == p1_index:
                continue  # this is the bridge output — skip
            s = state[idx // 4][idx % 4]
            lst_ids.append(s.id)
            lst_positions.append(list(range(self.WORD_SIZE)))
        assert len(lst_ids) == 3, f"expected 3 non-bridge slots, got {len(lst_ids)}"
        self.add_round_output_component(lst_ids, lst_positions, 3 * self.WORD_SIZE)
