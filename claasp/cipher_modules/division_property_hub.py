# ****************************************************************************
# Copyright 2026 Technology Innovation Institute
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

"""Find and check common meeting masks for division-trail frontiers."""

from numbers import Integral


def _check_masks(masks, bit_size, name):
    masks = tuple(masks)
    if not masks:
        raise ValueError(f"{name} must not be empty")
    if any(not isinstance(mask, Integral) or mask < 0 or mask >= 1 << bit_size for mask in masks):
        raise ValueError(f"{name} must contain {bit_size}-bit nonnegative integers")
    return tuple(map(int, masks))


def relaxed_division_hub_interval(forward_endpoints, backward_starts, bit_size):
    r"""Find all masks between two division-trail frontiers.

    A hub ``H`` meets every forward endpoint ``f`` and backward start ``b``
    when ``f & ~H == 0`` and ``H & ~b == 0``. All such hubs form the interval
    between the bitwise OR of the forward endpoints and the bitwise AND of the
    backward starts. Return its least and greatest masks, or ``None`` if it is
    empty. The caller must separately validate each trail and the junction
    rule of the underlying division property.

    INPUT:

    - ``forward_endpoints`` -- **iterable of integers**
    - ``backward_starts`` -- **iterable of integers**
    - ``bit_size`` -- **positive integer**

    OUTPUT:

    - **tuple or None**; ``(least_hub, greatest_hub)`` if a hub exists

    EXAMPLES::

        sage: from claasp.cipher_modules.division_property_hub import relaxed_division_hub_interval
        sage: relaxed_division_hub_interval([0b001, 0b010], [0b111, 0b011], 3)
        (3, 3)
        sage: relaxed_division_hub_interval([0b100], [0b011], 3) is None
        True
    """
    if not isinstance(bit_size, Integral) or bit_size <= 0:
        raise ValueError("bit_size must be a positive integer")
    bit_size = int(bit_size)
    forward = _check_masks(forward_endpoints, bit_size, "forward_endpoints")
    backward = _check_masks(backward_starts, bit_size, "backward_starts")
    least = 0
    for endpoint in forward:
        least |= endpoint
    greatest = (1 << bit_size) - 1
    for start in backward:
        greatest &= start
    if least & ~greatest:
        return None
    return least, greatest


def verify_relaxed_division_hub_junctions(forward_endpoints, backward_starts,
                                          backward_first_outputs, bit_size, first_step_is_valid):
    r"""Check every cross-pair junction for a relaxed division-trail hub.

    The first transition of each backward trail has already been found. This
    function checks that it remains valid from every forward endpoint, as
    required for gluing. It returns the hub interval when all joins pass and
    ``None`` otherwise. The rest of each trail must be checked separately.

    ``first_step_is_valid(input_mask, output_mask)`` must implement the actual
    first-layer division relation. Checking the relation directly avoids an
    unverified assumption of downward monotonicity for that layer.

    INPUT:

    - ``forward_endpoints`` -- **iterable of integers**
    - ``backward_starts`` -- **iterable of integers**
    - ``backward_first_outputs`` -- **iterable of integers**; first-layer
      outputs in the same order as ``backward_starts``
    - ``bit_size`` -- **positive integer**
    - ``first_step_is_valid`` -- **callable** returning a bool

    OUTPUT:

    - **tuple or None**; the feasible hub interval if all joins pass
    """
    if not isinstance(bit_size, Integral) or bit_size <= 0:
        raise ValueError("bit_size must be a positive integer")
    bit_size = int(bit_size)
    if not callable(first_step_is_valid):
        raise TypeError("first_step_is_valid must be callable")
    forward = _check_masks(forward_endpoints, bit_size, "forward_endpoints")
    backward = _check_masks(backward_starts, bit_size, "backward_starts")
    outputs = _check_masks(backward_first_outputs, bit_size, "backward_first_outputs")
    if len(backward) != len(outputs):
        raise ValueError("backward_starts and backward_first_outputs must have the same length")
    interval = relaxed_division_hub_interval(forward, backward, bit_size)
    if interval is None:
        return None
    for endpoint in forward:
        for output in outputs:
            if not first_step_is_valid(endpoint, output):
                return None
    return interval
