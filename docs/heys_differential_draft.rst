F) Differential Cryptanalysis on Heys Toy Cipher
================================================

Objective
---------

Knowing that the input and output sizes are :math:`n` bits,
the goal of differential cryptanalysis is to find an input
difference/output difference pair that occurs with a
probability significantly higher than the probability
expected for a random mapping, approximately

.. math::

   \frac{1}{2^n}

For the Heys cipher, we consider a differential
characteristic covering the first three rounds.

The input plaintext difference is

.. math::

   \Delta P = [0000\ 1011\ 0000\ 0000].

After three rounds, the characteristic leads to the
following difference at the input of the fourth round:

.. math::

   \Delta U_4 = [0000\ 0110\ 0000\ 0110].

The probability of this differential characteristic is

.. math::

   P_D = \frac{8}{16} \times \frac{6}{16}
         \times \left(\frac{6}{16}\right)^2
       = \frac{27}{1024}.

This probability is calculated by multiplying the
probabilities of the active S-box transitions, assuming
their independence.

For example, given the plaintext

.. math::

   P = [1111\ 1111\ 1111\ 1111],

we construct a second plaintext by applying the chosen
input difference:

.. math::

   P' = P \oplus \Delta P
      = [1111\ 0100\ 1111\ 1111].

Encrypting these two plaintexts allows us to study
how their difference propagates through the cipher.

The characteristic predicts that the difference at
the input of the fourth round will be

.. math::

   \Delta U_4 = [0000\ 0110\ 0000\ 0110]

with an estimated probability of :math:`27/1024`.

Note that :math:`\Delta U_4` is an intermediate
difference, not the final ciphertext difference.
This characteristic can be exploited to recover
information about the last-round subkey, as we will
discuss later.


Step 1: Find good differential of an Sbox with its DDT
------------------------------------------------------

Similarly to what we did to find a good linear approximation,
we will first see how to find a good differential from the
S-box.

Let us recall that the inputs of the S-box are represented
as :math:`X = [X_1\ X_2\ X_3\ X_4]` and the outputs as
:math:`Y = [Y_1\ Y_2\ Y_3\ Y_4]`.

.. image:: ./_static/heys/heys_sbox.png
   :width: 200px
   :align: center

All difference pairs of an S-box :math:`(\Delta X, \Delta Y)`
can be analyzed to determine the probability of obtaining
:math:`\Delta Y` given an input difference :math:`\Delta X`.

For the Heys cipher, it works as follows.

For each possible input difference

.. math::

   \Delta X \in \{0,\dots,15\},

we evaluate all possible inputs

.. math::

   X \in \{0,\dots,15\}.

For every input :math:`X`, we compute

.. math::

   X' = X \oplus \Delta X

and then calculate the corresponding output difference

.. math::

   \Delta Y = S(X) \oplus S(X').

Finally, we count how many times the pair
:math:`(\Delta X, \Delta Y)` occurs. Dividing this count
by 16 gives the probability.

For example:

* The pair :math:`\Delta X = (1011)_2` and
  :math:`\Delta Y = (0010)_2` occurs 8 times out of 16
  through the S-box, giving a probability of
  :math:`8/16 = 1/2`.

* The pair :math:`\Delta X = (1000)_2` and
  :math:`\Delta Y = (1011)_2` occurs 4 times out of 16
  through the S-box, giving a probability of
  :math:`4/16 = 1/4`.

We can reproduce these calculations using the Heys S-box
already defined in CLAASP v5:


.. code-block:: python

   from claasp.primitives.toy_primitives.heys import HEYS_SBOX
   from claasp.semantics.cryptanalysis import SBoxTransitionSemantics

   sbox = SBoxTransitionSemantics(HEYS_SBOX, output_width=4)
   ddt = sbox.difference_distribution_table()

   for delta_x, delta_y in [(0xb, 0x2), (0x8, 0xb)]:
       count = ddt[delta_x][delta_y]
       print(f"{delta_x:#x} -> {delta_y:#x}: {count}/16")

The output is:

.. code-block:: text

   0xb -> 0x2: 8/16
   0x8 -> 0xb: 4/16

A complete enumeration of all differentials of an S-box
is given by its Difference Distribution Table (DDT).

The rows represent :math:`\Delta X` values (in hexadecimal),
and the columns represent :math:`\Delta Y` values
(in hexadecimal). Each element of the table represents
the number of occurrences of the corresponding output
difference, given the input difference.

We can display the complete DDT as follows:

.. code-block:: python

   print("    " + " ".join(f"{i:2x}" for i in range(16)))
   for delta_x, row in enumerate(ddt):
       print(f"{delta_x:2x}: " +
             " ".join(f"{count:2d}" for count in row))

The resulting Difference Distribution Table is:

.. csv-table:: Heys S-box Difference Distribution Table
   :header: "ΔX/ΔY", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"

   "0", 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
   "1", 0, 0, 0, 2, 0, 0, 0, 2, 0, 2, 4, 0, 4, 2, 0, 0
   "2", 0, 0, 0, 2, 0, 6, 2, 2, 0, 2, 0, 0, 0, 0, 2, 0
   "3", 0, 0, 2, 0, 2, 0, 0, 0, 0, 4, 2, 0, 2, 0, 0, 4
   "4", 0, 0, 0, 2, 0, 0, 6, 0, 0, 2, 0, 4, 2, 0, 0, 0
   "5", 0, 4, 0, 0, 0, 2, 2, 0, 0, 0, 4, 0, 2, 0, 0, 2
   "6", 0, 0, 0, 4, 0, 4, 0, 0, 0, 0, 0, 0, 2, 2, 2, 2
   "7", 0, 0, 2, 2, 2, 0, 2, 0, 0, 2, 2, 0, 0, 0, 0, 4
   "8", 0, 0, 0, 0, 0, 0, 2, 2, 0, 0, 0, 4, 0, 4, 2, 2
   "9", 0, 2, 0, 0, 2, 0, 0, 4, 2, 0, 2, 2, 2, 0, 0, 0
   "a", 0, 2, 2, 0, 0, 0, 0, 0, 6, 0, 0, 2, 0, 0, 4, 0
   "b", 0, 0, 8, 0, 0, 2, 0, 2, 0, 0, 0, 0, 0, 2, 0, 2
   "c", 0, 2, 0, 0, 2, 2, 2, 0, 0, 0, 0, 2, 0, 6, 0, 0
   "d", 0, 4, 0, 0, 0, 0, 0, 4, 2, 0, 2, 0, 2, 0, 2, 0
   "e", 0, 0, 2, 4, 2, 0, 0, 0, 6, 0, 0, 0, 0, 0, 2, 0
   "f", 0, 2, 0, 0, 6, 0, 0, 0, 0, 4, 0, 2, 0, 0, 2, 0

The resulting DDT contains 16 rows and 16 columns,
corresponding to all possible input and output differences.

Each entry gives the number of input values producing
the corresponding output difference.

For example, the entry in row ``b`` and column ``2``
is 8, corresponding to a differential probability of
:math:`8/16 = 1/2`.

Similarly, the entry in row ``8`` and column ``b``
is 4, corresponding to a probability of
:math:`4/16 = 1/4`.

The sum of each row is 16, since every possible input
value contributes to exactly one output difference.

Step 2: Constructing a differential for the Complete Cipher
-----------------------------------------------------------

Once the differential information has been compiled for
the S-boxes in an SPN, we have the data to determine a
useful differential characteristic of the overall cipher.

This can be done by combining appropriate input and
output difference pairs of the S-boxes.

We use the following S-box differential transitions:

.. math::

   \begin{aligned}
   S_{12}: &(1011)_2 \rightarrow (0010)_2
       &&\quad P = \frac{8}{16} \\
   S_{23}: &(0100)_2 \rightarrow (0110)_2
       &&\quad P = \frac{6}{16} \\
   S_{32}: &(0010)_2 \rightarrow (0101)_2
       &&\quad P = \frac{6}{16} \\
   S_{33}: &(0010)_2 \rightarrow (0101)_2
       &&\quad P = \frac{6}{16}
   \end{aligned}

Here, :math:`S_{ij}` denotes S-box :math:`j` in round
:math:`i`.

The symbols :math:`U_i` and :math:`V_i` represent
the 16-bit values at the input and output of the
S-box layer of round :math:`i`.

.. image:: ./_static/heys/heys_sbox_layer.png
   :width: 600px
   :align: center

In a single-key setting, the XOR with the round key
does not change the difference between the two states.


Differential used in 1st Round
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The input difference to the cipher is also the input
difference to the first round:

.. math::

   \Delta P = \Delta U_1 =
   [0000\ 1011\ 0000\ 0000].

Only the second S-box is active. Using the differential
transition of :math:`S_{12}`, we obtain:

.. math::

   \Delta V_1 = [0000\ 0010\ 0000\ 0000].

Applying the bit permutation gives:

.. math::

   \Delta U_2 = [0000\ 0000\ 0100\ 0000].

The probability of this transition is:

.. math::

   P_1 = \frac{8}{16} = \frac{1}{2}.

.. image:: ./_static/heys/heys_1st_round_diff.png
   :width: 600px
   :align: center

Differential used in 2nd Round
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

In the second round, only the third S-box is active.

Using the differential transition of :math:`S_{23}`,
the output difference of the S-box layer is:

.. math::

   \Delta V_2 = [0000\ 0000\ 0110\ 0000].

Applying the bit permutation gives:

.. math::

   \Delta U_3 = [0000\ 0010\ 0010\ 0000].

The probability of this transition is:

.. math::

   P_2 = \frac{6}{16}.

Assuming independence of the first two round
transitions, their cumulative probability is:

.. math::

   P_1 P_2 = \frac{8}{16} \times \frac{6}{16}
           = \frac{3}{16}.


Differential used in 3rd Round
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

In the third round, two S-boxes are active:
:math:`S_{32}` and :math:`S_{33}`.

Both use the differential transition:

.. math::

   (0010)_2 \rightarrow (0101)_2

with probability :math:`6/16`.

The output difference of the S-box layer is:

.. math::

   \Delta V_3 = [0000\ 0101\ 0101\ 0000].

Applying the bit permutation gives:

.. math::

   \Delta U_4 = [0000\ 0110\ 0000\ 0110].

Assuming independence of the two active S-box
transitions, the probability of this round is:

.. math::

   P_3 = \left(\frac{6}{16}\right)^2.

The probability of the complete three-round
differential characteristic is therefore:

.. math::

   \begin{aligned}
   P_D &= P_1 \times P_2 \times P_3 \\
       &= \frac{8}{16} \times \frac{6}{16}
          \times \left(\frac{6}{16}\right)^2 \\
       &= \frac{27}{1024}.
   \end{aligned}

.. image:: ./_static/heys/heys_diff_trail.png
   :width: 500px
   :align: center

This sequence of intermediate differences is called
a differential trail.

The characteristic starts from the plaintext
difference :math:`\Delta P = 0x0B00` and reaches
:math:`\Delta U_4 = 0x0606`, the difference at the
input of the fourth round.

The value :math:`27/1024` is the characteristic
probability obtained by multiplying the probabilities
of its active S-box transitions, under the usual
independence assumption.

Step 3: Exploiting the above differential trail
-----------------------------------------------

As in linear cryptanalysis, if an :math:`R-1` round
differential characteristic is discovered for a cipher
of :math:`R` rounds with a sufficiently high probability,
it may be possible to recover bits of the last-round
subkey.

The process is similar to the one used in linear
cryptanalysis. A useful rule of thumb for the number
of chosen plaintext pairs required to distinguish
right pairs when testing subkey candidates is:

.. math::

   N = \frac{c}{p}

where :math:`p` is the probability of the differential
trail and :math:`c` is a small constant.



G) Finding differential trails with CLAASP on Heys toy cipher
=============================================================

This section demonstrates how to search for XOR differential
trails using CLAASP v5 and the Heys toy cipher.


1) Find an optimal differential trail
-------------------------------------

We use CLAASP to find an optimal XOR differential trail
for the Heys cipher with three rounds.

.. code-block:: python

   from claasp.primitives import Heys

   heys = Heys(number_of_rounds=3)
   trail = heys.analysis.find_lowest_weight_xor_differential_trail()
   trail.to_terminal()

An example output is:

.. code-block:: text

   Trail

   Round trail

   Round | Difference | Relative probability | Cumulative probability
   ------+------------+----------------------+-----------------------
   input | 0xb0b0     |                  1/1 |                    1/1
       1 | 0x00a0     |                  1/4 |                    1/4
       2 | 0x2000     |                  3/8 |                   3/32
       3 | 0x5000     |                  3/8 |                  9/256

   Proved optimal.

   Total weight: 4.83007

Interpretation
~~~~~~~~~~~~~~

The above trail corresponds to the following
input/output differences:

.. math::

   \begin{aligned}
   \Delta P &= [1011\ 0000\ 1011\ 0000] \\
   \Delta C &= [0101\ 0000\ 0000\ 0000]
   \end{aligned}

Unlike in linear cryptanalysis, here the total weight
refers to the negative logarithm of the probability:

.. math::

   w = -\log_2(p) \approx 4.83
   \quad \Rightarrow \quad
   p = 2^{-w} = \frac{9}{256}.


2) Find one differential trail (not an optimal one)
---------------------------------------------------

We can also find one XOR differential trail without
searching for the optimal one.

.. code-block:: python

   from claasp.primitives import Heys

   heys = Heys(number_of_rounds=3)

   trail = heys.analysis.find_one_xor_differential_trail()
   trail.to_terminal()

An example output is:

.. code-block:: text

   XOR-differential characteristic

   Component characteristic; no optimality claim.

   Characteristic summary

   Field  | Value
   -------+--------------------------
   weight | 27.8301
   input  | plaintext=0x7fb3, key=0x0
   output | 0x4450

Unlike the previous example, this search does not
minimize the trail weight. The returned trail is
therefore not necessarily optimal.


3) Find all differential trail of chosen weight
-----------------------------------------------

We can also enumerate XOR differential trails
satisfying a chosen weight bound.

In this example, we search for trails of three-round
Heys with total weight at most 6, returning up to
three results.

.. code-block:: python

   from claasp.primitives import Heys

   heys = Heys(number_of_rounds=3)
   
   trails = heys.analysis.find_all_xor_differential_trails_with_weight_at_most(
       6, limit=3
   )

   print("Number of trails:", len(trails.trails))

   for i, candidate in enumerate(trails.trails, start=1):
       print(f"Trail {i}:")
       print("  Input difference:",
             hex(dict(candidate.input_differences)["plaintext"]))
       print("  Output difference:",
             hex(candidate.output_difference))
       print("  Total weight:", round(candidate.total_weight, 5))

An example output is:

.. code-block:: text

   Number of trails: 3
   Trail 1:
     Input difference: 0xb
     Output difference: 0x5050
     Total weight: 5.83007
   Trail 2:
     Input difference: 0xb
     Output difference: 0x5500
     Total weight: 5.83007
   Trail 3:
     Input difference: 0xbbb0
     Output difference: 0x5000
     Total weight: 5.83007

The weight bound specifies the maximum allowed weight,
while ``limit=3`` restricts the number of returned trails.

The search returns three trails satisfying the bound,
but this does not mean that only three such trails exist.


4) Find a differential trail of a given weight
----------------------------------------------

CLAASP can also find a differential trail with a
given weight, if it exists.

In this example, we search for a trail with weight
approximately 4.83, using a tolerance of 0.01.

.. code-block:: python

   from claasp.primitives import Heys

   heys = Heys(number_of_rounds=3)
   
   trail_fixed = heys.analysis.find_one_xor_differential_trail_with_fixed_weight(
       4.83,
       weight_tolerance=0.01
   )

   trail_fixed.to_terminal()

An example output is:

.. code-block:: text

   XOR-differential characteristic

   Component characteristic; no optimality claim.

   Characteristic summary

   Field  | Value
   -------+--------------------------
   weight | 4.83007
   input  | plaintext=0xb0b0, key=0x0
   output | 0x5000

The search returns a trail with total weight
approximately 4.83, corresponding to a probability
of 9/256.



5) Find a differential trail starting from a fixed difference
-------------------------------------------------------------

We can also search for an optimal XOR differential trail
starting from a fixed input difference.

In this example, we use three-round Heys and fix the
plaintext difference to ``0x1``.

We use a single-key setting, where the key difference
is zero.

.. code-block:: python

   from claasp.primitives import Heys

   heys = Heys(number_of_rounds=3)

   trail_fixed_input = heys.analysis.find_lowest_weight_xor_differential_trail(
       fixed_input_differences={"plaintext": 0x1}
   )

   trail_fixed_input.to_terminal()

An example output is:

.. code-block:: text

   Trail

   Round trail

   Round | Difference | Relative probability | Cumulative probability
   ------+------------+----------------------+-----------------------
   input | 0x0001     |                  1/1 |                    1/1
       1 | 0x1010     |                  1/4 |                    1/4
       2 | 0xa0a0     |                 1/16 |                   1/64
       3 | 0x8080     |                 9/64 |                 9/4096

   Proved optimal.

   Total weight: 8.83007.

The search returns an optimal differential trail with
total weight approximately 8.83, corresponding to a
probability of 9/4096.

The plaintext difference is fixed to ``0x1``,
while the key difference is set to zero by
the default single-key setting.


6) Reproducing the Heys differential trail with CLAASP
------------------------------------------------------

In Section F, we manually constructed a three-round
differential characteristic for the Heys toy cipher,
following the example presented by Howard M. Heys in
"A Tutorial on Linear and Differential Cryptanalysis".

We now use CLAASP to find the same characteristic
automatically, fixing the input and output differences.

The input difference is ``0x0B00``. The paper gives
``0x0606`` as the difference at the input of the
fourth round.

Since the three-round Heys implementation does not
apply the permutation after its final S-box layer,
we fix the output difference to ``0x0550``.
Applying the permutation to this value gives
``0x0606``.

.. code-block:: python

   from claasp.primitives import Heys
   from claasp.analysis import Constraints

   heys = Heys(number_of_rounds=3)

   constraints = (
       Constraints()
      .equal("plaintext", 0b0000101100000000)
      .equal("output",    0b0000010101010000)
   )

   trails = heys.analysis.find_all_xor_differential_trails_with_weight_at_most(
      5.25, constraints=constraints
   )

   trails.to_terminal(details=True)

The relevant parts of the output are:

.. code-block:: text

   XOR-differential trail enumeration

   Characteristics

   Index | Weight  | Input                    | Output
   ------+---------+--------------------------+-------
   0     | 5.24511 | plaintext=0xb00, key=0x0 | 0x550

   Characteristic 0 components (active S-boxes only)

   Component         | Input | Output | Weight
   ------------------+-------+--------+--------
   round_0_sbox_1[0] | 0xb   | 0x2    | 1
   round_1_sbox_2[0] | 0x4   | 0x6    | 1.41504
   round_2_sbox_1[0] | 0x2   | 0x5    | 1.41504
   round_2_sbox_2[0] | 0x2   | 0x5    | 1.41504

CLAASP finds one differential characteristic satisfying
the specified constraints and weight bound.

The active S-box transitions match those used in
the manual construction in Section F:

- First round: ``0xb -> 0x2``
- Second round: ``0x4 -> 0x6``
- Third round: two transitions ``0x2 -> 0x5``

The total weight is approximately 5.24511,
corresponding to a probability of:

.. math::

   P_D = \frac{8}{16} \times \frac{6}{16}
         \times \left(\frac{6}{16}\right)^2
       = \frac{27}{1024}.

The result confirms that CLAASP finds the same
three-round differential characteristic described
in the paper and constructed manually in Section F.


H) Summary of Differential Cryptanalysis
========================================

Differential cryptanalysis is a chosen-plaintext attack
that studies how differences in plaintext propagate
through the cipher and affect the resulting ciphertext
differences. It was introduced by Eli Biham and Adi
Shamir in the early 1990s.


1. Input and Output Differences
-------------------------------

Differential cryptanalysis analyzes pairs of plaintexts
with a specific XOR difference:

.. math::

   \Delta X = X \oplus X'

and observes the resulting ciphertext difference:

.. math::

   \Delta Y = Y \oplus Y'

The goal is to find input differences that produce
particular output differences with unusually high
probability.


2. Differential Characteristics
-------------------------------

For an S-box:

.. math::

   S : X \rightarrow Y

we study transitions of the form:

.. math::

   \Delta X \rightarrow \Delta Y

with probability:

.. math::

   P(\Delta X \rightarrow \Delta Y)

A differential characteristic across multiple rounds
is obtained by chaining these transitions through
the cipher.

Unlike linear cryptanalysis, differential cryptanalysis
tracks XOR differences rather than linear expressions.


3. Differential Distribution Table (DDT)
----------------------------------------

For an S-box, the Differential Distribution Table (DDT)
stores the number of inputs satisfying:

.. math::

   S(X) \oplus S(X \oplus \Delta X) = \Delta Y

for every possible pair:

.. math::

   (\Delta X, \Delta Y)

The DDT entry is:

.. math::

   DDT[\Delta X, \Delta Y]
   =
   \# \left\{
   X :
   S(X) \oplus S(X \oplus \Delta X) = \Delta Y
   \right\}

Large values in the DDT correspond to strong
differential transitions.

For a 4-bit S-box, probabilities are typically:

.. math::

   \frac{DDT[\Delta X,\Delta Y]}{16}


4. Differential Trail Probability
---------------------------------

To build a differential trail through multiple rounds,
we combine the probabilities of the individual
S-box transitions.

Assuming independence, the probability of a trail is:

.. math::

   P_{trail} = \prod_{i=1}^{n} p_i

where:

- :math:`p_i` is the probability of the differential
  transition through the i-th active S-box.
- :math:`n` is the total number of active S-boxes.

As more rounds are added, the probability generally
decreases exponentially.


5. Key Recovery Attack
----------------------

1. **Analyze S-boxes:** Build the DDT for the cipher's
   S-boxes.

2. **Find Differential Trails:** Use tools such as CLAASP
   to search for high-probability differential trails
   across :math:`R-1` rounds.

3. **Data Collection:** Collect many plaintext pairs
   satisfying a chosen input difference :math:`\Delta P`.

4. **Encrypt Pairs:** Obtain the corresponding
   ciphertext pairs.

5. **Key Guessing:** Guess subkey bits of the last round
   and partially decrypt the ciphertext pairs.

6. **Filtering:** Check whether the partially decrypted
   pairs satisfy the expected internal difference
   predicted by the differential trail.

7. **Statistical Test:** The correct subkey guess produces
   significantly more right pairs than incorrect guesses.
