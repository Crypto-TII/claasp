Basic linear and differential trail search tutorial
###################################################

A) Introduction
===============

This tutorial aims to explain two of the main cryptanalysis techniques:
linear cryptanalysis and differential cryptanalysis, following the Heys
paper: `A Tutorial on Linear and Differential Cryptanalysis
<https://www.ioactive.com/wp-content/uploads/2015/07/ldc_tutorial.pdf>`_.
We first present the description of the Heys cipher, then introduce the
core concepts behind each technique, and finally demonstrate how trail
searches can be performed using CLAASP.

Heys Toy Cipher
---------------

The Heys cipher implements a Substitution-Permutation Network (SPN).

It uses:

- 16-bit block size
- 80-bit key (divided into five 16-bit round keys)
- 4 rounds
- 4x4 S-boxes
- A bit-permutation layer

Sbox
~~~~

The Sbox used in the cipher is given by the following lookup table:

.. csv-table:: Heys S-box
   :header: "input value", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "A", "B", "C", "D", "E", "F"

   "output value", "E", "4", "D", "1", "2", "F", "B", "8", "3", "A", "6", "C", "5", "9", "0", "7"

We can reproduce the example in the notebook using the S-box defined
in CLAASP v5:

.. code-block:: python

   from claasp.primitives.toy_primitives.heys import HEYS_SBOX

   print(bin(HEYS_SBOX[0b0000]))

The output is:

.. code-block:: text

   0b1110

**Important:** An Sbox should be non-linear. As a reminder, a linear
function satisfies

.. math::

   f(a \oplus b) = f(a) \oplus f(b).

We can see that a structure is preserved through a linear function.
We do not want that for an Sbox; it should break this kind of structure.
That is what brings the notion of **confusion** in a cipher.

Permutation
~~~~~~~~~~~

The permutation used in the cipher is given as follows:

.. csv-table:: Heys bit permutation
   :header: "input position", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16"

   "output position", "1", "5", "9", "13", "2", "6", "10", "14", "3", "7", "11", "15", "4", "8", "12", "16"

.. code-block:: python

   permutation = [0, 4, 8, 12,
                  1, 5, 9, 13,
                  2, 6, 10, 14,
                  3, 7, 11, 15]

   x = 0b1011001110001111

   # Convert to 16-bit vector
   bits = [(x >> i) & 1 for i in range(16)]

   # Apply permutation
   permuted = [bits[permutation[i]] for i in range(16)]

   # Convert back to integer
   y = sum(permuted[i] << i for i in range(16))

   print(bin(y))

The output is:

.. code-block:: text

   0b1011000111011101

Full picture
~~~~~~~~~~~~

This is the full picture of the cipher:

.. image:: ./_static/heys/heys_cipher.png
   :width: 600px
   :align: center

Here is how to initialize and use this cipher with CLAASP v5:

.. code-block:: python

   from claasp.primitives import Heys

   # Initialize the cipher
   heys = Heys(number_of_rounds=4)

   # Define plaintext and key
   plaintext = 0x1234
   key = 0x0123456789ABCDEF0123

   # Evaluate the cipher
   ciphertext = heys.evaluate([plaintext, key])

   print(f"Plaintext: {hex(plaintext)}")
   print(f"Key: {hex(key)}")
   print(f"Ciphertext: {hex(ciphertext)}")


B) Goal of Symmetric Cryptanalysis
==================================

Symmetric cryptanalysis studies the security of symmetric cryptographic
algorithms (block ciphers, stream ciphers, hash functions, MACs, etc.).

The main objective is to evaluate whether a cipher is secure against
attacks that try to:

- recover the secret key
- recover plaintext from ciphertext
- forge valid messages
- distinguish the cipher from a random permutation

A cryptanalytic attack is considered successful if it performs
significantly better than exhaustive search, also called a brute force
attack.

Question: What is the complexity of a brute force attack on our toy
cipher?

Several cryptanalysis techniques can be used to attack a primitive.
The main ones are, from basic to advanced:

- Linear cryptanalysis :math:`\rightarrow` Zero Correlation cryptanalysis
- Differential cryptanalysis :math:`\rightarrow` Impossible cryptanalysis
- Algebraic cryptanalysis :math:`\rightarrow` Monomial prediction


C) Linear Cryptanalysis on Heys Toy Cipher
==========================================

Objective:
----------

The goal of linear cryptanalysis is to find a linear approximation between the plaintext and the ciphertext that occurs with a probability higher or lower than :math:`\frac{1}{2}`, which is the probability expected from an ideal random cipher.

Regarding Heys cipher, the following is an example of a linear approximation:

.. math::

   P_2 \oplus P_3 \oplus P_{14} \oplus P_{15} \oplus C_0 \oplus C_1 \oplus C_2 \oplus C_3 = 0

It occurs with probability:

.. math:: \frac{1}{2} + \frac{1}{2^{5.26}}

The bias :math:`\epsilon` of a probability :math:`p` is defined as :math:`\epsilon = |p - \frac{1}{2}|`.

Step 1: Find good linear approximation of an Sbox with its LAT
--------------------------------------------------------------

Let us represent the inputs of the Sbox as :math:`X = [X_1 \ X_2 \ X_3 \ X_4]` and the output as :math:`Y = [Y_1 \ Y_2 \ Y_3 \ Y_4]`.

How many linear approximation can we build out of this 4 input bits and 4 output bits? In total, :math:`16 \times 16 = 256`. So it if feasible to check all linear approximations of an Sbox in order to determine their usefulness by computing the probability bias for each.

.. image:: ./_static/heys/heys_sbox.png
   :width: 200px

For example:

- the linear expression :math:`X_2 \oplus X_3 = Y_1 \oplus Y_3 \oplus Y_4` holds with probability :math:`\frac{12}{16} = \frac{3}{4}`. Therefore its bias is :math:`\varepsilon = \frac{3}{4} - \frac{1}{2} = \frac{1}{4}`.
- the linear expression :math:`X_1 \oplus X_4 = Y_2` holds with probability :math:`\frac{8}{16} = \frac{1}{2}`. Therefore its bias is :math:`\varepsilon = \frac{1}{2} - \frac{1}{2} = 0`.
- the linear expression :math:`X_3 \oplus X_4 = Y_1 \oplus Y_4` holds with probability :math:`\frac{2}{16} = \frac{1}{8}`. Therefore its bias is :math:`\varepsilon = \frac{1}{8} - \frac{1}{2} = -\frac{3}{8}`.

Probabilities can be computed by applying all 16 possible input values for X and examining the corresponding output values Y, as shown in the following table:

.. image:: ./_static/heys/heys_sample_lat.png
   :width: 600px

A complete enumeration of all linear approximations of an Sbox is given by its Linear Approximation Table (LAT). Each element in the table represents the number of times the linear equation holds between the “Input Sum” represented in hexadecimal and the “Output Sum” represented in hexadecimal as well, minus 8.
Hence, dividing an element value by 16 gives the probability bias for the particular linear combination of input and output bits.

.. image:: ./_static/heys/heys_lat.png
   :width: 600px

How this hexadecimal value representing a sum, also called mask, works?

The input mask, when viewed as a binary value, indicates the input variables involved in the sum. For a linear combination of input variables represented as :math:`\alpha_1 \cdot X_1 \oplus \alpha_2 \cdot X_2 \oplus \alpha_3 \cdot X_3 \oplus \alpha_4 \cdot X_4`, the input mask in hexadecimal is :math:`\alpha = \alpha_1 \alpha_2 \alpha_3 \alpha_4`, where :math:`\alpha_1` is the most significant bit. Similarly, we have the output mask :math:`\beta` indicating the output variables involved in the sum.

For example, let us look at the previous linear approximations:

- :math:`X_2 \oplus X_3 = Y_1 \oplus Y_3 \oplus Y_4` :math:`\rightarrow \alpha = 0b0110 = 0x6` and :math:`\beta = 0b1011 = 0xb` :math:`\rightarrow LAT[0x6, 0xb] = +4` :math:`\rightarrow bias = \frac{+4}{16} = \frac{1}{4}`
- :math:`X_1 \oplus X_4 = Y_2` :math:`\rightarrow \alpha = 0b1001 = 0x9` and :math:`\beta = 0b0100 = 0x4` :math:`\rightarrow LAT[0x9, 0x4] = 0` :math:`\rightarrow bias = \frac{0}{16} = 0`
- :math:`X_3 \oplus X_4 = Y_1 \oplus Y_4` :math:`\rightarrow \alpha = 0b0011= 0x3` and :math:`\beta = 0b1001 = 0x9` :math:`\rightarrow LAT[0x3, 0x9] = -6` :math:`\rightarrow bias = \frac{-6}{16} = \frac{-3}{8}`

To build the LAT of an S-box in CLAASP, use:

.. plot::
   :context: reset
   :nofigs:
   :include-source:

   from claasp.primitives.toy_primitives.heys import HEYS_SBOX
   from claasp.semantics.cryptanalysis.trails import SBoxTransitionSemantics

   sem = SBoxTransitionSemantics(HEYS_SBOX)
   lat = sem.linear_approximation_table()

The method returns the table as a tuple of tuples, one per row. To display it in a more
readable tabular form, run:

.. plot::
   :context:
   :nofigs:
   :include-source:

   print('\n'.join(', '.join('{:>2}'.format(n) for n in row) for row in lat))

.. plot::
   :context:
   :nofigs:
   :include-source: false

   from io import StringIO
   from pathlib import Path

   output = StringIO()
   lat_str = '\n'.join(', '.join('{:>2}'.format(n) for n in row) for row in lat)
   print(lat_str, file=output)
   Path("_build").mkdir(exist_ok=True)
   Path("_build/heys_linear_tutorial_lat.txt").write_text(output.getvalue(), encoding="utf-8")

.. literalinclude:: _build/heys_linear_tutorial_lat.txt
   :language: text


Step 2: Constructing Linear Approximations for the Complete Cipher
------------------------------------------------------------------

Once the linear approximation information has been compiled for the S-boxes, we have the data to proceed with determining linear approximations of the overall cipher involving the plaintext bits, key bits and output bits like the following:

.. math:: P_{i_1} \oplus P_{i_2} \oplus \dots \oplus C_{j_1} \oplus C_{j_2} \oplus \dots = K_{k_1} \oplus K_{k_2} \oplus \dots

To do so, we will combine appropriate linear approximations of S-boxes.

We use the following approximations of the S-box:

.. math::

   S_{12}: X_1 \oplus X_3 \oplus X_4 = Y_2
   \quad\text{with probability}\quad \frac{12}{16}
   \quad\text{and bias}\quad +\frac{1}{4}

.. math::

   S_{22}: X_2 = Y_2 \oplus Y_4
   \quad\text{with probability}\quad \frac{4}{16}
   \quad\text{and bias}\quad -\frac{1}{4}

.. math::

   S_{32}: X_2 = Y_2 \oplus Y_4
   \quad\text{with probability}\quad \frac{4}{16}
   \quad\text{and bias}\quad -\frac{1}{4}

.. math::

   S_{34}: X_2 = Y_2 \oplus Y_4
   \quad\text{with probability}\quad \frac{4}{16}
   \quad\text{and bias}\quad -\frac{1}{4}

Letting :math:`U_i` (:math:`V_i`) represent the 16-bit block of bits at the input (output) of the Sbox layer of round :math:`i`.

.. image:: ./_static/heys/heys_sbox_layer.png
   :width: 600px

Linear approximation used in 1st Round:
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

We can rewrite the linear approximation derived from :math:`S_{12}`, which is

.. math:: X_1 \oplus X_3 \oplus X_4 = Y_2

by using the notation :math:`U_i` and :math:`V_i`, which gives

.. math:: U_{1,5} \oplus U_{1,7} \oplus U_{1,8} = V_{16}

Moreover, we can write :math:`U_i` in terms of :math:`P_i` and :math:`K_i`. We got the following linear approximation that holds with probability :math:`\frac{3}{4}`:

.. math::

   \begin{aligned}
   V_{1,6} &= U_{1,5} \oplus U_{1,7} \oplus U_{1,8} \\
           &= (P_5 \oplus K_{1,5}) \oplus (P_7 \oplus K_{1,7}) \oplus (P_8 \oplus K_{1,8})
   \end{aligned}

.. image:: ./_static/heys/heys_1st_round.png
   :width: 600px

Linear approximation used in 2nd Round:
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Once again, we rewrite the linear approximation derived from :math:`S_{22}`,

.. math::

   X_2 = Y_2 \oplus Y_4,

using the :math:`U_i` and :math:`V_i` notation, which gives

.. math::


   U_{2,6} = V_{2,6} \oplus V_{2,8}.

Moreover, since

.. math::

   U_{2,6} = V_{1,6} \oplus K_{2,6},

we obtain the following linear approximation:

.. math::

   V_{1,6} \oplus K_{2,6} = V_{2,6} \oplus V_{2,8},

which holds with probability

.. math::

   \frac{4}{16}.

By combining the linear approximation of the 1st and 2nd round, we get the following linear approximation that holds with the probability :math:`\frac{1}{2} + 2\left(\frac{3}{4} - \frac{1}{2}\right)\left(\frac{1}{4} - \frac{1}{2}\right) = \frac{3}{8}` by application of the Piling-Up Lemma:

.. math::  V_{2,6} \oplus V_{2,8} \oplus P_5 \oplus P_7 \oplus P_8 \oplus K_{1,5} \oplus K_{1,7} \oplus K_{1,8} \oplus K_{2,6} = 0

.. image:: ./_static/heys/heys_2nd_round.png
   :width: 600px

Linear approximations used in 3rd Round:
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Following the same strategy, if we combine the linear approximations given by the sboxes :math:`S_{32}` and :math:`S_{34}`, we can construct the following linear approximation that holds with probability :math:`\frac{15}{32}`:

.. math::  U_{4,6} \oplus U_{4,8} \oplus U_{4,14} \oplus U_{4,16} \oplus P_5 \oplus P_7 \oplus P_8 \oplus K_{1,5} \oplus K_{1,7} \oplus K_{1,8} \oplus K_{2,6} \oplus K_{3,6} \oplus K_{3,14} \oplus K_{4,6} \oplus K_{4,8} \oplus K_{4,14} \oplus K_{4,16} = 0

Let us note:

.. math:: \Sigma K = K_{1,5} \oplus K_{1,7} \oplus K_{1,8} \oplus K_{2,6} \oplus K_{3,6} \oplus K_{3,14} \oplus K_{4,6} \oplus K_{4,8} \oplus K_{4,14} \oplus K_{4,16}

:math:`\Sigma K` is fixed at either 0 or 1 depending on the key of the cipher. Therefore the following linear expression holds with a probability of either :math:`\frac{15}{32}` or :math:`\left(1 - \frac{15}{32}\right) = \frac{17}{32}`, equivalently with a bias of magnitude :math:`\frac{1}{32}`.

.. math::  U_{4,6} \oplus U_{4,8} \oplus U_{4,14} \oplus U_{4,16} \oplus P_5 \oplus P_7 \oplus P_8 = 0

.. image:: ./_static/heys/heys_linear_trail.png
   :width: 500px

This path that links some of the plaintext bits with some of the input bits of the last round is called a **linear trail**.

Step 3: Exploiting the above linear trail
-----------------------------------------

Once an :math:`R-1` round linear approximation is discovered for a cipher of :math:`R` rounds with a suitably large enough linear probability bias, it is conceivable to attack the cipher by recovering bits of the last subkey. In the case of our example cipher, it is possible to extract bits from subkey :math:`K_5` given a 3 round linear approximation. We call target partial subkey bits :math:`[K_{5,5}\ldots K_{5,8},\; K_{5,13}\ldots K_{5,16}]` the bits from the last subkey associated with the S-boxes in the last round influenced by the data bits involved in the linear approximation.

**Strategy:** We will partially decrypt the last round by trying all the possible values of the target partial subkey :math:`[K_{5,5}\ldots K_{5,8},\; K_{5,13}\ldots K_{5,16}]`, which counts 8 bits, until reaching the beginning of round 4, where the linear approximation found can be tested.
This is done for a certain number :math:`N` of plaintext/ciphertext samples and a count is kept for each value of the target partial subkey.
The count for a particular target partial subkey value is incremented when the linear expression holds true.
The number :math:`N` of plaintext/ciphertext samples is determined by the bias :math:`\epsilon` of the linear expression.
It is reasonable to approximate N with :math:`\frac{1}{\epsilon^2}`, so for our example, :math:`N = \frac{1}{32^2} = 1024` is enough to distinguish that one candidate of the target partial subkey bits that satisfy the linear expression more than the other candidates.
To avoid false positives and observe even better that distinction, we can choose 10000 samples of plaintext/ciphertext. The target partial subkey value which has the count which differs the greatest from half the number of plaintext/ciphertext samples is assumed to represent the correct values of the target partial subkey bits.
Let us summarize the strategy as follows:

- For each plaintext/ciphertext sample among N:

  - For each guess on the target partial subkey bits:

    - Partially decrypting the last round.
    - Evaluate whether the linear expression holds.
    - Increment a counter for the corresponding subkey guess when it does.

D) Finding linear trails with CLAASP on Heys toy cipher
=======================================================

This chapter demonstrates how to perform a linear trail search using CLAASP. The library supports the 4 following modeling formalisms: MILP, CP, SAT and SMT.
The ``analysis`` module supports the following four methods:

- ``find_lowest_weight_xor_linear_trail``: returns one XOR linear trail with the lowest weight.
- ``find_one_xor_linear_trail``: returns one XOR linear trail.
- ``find_all_xor_linear_trails_with_weight_at_most``: returns the list of all XOR linear trails up to a certain weight.
- ``find_one_xor_linear_trail_with_fixed_weight``: returns one XOR linear trail of a user-specified weight.

.. _find_optimal_linear_trail:

1) Find an optimal linear trail
-------------------------------

Just import the primitive and instantiate it with the desired number of rounds. Then run the search.

.. plot::
   :context: reset
   :nofigs:
   :include-source:

   from claasp.primitives import Heys
   heys = Heys(number_of_rounds=3)
   trail = heys.analysis.find_lowest_weight_xor_linear_trail()

Use the ``to_terminal`` method to display nicely the trail.

.. code-block:: python

   trail.to_terminal(value_format="dot_one")

.. plot::
   :context:
   :nofigs:
   :include-source: false

   from io import StringIO
   from pathlib import Path

   output = StringIO()
   trail.to_terminal(file=output, value_format="dot_one")

   Path("_build").mkdir(exist_ok=True)
   Path("_build/heys_linear_tutorial_terminal.txt").write_text(output.getvalue(), encoding="utf-8")

.. literalinclude:: _build/heys_linear_tutorial_terminal.txt
   :language: text

Interpretation:
~~~~~~~~~~~~~~~

This trail gives the following linear approximate:

.. math:: P_{9} \oplus P_{11} \oplus C_{2} \oplus C_{3} \oplus C_{4} \oplus C_{6} \oplus C_{7} \oplus C_{8} \oplus C_{10} \oplus C_{11} \oplus C_{12} = 0

The total weight refers to the weight of the correlation that is defined to be 2 times the bias:

.. math:: w = 2.66015 \Rightarrow c = 2^{-2.66015} \Rightarrow bias = 2^{-3.66015}

The bigger the bias is, the bigger will be the deviation from a random behavior, the faster will be the key recovery.

If you want to know more about terminal reports, see :ref:`advanced-linear-trail-search-terminal-report`.

2) Find one linear trail (not an optimal one)
---------------------------------------------

CLAASP can also return a solution representing a linear trail with any weight of correlation. It is much faster than looking for an optimal one.

.. plot::
   :context: reset
   :nofigs:
   :include-source:

   from claasp.primitives import Heys
   heys = Heys(number_of_rounds=3)
   trail = heys.analysis.find_one_xor_linear_trail()

.. code-block:: python

   trail.to_terminal(value_format="dot_one")

.. plot::
   :context:
   :nofigs:
   :include-source: false

   from io import StringIO
   from pathlib import Path

   output = StringIO()
   trail.to_terminal(file=output, value_format="dot_one")

   Path("_build").mkdir(exist_ok=True)
   Path("_build/heys_linear_tutorial_one_trail_terminal.txt").write_text(output.getvalue(), encoding="utf-8")

.. literalinclude:: _build/heys_linear_tutorial_one_trail_terminal.txt
   :language: text

3) Find all linear trail of chosen weight
-----------------------------------------

We have found a trail of weight 2.66015. Now let's enumerate all trails of weight less than 3.

.. plot::
   :context: reset
   :nofigs:
   :include-source:

   from claasp.primitives import Heys
   heys = Heys(number_of_rounds=3)
   trails = heys.analysis.find_all_xor_linear_trails_with_weight_at_most(minimum_weight=0, maximum_weight=3)

.. code-block:: python

   trails.to_terminal(value_format="dot_one")

.. plot::
   :context:
   :nofigs:
   :include-source: false

   from io import StringIO
   from pathlib import Path

   output = StringIO()
   trails.to_terminal(file=output, value_format="dot_one")

   Path("_build").mkdir(exist_ok=True)
   Path("_build/heys_linear_tutorial_trails_terminal.txt").write_text(output.getvalue(), encoding="utf-8")

.. literalinclude:: _build/heys_linear_tutorial_trails_terminal.txt
   :language: text

4) Find a linear trail of a given weight
----------------------------------------

CLAASP can also find a trail of a given weight, if it exists. Here we reuse the weight of the :ref:`optimal trail found above <find_optimal_linear_trail>`,
so we know in advance that such a trail exists.
Since 2.66 only approximates the optimal weight (2.66015), we also pass a ``weight_tolerance``:
any trail whose weight lies within that distance of ``fixed_weight`` is accepted.

.. plot::
   :context: reset
   :nofigs:
   :include-source:

   from claasp.primitives import Heys
   heys = Heys(number_of_rounds=3)
   trail = heys.analysis.find_one_xor_linear_trail_with_fixed_weight(fixed_weight=2.66, weight_tolerance=0.002)

.. code-block:: python

   trail.to_terminal(value_format="dot_one")

.. plot::
   :context:
   :nofigs:
   :include-source: false

   from io import StringIO
   from pathlib import Path

   output = StringIO()
   trail.to_terminal(file=output, value_format="dot_one")

   Path("_build").mkdir(exist_ok=True)
   Path("_build/heys_linear_tutorial_exact_weight_trail_terminal.txt").write_text(output.getvalue(), encoding="utf-8")

.. literalinclude:: _build/heys_linear_tutorial_exact_weight_trail_terminal.txt
   :language: text

If we asked for a weight that does not exist (by calling for example: ``heys.analysis.find_one_xor_linear_trail_with_fixed_weight(fixed_weight=3, weight_tolerance=1e-4)``) then the method would have returned ``None``.

5) Find a linear trail starting from a fixed mask
-------------------------------------------------

Let's now perform the same search, but with a fixed plaintext mask value:

.. plot::
   :context: reset
   :nofigs:
   :include-source:

   from claasp.primitives import Heys
   from claasp.analysis import Constraints

   heys = Heys(number_of_rounds=3)

   constraints = (
      Constraints()
      .equal("plaintext", 0x1)
   )

   trail = heys.analysis.find_lowest_weight_xor_linear_trail(constraints=constraints)

.. code-block:: python

   trail.to_terminal(value_format="dot_one")

.. plot::
   :context:
   :nofigs:
   :include-source: false

   from io import StringIO
   from pathlib import Path

   output = StringIO()
   trail.to_terminal(file=output, value_format="dot_one")

   Path("_build").mkdir(exist_ok=True)
   Path("_build/heys_linear_tutorial_constraint_trail_terminal.txt").write_text(output.getvalue(), encoding="utf-8")

.. literalinclude:: _build/heys_linear_tutorial_constraint_trail_terminal.txt
   :language: text

6) Recover the hand-built trail of Section C
--------------------------------------------

To recover the trail built by hand in Section C, we constrain the plaintext mask to :math:`P_5 \oplus P_7 \oplus P_8` (``0x0B00``)
and the output mask to :math:`U_{4,6} \oplus U_{4,8} \oplus U_{4,14} \oplus U_{4,16}` (``0x0505``).
Bits are numbered from 1 starting at the most significant bit.

.. plot::
   :context: reset
   :nofigs:
   :include-source:

   from claasp.primitives import Heys
   from claasp.analysis import Constraints

   heys = Heys(number_of_rounds=3)

   constraints = (
      Constraints()
      .equal("plaintext", 0b0000101100000000)
      .equal("output",    0b0000010100000101)
   )

   trails = heys.analysis.find_all_xor_linear_trails_with_weight_at_most(
      minimum_weight=3.8,
      maximum_weight=4.2,
      constraints=constraints,
   )

.. code-block:: python

   trails.to_terminal(value_format="dot_one", details=True)

That trail has bias :math:`\frac{1}{32}`, i.e. correlation :math:`2^{-4}` and weight 4.
We therefore enumerate all trails with these masks and weight in :math:`[3.8, 4.2]`, which lets us check whether it is the only one.

.. plot::
   :context:
   :nofigs:
   :include-source: false

   from io import StringIO
   from pathlib import Path

   output = StringIO()
   trails.to_terminal(file=output, value_format="dot_one", details=True)

   Path("_build").mkdir(exist_ok=True)
   Path("_build/heys_linear_tutorial_paper_trail_terminal.txt").write_text(output.getvalue(), encoding="utf-8")

.. literalinclude:: _build/heys_linear_tutorial_paper_trail_terminal.txt
   :language: text

The search returns a single trail with weight 4.

E) Summary of Linear Cryptanalysis
==================================

Linear cryptanalysis is a powerful known-plaintext attack that exploits high-probability linear approximations of the cipher's internal operations. It was introduced by Mitsuru Matsui in 1993.

1. Linear Approximations
------------------------

Linear cryptanalysis looks for linear expressions involving bits from the plaintext (:math:`P`), ciphertext (:math:`C`), and subkeys (:math:`K`):

.. math:: P_{i_1} \oplus P_{i_2} \oplus \dots \oplus C_{j_1} \oplus C_{j_2} \oplus \dots = K_{k_1} \oplus K_{k_2} \oplus \dots

In a perfectly random cipher, such an expression holds with probability :math:`1/2`. If the probability :math:`p` is significantly different from :math:`1/2`, we say the expression has a **bias** :math:`\varepsilon = p - 1/2`.

2. The Piling-Up Lemma
----------------------

To build a linear approximation for the whole cipher, we chain together approximations for individual components (like S-boxes). The **Piling-Up Lemma** calculates the combined bias of :math:`n` independent linear approximations:

.. math:: \varepsilon_{1,2,\dots,n} = 2^{n-1} \prod_{i=1}^{n} \varepsilon_i

As more rounds are added, the overall bias typically decreases rapidly.

3. Linear Approximation Table (LAT)
-----------------------------------

For an S-box, we analyze all possible input masks :math:`a` and output masks :math:`b` to find the number of times the linear equation holds:

.. math:: \bigoplus_{i: a_i=1} X_i = \bigoplus_{j: b_j=1} Y_j

The LAT stores these counts (usually as ``count - 8`` for a 4x4 S-box). High magnitude values in the LAT indicate strong linear approximations.

4. Key Recovery Attack
----------------------

1. **Analyze S-boxes**: Build the LAT for the cipher's S-boxes.
2. **Find Linear Trails**: Use tools like CLAASP to find a sequence of linear approximations across :math:`R-1` rounds with the largest possible combined bias :math:`\varepsilon`.
3. **Data Collection**: Collect :math:`N` known plaintext-ciphertext pairs.
4. **Key Guessing**: For the remaining round (e.g., the last round), guess the relevant subkey bits. For each guess, partially decrypt the ciphertext to reach the end of the linear trail.
5. **Statistical Test**: Count how often the linear expression holds for each key guess. The guess that produces the largest bias magnitude is likely the correct key.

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
