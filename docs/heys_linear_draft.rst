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