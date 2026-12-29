Removing a key schedule
=======================

.. doctest::

   >>> from claasp.primitives import Speck
   >>> source = Speck(number_of_rounds=2)
   >>> plaintext, key = 0x6574694c, 0x1918111009080100


A key-schedule removal keeps round-key injection by default and exposes the
derived keys as secret ``round_key_*`` inputs. This is useful when a study
models round keys independently:

.. doctest::

   >>> source = Speck(number_of_rounds=2)
   >>> trace = source.evaluate_with_trace(plaintext, key)
   >>> from claasp.graph import as_selection
   >>> cache = {}
   >>> round_keys = tuple(
   ...     source.graph.resolve_selection(as_selection(selection), trace.values, cache)
   ...     for selection in source.graph.round_keys
   ... )
   >>> external = source.edit.remove_key_schedule().primitive
   >>> tuple(external.graph.input_arrays)
   ('plaintext', 'round_key_0', 'round_key_1')
   >>> external.evaluate(
   ...     plaintext=plaintext,
   ...     round_key_0=round_keys[0],
   ...     round_key_1=round_keys[1],
   ... ) == source.evaluate(plaintext, key)
   True

Passing ``keep_round_key_injection=False`` additionally bypasses recognized
zero-neutral injections. The result then describes the unkeyed round function;
unsupported injection semantics fail explicitly.

Extracting a key schedule
-------------------------

The opposite slice keeps only the key schedule: its inputs are the secret
inputs and its output joins the round keys in the order the round function
first reads them. Every generic trail model then studies the key schedule
alone. For example, a single-bit PRESENT-80 key difference that reaches the
key-schedule S-box in both of the first two rounds costs two bits of weight:

.. doctest::

   >>> from claasp.primitives import Present
   >>> schedule = Present(number_of_rounds=2).edit.extract_key_schedule().primitive
   >>> tuple(schedule.graph.input_arrays), schedule.graph.output.array_type.encoded_bit_size
   (('key',), 192)

The search below uses Kissat and proves the optimum, ``(2.0, True)``:

.. code-block:: python

   result = schedule.analysis.find_lowest_weight_xor_differential_trail(
       fixed_input_differences={"key": 1 << 18}
   )
   result.trail.total_weight, result.is_optimal
