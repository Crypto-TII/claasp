# Legacy-to-v5 parity follow-up

Pinned legacy: `57b823965e83b42eb0d04e7fef0d6c032152566c` (`develop`). Updated 26 December 2026.

This table records scoped replacement contracts and executable evidence. It is not an exhaustive equivalence proof. The reviewed user guide and external tutorials are unchanged. PRs are stacked; review each PR against its immediate parent.

| ID | Capability | Follow-up and evidence | PR |
| --- | --- | --- | --- |
| C01 | Inventory completeness | 678 tracked Python files, 668 core inventory entries (577 frozen + 91 explicit deltas; 4 frozen paths develop renamed are retired), 10 tooling files and 1,671 resources accounted for. Pinned-source drift fails CI. [`evidence`](../../tools/legacy_parity_gate.py) | [#701](https://github.com/Crypto-TII/claasp/pull/701) |
| C02 | Scalar primitive evaluation — fixed vectors | 364 current-legacy scalar vectors retained as executable fixtures across 94 constructors. This is fixed-vector coverage, not exhaustive input equivalence. [`evidence`](../../tests/unit/primitives/test_package__current_legacy_vectors.py) | [#701](https://github.com/Crypto-TII/claasp/pull/701) |
| C03 | Blowfish | Standalone typed Blowfish restored, including key/block validation and known-answer vectors. [`evidence`](../../tests/unit/primitives/test_package__missing_legacy_primitives.py) | [#689](https://github.com/Crypto-TII/claasp/pull/689) |
| C04 | CRAX | Standalone typed CRAX restored with known-answer vectors. [`evidence`](../../tests/unit/primitives/test_package__missing_legacy_primitives.py) | [#689](https://github.com/Crypto-TII/claasp/pull/689) |
| C05 | RC6 | Standalone typed RC6 restored with known-answer vectors. [`evidence`](../../tests/unit/primitives/test_package__missing_legacy_primitives.py) | [#689](https://github.com/Crypto-TII/claasp/pull/689) |
| C06 | Standalone Alzette | Standalone configurable Alzette restored with known-answer vectors. [`evidence`](../../tests/unit/primitives/test_package__missing_legacy_primitives.py) | [#689](https://github.com/Crypto-TII/claasp/pull/689) |
| C07 | Catalogue options and nondefault parameters | 149 constructor contracts reviewed, with 39 explicit parameter replacements. Missing Simon rotations, Chaskey partial rounds, ChaCha/Salsa stage options and arithmetic moduli restored; 18 paired nondefault configurations checked. [`evidence`](../../tools/data/legacy_constructor_contracts.json) | [#694](https://github.com/Crypto-TII/claasp/pull/694) |
| C08 | Vectorized execution, traces and intermediate outputs | Physical source encoding cached per graph; round/key/final observations, boundary binding and native ARX observations restored. Twelve paired legacy trace configurations plus scalar/batch checks. [`evidence`](../../tests/unit/graph/test_bit_builder__observations.py) | [#690](https://github.com/Crypto-TII/claasp/pull/690) |
| C09 | Generated Python and native C evaluation | Generated Python and compiled C checked against pinned scalar cases (12 Python, 7 C cases). Mutable legacy generated-source strings are replaced by typed generation. [`evidence`](../../tests/integration/test_current_legacy_generated_backends.py) | [#701](https://github.com/Crypto-TII/claasp/pull/701) |
| C10 | Primitive construction and editor/component API | Immutable graph/editor replacement contracts reviewed explicitly; construction and wiring assertions replace old mutable object layout compatibility. [`evidence`](../../tools/data/legacy_disposition_review.json) | [#701](https://github.com/Crypto-TII/claasp/pull/701) |
| C11 | Full and partial inversion | Forward/inverse composition, partial boundaries and typed domain constraints checked. No claim that every arbitrary legacy cut is invertible. [`evidence`](../../tests/integration/test_primitive_inverse_equivalents.py) | [#690](https://github.com/Crypto-TII/claasp/pull/690) |
| C12 | Key schedule removal and round extraction | Multi-source key injection removal, joined key views, observation preservation and exact packed boundary binding fixed; representative round slices paired with legacy. [`evidence`](../../tests/unit/transformations/test_slicing__current_legacy.py) | [#690](https://github.com/Crypto-TII/claasp/pull/690) |
| C13 | S-box DDT and signed Walsh numerical tables | Complete Sage-derived DDT and signed Walsh fixtures extended to AES and all eight rectangular DES boxes, plus PRESENT, Heys and a synthetic nonbijective case. [`evidence`](../../tests/unit/semantics/cryptanalysis/test_trails__current_legacy_sbox.py) | [#701](https://github.com/Crypto-TII/claasp/pull/701) |
| C14 | Component properties and composite blocks | Exact property evidence separated from bounds; grouped word branch numbers restored with independently checked solver witnesses. uBlock branch number 8 proved. [`evidence`](../../tests/unit/drivers/analysis/test_branch_number.py) | [#700](https://github.com/Crypto-TII/claasp/pull/700) |
| C15 | Word, FSR and Boolean-feedback semantics | Complete small-width functional miters check Boolean/word/FSR/binary-field components on MiniSat, Z3, GLPK and MiniZinc. Exact binary-field polynomial constraints restored. Unsupported domains remain explicit. [`evidence`](../../tests/integration/test_component_backend_parity.py) | [#698](https://github.com/Crypto-TII/claasp/pull/698) |
| C16 | Avalanche probability, dependence, weight and entropy | Shared explicit input pairs check probability, dependence, weight and entropy against legacy formulae. NumPy sampling and sample-dependent significance are explicit v5 improvements. [`evidence`](../../tests/unit/analysis/test_avalanche__current_legacy.py) | [#701](https://github.com/Crypto-TII/claasp/pull/701) |
| C17 | Continuous diffusion metrics and sampling | Generalized-majority evaluation and the distinct quarter-carry CP differential heuristic are preserved separately; legacy traversal is explicit. Decimal legacy vectors and Boolean arithmetic boundaries checked. [`evidence`](../../tests/unit/representations/execution/test_continuous__current_legacy.py) | [#695](https://github.com/Crypto-TII/claasp/pull/695) |
| C18 | Local algebraic equations and security tests | Typed polynomial/ANF relations and local truth-table contracts checked; Sage-owned ring identities are intentionally replaced. [`evidence`](../../tests/unit/representations/constraints/polynomial/test_boolean_system.py) | [#691](https://github.com/Crypto-TII/claasp/pull/691) |
| C19 | Global Boolean systems and polynomial graphs | Merged global Boolean systems and graph operations retained; small systems checked by explicit evaluation. [`evidence`](../../tests/unit/analysis/test_boolean_system.py) | [#684](https://github.com/Crypto-TII/claasp/pull/684) |
| C20 | ANF, degree and superpolynomial workflows | SPN/Feistel division paths and exact two-subset ANF relations restored. All six original portable integration examples pass, including LEA via checked HiGHS. Sampling-based Feistel copy discovery remains labeled sampled. [`evidence`](../../tests/integration/test_two_subset_division_property.py) | [#691](https://github.com/Crypto-TII/claasp/pull/691) |
| C21 | New division-property path search | Original Todo SPN/Feistel division-property recurrences restored as a separate workflow, with pinned-source provenance. [`evidence`](../../src/claasp/analysis/division_property.py) | [#691](https://github.com/Crypto-TII/claasp/pull/691) |
| C22 | Two-subset division property | Original two-subset relations restored, including independent/removed key modes and full-adder transitions; real GLPK/HiGHS examples checked. [`evidence`](../../tests/integration/test_two_subset_division_property.py) | [#691](https://github.com/Crypto-TII/claasp/pull/691) |
| C23 | Exact XOR differential and linear search | Merged exact rational differential/linear weights and bounded intervals retained. Non-integral Heys weights have real solver checks. [`evidence`](../../tests/integration/test_fractional_trail_weights.py) | [#683](https://github.com/Crypto-TII/claasp/pull/683) |
| C24 | Enumeration, clusters and probability/correlation aggregation | Projected enumeration, exact products/signs and explicit completeness retained; bounded results cannot claim a complete cluster. [`evidence`](../../tests/integration/test_speck_trail_enumeration.py) | [#683](https://github.com/Crypto-TII/claasp/pull/683) |
| C25 | Bit/word truncated differences | Bit/word truncated relations remain distinct; mixed-graph active-S-box relaxation now executable. uBlock lower bounds 1,8,9 for consolidated rounds 1–3 are not mislabeled exact trail counts. [`evidence`](../../tests/integration/test_wordwise_activity.py) | [#700](https://github.com/Crypto-TII/claasp/pull/700) |
| C26 | Impossible differentials and automatic discovery | Merged automatic impossible-differential discovery retained, with explicit cuts and checked small solver witnesses. External tutorials excluded. [`evidence`](../../tests/unit/analysis/test_advanced_trails.py) | [#686](https://github.com/Crypto-TII/claasp/pull/686) |
| C27 | Differential-linear variants | Merged composed/shared-difference and differential-linear workflows retained with signed, scoped checks. [`evidence`](../../tests/unit/analysis/test_composed_search.py) | [#687](https://github.com/Crypto-TII/claasp/pull/687) |
| C28 | Boomerang analysis | Whole restricted ARX boomerang search restored with original switch subset and exact independent carry/borrow probabilities. Local switch probability, outer weight and sampled quartet rate are distinguished. Portable boomerang witnesses pass on all four backends. [`evidence`](../../tests/integration/test_boomerang_search.py) | [#697](https://github.com/Crypto-TII/claasp/pull/697) |
| C29 | Quasi-differential SMT model | Signed quasi-differential coefficients and rational exact optimization restored, with explicit limits and independently checked witnesses. [`evidence`](../../tests/integration/test_quasidifferential_search.py) | [#692](https://github.com/Crypto-TII/claasp/pull/692) |
| C30 | SAT/SMT/MILP/CP solver and model options | Legacy progress parsers, HiGHS, last-incumbent/timeout handling, solver-process cleanup, correct GLPK basic-LP statuses and constant rows, separate key/data min-max objective and float CP search restored. Portable driver contracts replace vendor-specific raw options. [`evidence`](../../tests/integration/test_minimax_differential.py) | [#699](https://github.com/Crypto-TII/claasp/pull/699) |
| C31 | Capability matrix assurance | Capability matrix now says model_constructed, separately from materialized/solved/independently checked. No blanket supported-and-tested claim from guard construction. [`evidence`](../../tools/trail_search_capability_matrix.py) | [#701](https://github.com/Crypto-TII/claasp/pull/701) |
| C32 | Input/key recovery and functional constraints | Binary-field functional recovery restored; every recovered input is re-evaluated against requested output. Small complete miters solved on all four backends; AES and toy-key recovery checked. [`evidence`](../../tests/integration/test_binary_field_recovery.py) | [#698](https://github.com/Crypto-TII/claasp/pull/698) |
| C33 | Black-box/differential datasets and distinguishers | Legacy Gohr/DBitNet builders retained as paired fixtures; dedicated pinned Linux TensorFlow CI compares architecture, weights, loss defaults and forward values. Local native TensorFlow import is unavailable; Linux job execution is required. [`evidence`](../../tests/integration/test_legacy_neural_architectures.py) | [#701](https://github.com/Crypto-TII/claasp/pull/701) |
| C34 | Automated neural cryptanalysis | Dataset projections, automatic workflows and two-sided holdout decisions checked. Stochastic learning curves are not asserted identical; pinned TensorFlow architecture/training job added. [`evidence`](../../tests/unit/analysis/test_neural_workflows.py) | [#701](https://github.com/Crypto-TII/claasp/pull/701) |
| C35 | Native NumPy/SciPy NIST STS — 15 tests | Merged original native NIST API and numerical implementation retained: 22 original numerical definitions, 21 templates, 52 original tests; 1,081 runtime/KAT resources guarded. Redundant standalone frequency implementation removed. [`evidence`](../../tools/legacy_native_nist.py) | [#682](https://github.com/Crypto-TII/claasp/pull/682) |
| C36 | External NIST STS and Dieharder drivers | External STS and Dieharder remain separate from native NIST. Actual executable/report integration checks remain in external CI and pinned release jobs. [`evidence`](../../tests/integration/test_nist_integration.py) | [#701](https://github.com/Crypto-TII/claasp/pull/701) |
| C37 | Primitive datasets and statistical campaigns | Merged dataset facade retained with explicit bit order, partitions and non-byte-aligned transport checks. [`evidence`](../../tests/unit/analysis/test_statistical_datasets__supplied.py) | [#682](https://github.com/Crypto-TII/claasp/pull/682) |
| C38 | Terminal, plots, LaTeX and report objects | Merged result-owned LaTeX/terminal/plot reporting retained; numerical table/export contracts checked. Cosmetic old Report internals are explicitly replaced. [`evidence`](../../tests/unit/presentation/test_exports.py) | [#681](https://github.com/Crypto-TII/claasp/pull/681) |
| C39 | Legacy helper functions, parsers and serialized resources | Original five progress parsers and integer-solution readers restored; all resources classified and source hashes guarded, including retained Sage archive provenance. [`evidence`](../../tools/data/legacy_resource_review.json) | [#693](https://github.com/Crypto-TII/claasp/pull/693) |
| C40 | Old removal and supersession decisions | All 207 supersede and eight remove decisions now have explicit scoped replacement contracts and executable evidence. No scientific capability deletion is approved or inferred. [`evidence`](../../tools/legacy_dispositions.py) | [#701](https://github.com/Crypto-TII/claasp/pull/701) |
| C41 | All original notebooks as regression workflows | External getting-started notebooks/tutorial edits are excluded by the user. Discovery is retained for future conversion; no notebook execution claim. | Excluded |
| C42 | CI prevents new parity regressions | PR guards, exact native NIST/source/resource checks, numerical fixtures, four-backend witnesses and pinned TensorFlow CI added. Separate main-branch weekly workflow detects develop drift and runs pinned backends. [`evidence`](../../docker/v5/check.sh) | [#701](https://github.com/Crypto-TII/claasp/pull/701) |

## Validation boundaries

The committed manifests cover 678 Python files, 207 superseded modules, eight architecture replacements, 149 constructor contracts and 1,671 resources. Numerical fixtures and solver witnesses are separate from source/resource hash guards. The capability matrix labels construction separately from solving.

Local validation: the default run passed 2,495 tests and exposed one stale CI job-count assertion. After updating that assertion, its rerun and all five routing checks pass. Another 115 changed-path checks (including the five new GLPK status cases), all 1,039 source doctests, static-quality gates and the warning-free developer HTML build pass. Required PR CI is still pending; these are draft PRs. TensorFlow numerical architecture checks require the dedicated Linux CI job; the local macOS native runtime is unavailable. Large licensed solver performance is not certified by portable small-instance tests.

The separate weekly workflow PR targets `develop`, following repository policy, and becomes active after develop is merged into the default branch, `main`. It checks `claasp-v5` against `develop`; merge it after the parity-gate tools. No live repository settings are changed.

## Develop synchronization, 15 November 2026

The sync reviews all 29 changed paths in the six merged develop PRs since the
previous `1136c49f` snapshot. File-level contracts and evidence are recorded in
`tools/data/develop_sync_review.json`; this advances provenance without claiming
blanket semantic or legacy string-API equivalence.

| Develop PR | V5 disposition | Evidence |
| --- | --- | --- |
| #546 search logging | Shared JSON query logs for exact differential, linear and differential-linear optimizers, proved bounds and separately labelled empirical runtime estimates. V5 retains its exact optimum proof rather than treating an unproved resume weight as an optimum. | `test__search_progress.py`, `test_matsui_trail_search.py` |
| #704, #706 SAT Matsui | Caller-certified consecutive-window bounds for integral differential and linear SAT weights, including key-schedule contributions. Propagation is reused across queries. | `test__matsui_bounds.py`, `test_matsui_trail_search.py` |
| #710 QDT feasibility | Already supported by exact rational tables; the new GIFT regression covers impossible, power-of-two and 3/8 blocks independently. | `test_quasidifferential.py` |
| #725 emulated HiGHS build | Not applicable: v5 obtains HiGHS through its pinned SciPy package and does not compile native HiGHS. Its existing amd64/arm64 release checks exercise that installation. | `test_develop_sync_review.py`, `docker/v5/Dockerfile` |
| #726 SPN structure | Typed full-state S-box/chi extraction and structural GF(2) matrix composition, integrated with division-property detection. V5 AES reduced rounds retain MixColumns as prefixes of standard AES; the standard final round omits it. | `test_spn_structure.py`, `test_division_property.py` |

The frozen v4 inventory is unchanged. All four newly added source/test modules
have explicit delta records. No external notebooks or new RST pages are added.

## Solver and boomerang alignment, 7 December 2026

The v5 base is `5b691b8d`, the develop reference is `69b8b5cd`, and the
benchmark reference `1ef1007b` belongs to the separate impossible and
zero-correlation PR. Existing v5 coverage includes Matsui bounds, SPN extraction,
HiGHS integration, exact Speck inverse round trips, continuous carry equations,
and restricted boomerang switch search.

| Develop PR | V5 coverage in this series |
| --- | --- |
| #737 | Use typed v5 boomerang switch search and concrete quartet constraints. The local SPECK benchmark model retains the legacy MiniZinc score and defaults in its separate export PR. |
| #751 | Retain only selected XOR difference bits. Support first-plaintext, initial-pair, and quartet input restrictions. Check feasibility and count small projections by blocking projected witnesses. |
| #752 and #750 | Fixed-key SPECK32/64 endpoint evaluation uses the same NumPy plaintext stream on CPU or optional CuPy CUDA. CPU counts are checked against scalar encryption and inversion. Generic reusable CUDA graph compilation remains separate. |
| #753 | Reuse the v5 restricted local search and label its per-quartet independent-pair estimate. Provide bounded exact rectangle projection and independent-pair measurement. |

The exact one-round SPECK32/64 and Keccak-800 differential and linear
MiniZinc queries compile for CP-SAT and agree with the trivial threshold
reference on the tested endpoint pairs. These checks cover acceptance and
small threshold correctness. They do not measure performance or establish
support for the real-valued local boomerang formulation.

## Develop synchronization, 26 December 2026

The pin advances from `078f29ee` to `57b82396`. All 202 paths changed by the
40 develop PRs merged in between are reviewed, once for each develop PR that
changed them, in `tools/data/develop_sync_review.json` (370 records). The
snapshot was refreshed with `tools/legacy_snapshot.py`, which rebuilds records
only for added or changed develop paths and keeps the reviewed records of
unchanged files.

| Develop PRs | V5 coverage | V5 PR |
| --- | --- | --- |
| #785 | Native NIST STS speed-ups and parallel test families (`max_workers`). | [#801](https://github.com/Crypto-TII/claasp/pull/801) |
| #737 (primitives) | SAND block ciphers and the SipRound permutation. | [#802](https://github.com/Crypto-TII/claasp/pull/802) |
| #784, #799 | Windowed probabilistic truncated models named as in develop. | [#803](https://github.com/Crypto-TII/claasp/pull/803) |
| #765, #788, #789, #791, #793, #800 | SAT or SMT quasidifferential trail search, deterministic trail bases and key-independent differentials. | [#804](https://github.com/Crypto-TII/claasp/pull/804), [#816](https://github.com/Crypto-TII/claasp/pull/816) |
| #737, #750–#753 | Boomerang search through S-box switch layers and extended switch tables. | [#805](https://github.com/Crypto-TII/claasp/pull/805) |
| #768 | Impossible-differential and zero-correlation sweeps on one model. | [#806](https://github.com/Crypto-TII/claasp/pull/806) |
| #780, #781, #783 | MILP and CP trail searches checked against published best weights. | [#807](https://github.com/Crypto-TII/claasp/pull/807) |
| #736, #769, #778 | Trail search from above, with a time cut-off for each solver query. | [#809](https://github.com/Crypto-TII/claasp/pull/809) |
| #795 | Differential-linear search with the truncated differential-linear table. | [#810](https://github.com/Crypto-TII/claasp/pull/810) |
| #749, #770, #771, #773, #775, #796, #797 | One solver outcome vocabulary: decided, `UNKNOWN` or `SolverCrashedError`. | [#811](https://github.com/Crypto-TII/claasp/pull/811) |
| #743, #748, #755, #756, #787 | Monomial prediction for variable rotations, shifts and IDEA products; exact linear layers and hub intervals for division properties. | [#812](https://github.com/Crypto-TII/claasp/pull/812) |
| #745, #764 | Rotational diffusion and round-constant invariant analyses. | [#813](https://github.com/Crypto-TII/claasp/pull/813) |
| #737, #744 | BLAKE2 round states and latin-dance input positions. | [#814](https://github.com/Crypto-TII/claasp/pull/814) |
| #737 (quadratic Feistel) | Exact quadratic Feistel boomerang windows. | [#815](https://github.com/Crypto-TII/claasp/pull/815) |
| #740, #742, #790 | Not applicable: a Sage import path, a native build-job argument for the Sage image, and develop CI triggers. The v5 monomial lowering does not use Sage, the v5 image compiles no solvers, and the v5 workflow already ignores pull request edits. | — |

Deferred, with the reason recorded in the review:

* The generic CUDA evaluator, boomerang counter and quartet kernel (#750,
  #751), with their tests, benchmarks and guide. A v5 CUDA backend needs the
  NumPy sample evaluator parameterised over an array module first.
* Modular-addition EBCT predicates (#737). They arise only for local middles
  of three or more rounds, and v5 has no multi-round local-middle ARX model yet.
* Raising the solver versions pinned by the v5 release image (#796). That
  needs its own release-image review.

Develop renamed four frozen-inventory modules (the semi-deterministic
truncated models and their tests, #784). The frozen v4 inventory is unchanged;
`tools/data/legacy_retirements.json` records each old path with its
successor, and the parity gate removes retired paths from the expected
inventory. All 68 newly added develop modules have explicit delta records.
Deferred and not-applicable modules have no v5 destination; their delta
records carry the written reason instead.
