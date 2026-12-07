"""Exact disaggregation of local boomerang probability products."""

from collections import defaultdict
from fractions import Fraction
from io import StringIO

_INTEGER_MARKER = "'MARKER'"


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _mps_blocks(source):
    blocks: dict[str, list[str]] = defaultdict(list)
    quadratic: dict[str, list[list[str]]] = {}
    for line in source.splitlines():
        parts = line.split()
        if not parts or line.startswith("*"):
            continue
        if not line[0].isspace():
            section = parts[0]
            if section == "QCMATRIX":
                row = parts[1]
                _require(row not in quadratic, f"duplicate quadratic section {row}")
                quadratic[row] = []
            else:
                _require(
                    section in {"NAME", "OBJSENSE", "ROWS", "COLUMNS", "RHS", "BOUNDS", "ENDATA"},
                    f"unsupported MPS section {section}",
                )
            continue
        if section == "QCMATRIX":
            quadratic[row].append(parts)
        else:
            blocks[section].append(line)
    return blocks, quadratic


def _mps_columns(lines):
    linear: dict[str, dict[str, Fraction]] = defaultdict(dict)
    integers = set()
    inside_marker = False
    for line in lines:
        column, *entries = line.split()
        if entries[0] == _INTEGER_MARKER:
            inside_marker = entries[1] == "'INTORG'"
            continue
        if inside_marker:
            integers.add(column)
        for row, value in zip(entries[::2], entries[1::2], strict=True):
            coefficient = Fraction(value)
            if coefficient:
                linear[row][column] = linear[row].get(column, Fraction(0)) + coefficient
    return linear, integers


def _mps_bounds(lines, integers):
    limits: dict[str, tuple[Fraction | int, Fraction | int | None]] = {}
    for line in lines:
        kind, _, column, *bound_value = line.split()
        lower, upper = limits.get(column, (0, None))
        if kind == "BV":
            integers.add(column)
            lower, upper = 0, 1
        else:
            _require(kind in {"LO", "UP", "LI", "UI", "FX"}, f"unsupported bound {line}")
            number = Fraction(bound_value[0])
            if kind in {"LO", "LI", "FX"}:
                lower = number
            if kind in {"UP", "UI", "FX"}:
                upper = number
            if kind in {"LI", "UI"}:
                integers.add(column)
        limits[column] = (lower, upper)
    return limits


def _read_mps(source):
    blocks, quadratic = _mps_blocks(source)
    rows = {row: sense for sense, row in (line.split() for line in blocks["ROWS"])}
    linear, integers = _mps_columns(blocks["COLUMNS"])
    rhs = {}
    for line in blocks["RHS"]:
        _, *entries = line.split()
        for row, value in zip(entries[::2], entries[1::2], strict=True):
            rhs[row] = Fraction(value)
    limits = _mps_bounds(blocks["BOUNDS"], integers)
    return blocks, quadratic, rows, linear, rhs, integers, limits


def _integer_aliases(rows, linear, rhs, integers, limits):
    aliases = {}
    for row, entries in linear.items():
        if rows[row] != "E" or rhs.get(row, 0) != 0 or len(entries) != 2:
            continue
        a, b = entries
        if entries[a] != -entries[b] or (a in integers) == (b in integers):
            continue
        real, integer = (b, a) if a in integers else (a, b)
        lower, upper = limits.get(real, (0, None))
        if limits.get(real) == limits.get(integer) and lower == 0 and upper in (1, 2, 3, 4):
            aliases[real] = int(upper)

    return aliases


def _product(row, terms, aliases, rows, linear, rhs, integers, limits):
    _require(len(terms) == 2, f"{row}: expected symmetric bilinear entries")
    (a, b, c), (d, e, f) = terms
    _require(
        a != b and (a, b) == (e, d) and Fraction(c) == Fraction(f) == Fraction(1, 2),
        f"{row}: expected a unit product",
    )
    factors = [variable for variable in (a, b) if variable in aliases]
    _require(len(factors) == 1, f"{row}: expected one integer-linked factor")
    table = factors[0]
    probability = b if table == a else a
    lower, upper = limits.get(probability, (0, None))
    _require(
        probability not in integers and lower == 0 and upper is not None and 0 < upper <= 1,
        f"{row}: expected a probability bounded by [0,1]",
    )
    _require(
        rows[row] == "E" and rhs.get(row, 0) == 0 and list(linear[row].values()) == [-1],
        f"{row}: expected z = probability * table",
    )
    _require(next(iter(linear[row])) not in (a, b), f"{row}: result also used as a factor")
    return table, probability, Fraction(upper)


def _linearize(source):
    blocks, quadratic, rows, linear, rhs, integers, limits = _read_mps(source)
    _require(quadratic, "expected quadratic constraints")
    _require([ln.strip() for ln in blocks["OBJSENSE"]] == ["MIN"], "expected minimization")
    _require(
        not any("bmex_" in ln for lines in blocks.values() for ln in lines),
        "auxiliary namespace already in use",
    )

    aliases = _integer_aliases(rows, linear, rhs, integers, limits)

    new_rows = {}
    coefficients: dict[str, dict[str, int]] = defaultdict(dict)
    auxiliary_rows = {}
    binary = set()
    selectors: dict[str, list[str]] = {}
    product_parts = {}

    def add_row(name, sense, entries, right=0):
        _require(name not in rows and name not in new_rows, f"duplicate row {name}")
        new_rows[name] = (sense, right)
        auxiliary_rows[name] = {var: value for var, value in entries.items() if value}
        for var, value in entries.items():
            if value:
                coefficients[var][name] = value

    for index, (row, terms) in enumerate(quadratic.items()):
        table, probability, upper = _product(
            row, terms, aliases, rows, linear, rhs, integers, limits
        )
        values = range(aliases[table] + 1)
        if table not in selectors:
            tag = f"bmex_s{len(selectors)}"
            selected = [f"{tag}_{value}" for value in values]
            selectors[table] = selected
            binary.update(selected)
            add_row(f"{tag}_one", "E", dict.fromkeys(selected, 1), 1)
            add_row(f"{tag}_value", "E", {table: -1, **dict(zip(selected, values))})
        selected = selectors[table]
        tag = f"bmex_p{index}"
        parts = [f"{tag}_{value}" for value in values]
        add_row(f"{tag}_sum", "E", {probability: -1, **dict.fromkeys(parts, 1)})
        for value in values:
            add_row(
                f"{tag}_cap{value}",
                "L",
                {parts[value]: upper.denominator, selected[value]: -upper.numerator},
            )
            if value:
                coefficients[parts[value]][row] = value
        product_parts[row] = parts

    output = _write_linear_mps(blocks, new_rows, coefficients, binary)
    _verify_linearization(
        output, blocks, rows, linear, rhs, integers, new_rows, auxiliary_rows, binary, product_parts
    )
    return output


def _write_linear_mps(blocks, new_rows, coefficients, binary):
    out = StringIO()

    def emit(*lines):
        for line in lines:
            print(line, file=out)

    emit("NAME          speck_boom_exact", "OBJSENSE", *blocks["OBJSENSE"], "ROWS", *blocks["ROWS"])
    for row, (sense, _) in new_rows.items():
        emit(f" {sense}  {row}")
    emit("COLUMNS")
    for record in _linearized_columns(blocks["COLUMNS"], coefficients):
        emit(record)
    rhs_names = {line.split()[0] for line in blocks["RHS"]}
    bound_names = {line.split()[1] for line in blocks["BOUNDS"]}
    _require(len(rhs_names) <= 1 and len(bound_names) <= 1, "expected one MPS RHS and bound set")
    rhs_name = next(iter(rhs_names), "RHS")
    bound_name = next(iter(bound_names), "Bound")
    emit("RHS", *blocks["RHS"])
    for row, (_, right) in new_rows.items():
        if right:
            emit(f"    {rhs_name}  {row}  {right}")
    emit("BOUNDS", *blocks["BOUNDS"])
    for column in sorted(binary):
        emit(f" BV {bound_name}  {column}")
    emit("ENDATA")

    return out.getvalue()


def _linearized_columns(columns, coefficients):
    # MPS readers can treat a repeated column name as a new variable if
    # its records are separated by another column or an integer marker.
    inserted = set()
    for index, line in enumerate(columns):
        yield line
        column, first, *_ = line.split()
        next_column = columns[index + 1].split()[0] if index + 1 < len(columns) else None
        if first != _INTEGER_MARKER and column != next_column and column in coefficients:
            for row, value in coefficients[column].items():
                yield f"    {column}  {row}  {value}"
            inserted.add(column)
    for column, entries in coefficients.items():
        if column in inserted:
            continue
        for row, value in entries.items():
            yield f"    {column}  {row}  {value}"


def _verify_linearization(
    output, blocks, rows, linear, rhs, integers, new_rows, auxiliary_rows, binary, product_parts
):
    # Independently read the emitted file and check the original model plus certificates.
    out_blocks, out_q, out_rows, out_lin, out_rhs, out_int, out_limits = _read_mps(output)
    _require(
        not out_q and out_blocks["OBJSENSE"] == blocks["OBJSENSE"], "wrong model type or sense"
    )
    _require(out_int == integers | binary, "original integrality changed")
    for section in ("ROWS", "RHS", "BOUNDS"):
        _require(
            out_blocks[section][: len(blocks[section])] == blocks[section],
            f"original {section} records changed",
        )
    _require(
        _original_columns(out_blocks["COLUMNS"], new_rows) == blocks["COLUMNS"],
        "original column records changed",
    )
    _require(out_rows.keys() == rows.keys() | new_rows.keys(), "unexpected output rows")
    _verify_original_rows(rows, linear, rhs, out_lin, out_rhs, product_parts)
    for row, (sense, right) in new_rows.items():
        expected = auxiliary_rows[row]
        _require(
            (out_rows[row], out_rhs.get(row, 0), out_lin[row]) == (sense, right, expected),
            f"{row}: generated row changed",
        )
    _require(all(out_limits[v] == (0, 1) for v in binary), "wrong selector bounds")
    _require(
        all(
            out_limits.get(v, (0, None)) == (0, None)
            for parts in product_parts.values()
            for v in parts
        ),
        "wrong disaggregation bounds",
    )


def _original_columns(columns, new_rows):
    original_columns = []
    seen_columns = set()
    previous_column = None
    for line in columns:
        column, first, *_ = line.split()
        if first == _INTEGER_MARKER:
            previous_column = None
            original_columns.append(line)
            continue
        _require(
            column == previous_column or column not in seen_columns, f"split MPS column {column}"
        )
        seen_columns.add(column)
        previous_column = column
        if not column.startswith("bmex_") and first not in new_rows:
            original_columns.append(line)
    return original_columns


def _verify_original_rows(rows, linear, rhs, out_lin, out_rhs, product_parts):
    for row in rows:
        original = out_lin[row]
        if row in product_parts:
            parts = product_parts[row]
            _require(
                {v: original[v] for v in parts if v in original}
                == dict(zip(parts[1:], range(1, len(parts)))),
                f"{row}: incorrect replacement",
            )
            original = {v: c for v, c in original.items() if v not in parts}
        _require(
            original == linear[row] and out_rhs.get(row, 0) == rhs.get(row, 0),
            f"{row}: original linear row or objective changed",
        )
