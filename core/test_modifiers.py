"""Unit tests for atom identity under value modifiers — one test per modifier.

An atom is (field, canonical value), and two constraints are one atom exactly when both
agree. A modifier that changes what is compared has to change the canonical value, or two
different checks are counted as one; a rendering that differs between two spellings of one
check counts one as two. The modifiers that carry the risk are those that leave the string
alone and change the comparison: `|cased`, `|gt`, `|lt`, `|cidr`, `|exists`, `|fieldref`.

Identity is tested through the measure and not by reading the canonical string: two
selections on one field are conjoined, and min|S| says whether they were two atoms or one.
That is the quantity the paper reports, so it is the one that has to come out right.

The table below has a row for every modifier pySigma knows, the ones the pinned corpus
never uses included, and a test fails if pySigma gains a modifier the table does not have.
revision/modifier_audit.py is the same question asked of the corpus.
"""

import pytest
from sigma.modifiers import modifier_mapping

from minsupport import analyse_yaml_doc


def measure(**detection):
    doc = {"title": "T", "id": "00000000-0000-0000-0000-000000000000", "status": "test",
           "logsource": {"category": "process_creation", "product": "windows"},
           "detection": detection, "level": "high"}
    r = analyse_yaml_doc(doc, "test.yml")
    assert r is not None
    assert r.error is None, r.error
    return r


def atoms_of_conjunction(*items) -> int:
    """How many atoms the measure sees when these detection items are all required."""
    names = [f"s{i}" for i in range(len(items))]
    return measure(**dict(zip(names, items)), condition=" and ".join(names)).min_s


# modifier -> (the constraint with it, the same constraint without it). The two are always
# different checks, so they have to be two atoms.
DISTINCT_FROM_THE_UNMODIFIED_CHECK = {
    # rewrite the pattern
    "contains":     ({"F|contains": "x"}, {"F": "x"}),
    "startswith":   ({"F|startswith": "x"}, {"F": "x"}),
    "endswith":     ({"F|endswith": "x"}, {"F": "x"}),
    # rewrite the value
    "base64":       ({"F|base64": "x"}, {"F": "x"}),
    "base64offset": ({"F|base64offset|contains": "x"}, {"F|contains": "x"}),
    "utf16":        ({"F|utf16|base64": "x"}, {"F|base64": "x"}),
    "utf16be":      ({"F|utf16be|base64": "x"}, {"F|base64": "x"}),
    "wide":         ({"F|wide|base64": "x"}, {"F|base64": "x"}),
    "windash":      ({"F|windash|contains": "-x"}, {"F|contains": "-x"}),
    "expand":       ({"F|expand": "%x%"}, {"F": "%x%"}),
    # change the comparison and leave the value as written
    "cased":        ({"F|cased": "x"}, {"F": "x"}),
    "cidr":         ({"F|cidr": "10.0.0.0/8"}, {"F": "10.0.0.0/8"}),
    "exists":       ({"F|exists": True}, {"F": True}),
    "fieldref":     ({"F|fieldref": "G"}, {"F": "G"}),
    "gt":           ({"F|gt": 5}, {"F": 5}),
    "gte":          ({"F|gte": 5}, {"F": 5}),
    "lt":           ({"F|lt": 5}, {"F": 5}),
    "lte":          ({"F|lte": 5}, {"F": 5}),
    "re":           ({"F|re": "x"}, {"F": "x"}),
    # flags of a regular expression, against the same expression without the flag
    "i":            ({"F|re|i": "x"}, {"F|re": "x"}),
    "ignorecase":   ({"F|re|ignorecase": "x"}, {"F|re": "x"}),
    "m":            ({"F|re|m": "x"}, {"F|re": "x"}),
    "multiline":    ({"F|re|multiline": "x"}, {"F|re": "x"}),
    "s":            ({"F|re|s": "x"}, {"F|re": "x"}),
    "dotall":       ({"F|re|dotall": "x"}, {"F|re": "x"}),
    # parts of a timestamp, against the bare number
    "minute":       ({"F|minute": 5}, {"F": 5}),
    "hour":         ({"F|hour": 5}, {"F": 5}),
    "day":          ({"F|day": 5}, {"F": 5}),
    "week":         ({"F|week": 5}, {"F": 5}),
    "month":        ({"F|month": 5}, {"F": 5}),
    "year":         ({"F|year": 5}, {"F": 5}),
}

# The two that act on the detection item and not on a value; each has a test of its own.
ON_THE_ITEM = {"all", "neq"}


def test_every_modifier_pysigma_knows_has_a_test():
    """A modifier added to pySigma arrives here untested, and this is what says so."""
    assert set(modifier_mapping) == set(DISTINCT_FROM_THE_UNMODIFIED_CHECK) | ON_THE_ITEM


@pytest.mark.parametrize("modifier", sorted(DISTINCT_FROM_THE_UNMODIFIED_CHECK))
def test_modifier_makes_a_different_atom(modifier):
    """The constraint with the modifier and the same one without it are two checks, so a
    rule that requires both requires two atoms."""
    with_it, without_it = DISTINCT_FROM_THE_UNMODIFIED_CHECK[modifier]
    assert atoms_of_conjunction(with_it, without_it) == 2
    # ... and it is one atom, not several: the same constraint twice is still one.
    assert atoms_of_conjunction(with_it, with_it) == 1


def test_all_links_the_values_and_leaves_each_as_it_was():
    """`|all` turns the list from any-of into all-of and does nothing to a value, so the
    atoms are the ones the list has without it."""
    assert measure(s={"F|contains|all": ["x", "y"]}, condition="s").min_s == 2
    assert measure(s={"F|contains": ["x", "y"]}, condition="s").min_s == 1
    assert atoms_of_conjunction({"F|contains|all": ["x", "y"]}, {"F|contains": "x"}) == 2
    assert atoms_of_conjunction({"F|contains|all": ["x", "y"]}, {"F|contains": "z"}) == 3


def test_neq_is_a_negation_and_binds_no_positive_atom():
    """`|neq` negates the item, so by D2 it is part of the escape set and of nothing else:
    a rule made of it alone has no positive requirement."""
    alone = measure(s={"F|neq": "x"}, condition="s")
    assert (alone.min_s, alone.cut_f, alone.escape_set) == (0, 0, 1)
    beside = measure(s={"F|neq": "x", "G": "y"}, condition="s")
    assert (beside.min_s, beside.cut_f, beside.escape_set) == (1, 1, 1)


# --- the modifiers that only change the comparison, against one another ----------------

def test_cased_survives_a_pattern_modifier_and_an_expansion():
    """The case-sensitive string was rendered under the plain string's name, so these were
    one atom each. `|cased` after `|contains`, and inside the expansion of `|windash`."""
    assert atoms_of_conjunction({"F|contains|cased": "x"}, {"F|contains": "x"}) == 2
    assert atoms_of_conjunction({"F|windash|contains|cased": "-x"},
                                {"F|windash|contains": "-x"}) == 2


def test_the_four_comparisons_are_four_atoms():
    assert atoms_of_conjunction({"F|gt": 5}, {"F|gte": 5}, {"F|lt": 5}, {"F|lte": 5}) == 4
    assert atoms_of_conjunction({"F|gt": 5}, {"F|gt": 6}) == 2


def test_exists_true_and_exists_false_are_two_atoms():
    assert atoms_of_conjunction({"F|exists": True}, {"F|exists": False}) == 2


def test_fieldref_with_a_pattern_modifier_is_a_different_atom():
    assert atoms_of_conjunction({"F|fieldref|startswith": "G"}, {"F|fieldref": "G"}) == 2
    assert atoms_of_conjunction({"F|fieldref|endswith": "G"}, {"F|fieldref|startswith": "G"}) == 2


def test_cidr_networks_are_told_apart():
    assert atoms_of_conjunction({"F|cidr": "10.0.0.0/8"}, {"F|cidr": "10.0.0.0/16"}) == 2


def test_the_six_timestamp_parts_are_six_atoms():
    """A part of a timestamp printed its number and not which part it was, so the hour 5
    and the day 5 were one atom."""
    parts = ("minute", "hour", "day", "week", "month", "year")
    assert atoms_of_conjunction(*({f"F|{p}": 5} for p in parts)) == 6


def test_regex_flags_are_told_apart_and_their_long_names_are_the_same_flag():
    assert atoms_of_conjunction({"F|re|i": "x"}, {"F|re|m": "x"}, {"F|re|s": "x"}) == 3
    for short, long in (("i", "ignorecase"), ("m", "multiline"), ("s", "dotall")):
        assert atoms_of_conjunction({f"F|re|{short}": "x"}, {f"F|re|{long}": "x"}) == 1


def test_the_three_utf16_encodings_are_three_atoms():
    assert atoms_of_conjunction({"F|utf16|base64": "x"}, {"F|utf16be|base64": "x"},
                                {"F|wide|base64": "x"}) == 3


# --- one check written two ways ---------------------------------------------------------

def test_null_is_one_atom_however_often_it_is_written():
    """A null printed the address of its object, so the same `F: null` in two selections
    was two atoms and the rendering changed from run to run."""
    assert atoms_of_conjunction({"F": None}, {"F": None}) == 1
    assert atoms_of_conjunction({"F": None}, {"G": None}) == 2


def test_a_pattern_modifier_and_its_wildcards_written_out_are_one_atom():
    assert atoms_of_conjunction({"F|contains": "x"}, {"F": "*x*"}) == 1
    assert atoms_of_conjunction({"F|startswith": "x"}, {"F": "x*"}) == 1
    assert atoms_of_conjunction({"F|endswith": "x"}, {"F": "*x"}) == 1


def test_case_variants_are_two_atoms_by_decision():
    """Sigma matches without regard to case unless `|cased` is given, so `X` and `x` are one
    check to a backend. The measure keeps them apart: it reads what the author wrote, and no
    rule of the pinned corpus has a measure that moves when they are folded
    (revision/modifier_audit.py). Pinned so that folding them is a decision and not a drift."""
    assert atoms_of_conjunction({"F": "X"}, {"F": "x"}) == 2


def test_a_number_and_its_digits_are_two_atoms_by_decision():
    """`EventID: 5` and `EventID: '5'` are one check to most backends and two atoms here,
    for the same reason and with the same finding in the corpus."""
    assert atoms_of_conjunction({"F": 5}, {"F": "5"}) == 2
