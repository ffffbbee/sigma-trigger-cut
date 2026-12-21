"""Synthetic tests for cut|F| — the minimum attribute transversal.

cut|F| is the loudest number in the study (92.8 % of rules fall to one attribute edit),
so it is pinned on synthetic cases with hand-computed answers before any corpus figure
derived from it is trusted. The four cases below are the ones that distinguish cut|F|
from min|S| and from the count of necessary fields.
"""

import textwrap
import pytest
import yaml

from minsupport import analyse_yaml_doc, minsets, cut_fields
from sigma.rule import SigmaRule


def rule(detection: str) -> dict:
    return yaml.safe_load(textwrap.dedent(f"""
    title: T
    id: 00000000-0000-0000-0000-000000000000
    status: test
    logsource:
        category: process_creation
        product: windows
    detection:
{textwrap.indent(textwrap.dedent(detection), " " * 8)}
    level: high
    """))


def cut_of(detection: str) -> int:
    r = SigmaRule.from_dict(rule(detection))
    assert not r.errors, r.errors
    parsed = r.detection.parsed_condition[0].parse()
    # FULL antichain: evasion must kill every satisfying path, not only the cheapest
    return cut_fields(minsets(parsed))


def nfields(detection: str) -> int:
    return len(analyse_yaml_doc(rule(detection), "t.yml").necessary_fields)


# ---- the four specified cases ------------------------------------------

def test_cheap_path_alone_is_not_the_cut():
    """A rule with a 1-atom path and a disjoint 2-atom path needs BOTH killed.

    Regression for a real defect: computing the transversal over only the
    minimum-cardinality sets returned 1 here, understating the cut and overstating
    fragility across the corpus.
    """
    d = """
    cheap:
        FieldA: '1'
    pricey:
        FieldB: '2'
        FieldC: '3'
    condition: cheap or pricey
    """
    assert cut_of(d) == 2


def test_conjunction_of_two_blocks_cuts_at_one():
    """sel1 and sel2 has two necessary fields, yet breaking EITHER defeats it."""
    d = """
    sel1:
        FieldA: '1'
    sel2:
        FieldB: '2'
    condition: sel1 and sel2
    """
    assert nfields(d) == 2      # both fields necessary
    assert cut_of(d) == 1       # but one edit suffices to evade


def test_disjunction_of_two_blocks_cuts_at_two():
    """sel1 or sel2: both independent paths must be broken."""
    d = """
    sel1:
        FieldA: '1'
    sel2:
        FieldB: '2'
    condition: sel1 or sel2
    """
    assert nfields(d) == 0      # no field is in every minimal set
    assert cut_of(d) == 2


def test_one_of_three_disjoint_blocks_cuts_at_three():
    d = """
    sel_a:
        FieldA: '1'
    sel_b:
        FieldB: '2'
    sel_c:
        FieldC: '3'
    condition: 1 of sel_*
    """
    assert cut_of(d) == 3


def test_single_field_rule_cuts_at_one():
    d = """
    selection:
        FieldA: '1'
    condition: selection
    """
    assert nfields(d) == 1
    assert cut_of(d) == 1


# ---- cases that separate cut|F| from min|S| ----------------------------

def test_high_min_s_still_cuts_at_one():
    """Six constraints to fire, still one attribute to evade."""
    d = """
    selection:
        A: '1'
        B: '2'
        C: '3'
        D: '4'
        E: '5'
        F: '6'
    condition: selection
    """
    r = analyse_yaml_doc(rule(d), "t.yml")
    assert r.min_s == 6
    assert cut_of(d) == 1


def test_min_s_one_can_still_cut_at_two():
    """One constraint to fire, two attributes to evade — the inverse case."""
    d = """
    sel1:
        FieldA: '1'
    sel2:
        FieldB: '2'
    condition: 1 of sel*
    """
    r = analyse_yaml_doc(rule(d), "t.yml")
    assert r.min_s == 1
    assert cut_of(d) == 2


def test_disjunction_on_the_same_field_cuts_at_one():
    """Two paths but one attribute: falsifying Image kills both."""
    d = """
    sel1:
        Image: 'a'
    sel2:
        Image: 'b'
    condition: sel1 or sel2
    """
    assert cut_of(d) == 1


def test_two_atoms_one_field_conjunction_cuts_at_one():
    """The Operation case from the corpus: min|S| = 2, cut|F| = 1."""
    d = """
    selection_domain:
        Operation|contains: 'domain'
    selection_operation:
        Operation|contains:
            - 'add'
            - 'new'
    condition: all of selection_*
    """
    r = analyse_yaml_doc(rule(d), "t.yml")
    assert r.min_s == 2
    assert cut_of(d) == 1


def test_filters_do_not_affect_the_cut():
    """Negated blocks contribute no positive atoms, so they cannot be cut."""
    d = """
    selection:
        FieldA: '1'
    filter:
        FieldZ: 'x'
    condition: selection and not filter
    """
    assert cut_of(d) == 1


def test_keywords_have_no_field_to_cut():
    d = """
    keywords:
        - 'abc'
    condition: keywords
    """
    assert cut_of(d) == 0


# ---- the equivalence of §3.6 -------------------------------------------

def test_necessary_field_exists_iff_cut_is_one():
    """cut|F| = 1 <=> the rule has a necessary field. Both directions, no exceptions.

    The equivalence only holds when necessity is quantified over the SAME collection the
    transversal ranges over: the full subset-minimal antichain. An earlier version defined
    necessity over the minimum-CARDINALITY sets alone, which broke the reverse direction on
    28 corpus rules -- a field can lie in every cheapest set while a costlier satisfying
    path survives its falsification. This test pins the pairing on exactly that shape.
    """
    cases = [
        # (detection, expected cut, expected necessary-field count)
        ("selection:\n    FieldA: '1'\ncondition: selection", 1, 1),
        ("s1:\n    FieldA: '1'\ns2:\n    FieldB: '2'\ncondition: s1 and s2", 1, 2),
        ("s1:\n    FieldA: '1'\ns2:\n    FieldB: '2'\ncondition: s1 or s2", 2, 0),
        ("s1:\n    Image: 'a'\ns2:\n    Image: 'b'\ncondition: s1 or s2", 1, 1),
        # the 28-rule shape: cheapest path on FieldA, costlier disjoint path survives it
        ("cheap:\n    FieldA: '1'\npricey:\n    FieldB: '2'\n    FieldC: '3'\n"
         "condition: cheap or pricey", 2, 0),
    ]
    for d, want_cut, want_nec in cases:
        assert cut_of(d) == want_cut, d
        assert nfields(d) == want_nec, d
        assert (nfields(d) > 0) == (cut_of(d) == 1), d


def test_necessity_is_not_computed_over_minimum_cardinality_sets():
    """Directly pins the direction that the earlier definition got wrong.

    `cheap or pricey` has M* = {{FieldA:1}} — FieldA is in every minimum-cardinality set —
    but M also holds {FieldB:2, FieldC:3}, which survives falsifying FieldA. FieldA is
    therefore NOT necessary, and cut|F| is 2, not 1.
    """
    d = """
    cheap:
        FieldA: '1'
    pricey:
        FieldB: '2'
        FieldC: '3'
    condition: cheap or pricey
    """
    r = analyse_yaml_doc(rule(d), "t.yml")
    assert r.min_s == 1
    assert r.n_minsets == 1          # one set of minimum cardinality
    assert r.n_antichain == 2        # two subset-minimal sets in all
    assert r.necessary_fields == []  # NOT ['FieldA']
    assert r.cut_f == 2


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
