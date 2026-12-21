"""Unit tests for the min|S| layer — one test per Sigma condition operator (D4)."""

import textwrap

import pytest

from minsupport import analyse_yaml_doc
import yaml


def rule(detection: str, logsource: str = "category: process_creation\n    product: windows") -> dict:
    src = textwrap.dedent(f"""
    title: T
    id: 00000000-0000-0000-0000-000000000000
    status: test
    logsource:
        {logsource}
    detection:
{textwrap.indent(textwrap.dedent(detection), " " * 8)}
    level: high
    """)
    return yaml.safe_load(src)


def an(detection: str):
    r = analyse_yaml_doc(rule(detection), "test.yml")
    assert r is not None
    assert r.error is None, r.error
    return r


# --- atoms and conjunction width (D1) ------------------------------------

def test_single_selection_two_fields_is_two():
    r = an("""
    selection:
        Image|endswith: '\\\\powershell.exe'
        CommandLine|contains: '-enc'
    condition: selection
    """)
    assert r.min_s == 2
    assert r.shape == "S"
    assert r.n_identifiers == 1


def test_single_selection_one_field_is_one():
    r = an("""
    selection:
        Image|endswith: '\\\\mimikatz.exe'
    condition: selection
    """)
    assert r.min_s == 1


def test_field_value_list_is_or_so_min_is_one():
    r = an("""
    selection:
        Image|endswith:
            - '\\\\a.exe'
            - '\\\\b.exe'
            - '\\\\c.exe'
    condition: selection
    """)
    assert r.min_s == 1


def test_matching_modifiers_are_distinct_atoms():
    """Atom identity is (field, canonical value), not (field, modifiers, value). That is only
    sound because pySigma renders a matching modifier into the value itself: `startswith`
    appends a wildcard, `endswith` prepends one. Were they to render alike, two different
    constraints on one attribute would collapse into one and min|S| would be understated."""
    r = an("""
    a:
        Image|startswith: 'foo'
    b:
        Image|endswith: 'foo'
    condition: a and b
    """)
    assert r.min_s == 2


def test_contains_and_endswith_are_distinct_atoms():
    r = an("""
    a:
        Image|contains: 'foo'
    b:
        Image|endswith: 'foo'
    condition: a and b
    """)
    assert r.min_s == 2


def test_regex_and_plain_value_are_distinct_atoms():
    """A regex renders as a different type, so it cannot collide with a plain string of the
    same text even though the two look identical in the YAML."""
    r = an("""
    a:
        Image: 'foo'
    b:
        Image|re: 'foo'
    condition: a and b
    """)
    assert r.min_s == 2


def test_all_modifier_makes_the_value_list_a_conjunction():
    """`|all` is not `all of`. It requires every value on one field simultaneously, so the
    three atoms stay three; reading it as an ordinary value list would report one."""
    r = an("""
    selection:
        CommandLine|contains|all:
            - 'aaa'
            - 'bbb'
            - 'ccc'
    condition: selection
    """)
    assert r.min_s == 3


def test_all_modifier_with_a_different_base_modifier():
    r = an("""
    selection:
        Image|endswith|all:
            - 'aaa'
            - 'bbb'
    condition: selection
    """)
    assert r.min_s == 2


def test_all_modifier_atoms_share_a_field_so_one_edit_defeats_them():
    """The conjunction is on a single attribute, so it raises min|S| without raising the
    evasion cost -- the same-field inflation of §2.5, in modifier form."""
    r = an("""
    selection:
        CommandLine|contains|all:
            - 'aaa'
            - 'bbb'
            - 'ccc'
    condition: selection
    """)
    assert r.min_s == 3
    assert r.cut_f == 1
    assert r.necessary_fields == ["CommandLine"]


def test_regex_modifier_is_one_opaque_atom():
    """A regex is not decomposed: its internal structure is not comparable, so it counts as
    a single constraint rather than as the alternatives it may match."""
    r = an("""
    selection:
        CommandLine|re: 'foo.*bar'
    condition: selection
    """)
    assert r.min_s == 1


def test_expanding_modifiers_stay_one_constraint():
    """`|windash` and `|base64offset` expand one value into alternatives on the same field.
    They are a disjunction, so they must not raise min|S| the way `|all` does."""
    for detection in ("""
    selection:
        CommandLine|windash|contains: '-foo'
    condition: selection
    """, """
    selection:
        CommandLine|base64offset|contains: 'foo'
    condition: selection
    """):
        r = an(detection)
        assert r.min_s == 1
        assert r.cut_f == 1


def test_list_of_maps_is_or_of_ands():
    r = an("""
    selection:
        - Image: 'a'
          CommandLine: 'b'
        - User: 'c'
    condition: selection
    """)
    assert r.min_s == 1  # the {User: c} branch is cheaper


def test_shared_atom_across_and_counted_once():
    r = an("""
    sel1:
        Image: 'a'
        CommandLine: 'x'
    sel2:
        Image: 'a'
        User: 'y'
    condition: sel1 and sel2
    """)
    assert r.min_s == 3  # Image=a counted once, plus CommandLine and User
    assert r.shape == "S1..Sn"


# --- negation (D2) --------------------------------------------------------

def test_not_contributes_zero_and_is_measured_separately():
    r = an("""
    selection:
        Image|endswith: '\\\\powershell.exe'
        CommandLine|contains: '-enc'
    filter:
        User: 'SYSTEM'
    condition: selection and not filter
    """)
    assert r.min_s == 2           # width of selection only
    assert r.escape_set == 1      # the filter atom
    assert r.shape == "S and not F"
    assert r.n_identifiers == 2


def test_multiple_filters_widen_escape_set_only():
    r = an("""
    selection:
        Image: 'a'
    filter_1:
        User: 'SYSTEM'
    filter_2:
        ParentImage: 'b'
    condition: selection and not 1 of filter_*
    """)
    assert r.min_s == 1
    assert r.escape_set == 2


def test_nested_double_negation_is_positive():
    r = an("""
    sel:
        Image: 'a'
    f:
        User: 'u'
    condition: sel and not (not f)
    """)
    # f sits under two NOTs, so its atom is positive again
    assert r.escape_set == 0


# --- quantifiers (D4) -----------------------------------------------------

def test_one_of_wildcard_is_or():
    r = an("""
    selection_a:
        Image: 'a'
        CommandLine: 'x'
    selection_b:
        User: 'u'
    condition: 1 of selection_*
    """)
    assert r.min_s == 1
    assert r.shape == "1 of S*"
    assert r.n_identifiers == 2


def test_all_of_wildcard_is_and():
    r = an("""
    selection_a:
        Image: 'a'
    selection_b:
        User: 'u'
    condition: all of selection_*
    """)
    assert r.min_s == 2
    assert r.shape == "all of S*"


def test_all_of_them():
    r = an("""
    sel1:
        Image: 'a'
    sel2:
        User: 'u'
    condition: all of them
    """)
    assert r.min_s == 2
    assert r.n_identifiers == 2


def test_one_of_them():
    r = an("""
    sel1:
        Image: 'a'
        CommandLine: 'c'
    sel2:
        User: 'u'
    condition: 1 of them
    """)
    assert r.min_s == 1


def test_n_of_wildcard_is_unsupported_by_pysigma_and_reported():
    """`N of X` for N >= 2 is not parsed by pysigma 1.5.0.

    This is a tool limitation, not a silent failure: the rule lands in the error
    bucket with its reason recorded. It is inconsequential for this corpus --
    SigmaHQ at commit da9bb07 contains zero such conditions across all 3 757
    included documents, so no rule is excluded on this ground: no results.csv row
    carries a SigmaConditionError, which is the error this test shows such a rule
    would produce. The behaviour is pinned here
    so that a future corpus containing one cannot pass unnoticed.
    """
    r = analyse_yaml_doc(rule("""
    sel_a:
        Image: 'a'
    sel_b:
        User: 'u'
    sel_c:
        ParentImage: 'p'
    condition: 2 of sel_*
    """), "test.yml")
    assert r is not None
    assert r.error is not None
    assert "SigmaConditionError" in r.error
    assert r.shape == "N of S*"  # shape classification is independent of the parser


# --- keywords -------------------------------------------------------------

def test_keywords_are_atoms_without_field():
    r = an("""
    keywords:
        - 'suspicious string'
    condition: keywords
    """)
    assert r.min_s == 1
    assert r.min_fields == []


# --- exactness: the greedy counter-example --------------------------------

def test_greedy_argmin_would_be_wrong_here():
    """(A or B) and (A or C) has min|S| = 1 ({A}), not 2.

    A naive `OR -> argmin by size` recursion can return {B, C}. This test is the
    reason D3 uses exact bottom-up antichains rather than the linear sketch.
    """
    r = an("""
    sel1:
        FieldA: '1'
    sel2:
        FieldB: '2'
    sel3:
        FieldC: '3'
    condition: (sel1 or sel2) and (sel1 or sel3)
    """)
    assert r.min_s == 1
    assert r.min_fields == ["FieldA"]


def test_or_of_unequal_widths_takes_the_narrow_branch():
    r = an("""
    wide:
        A: '1'
        B: '2'
        C: '3'
    narrow:
        D: '4'
    condition: wide or narrow
    """)
    assert r.min_s == 1


# --- modifiers (metric 5) -------------------------------------------------

def test_modifiers_recorded_for_carrying_atoms():
    r = an("""
    selection:
        Image|endswith: '\\\\x.exe'
    condition: selection
    """)
    assert "endswith" in r.modifiers


def test_modifiers_survive_list_valued_fields():
    """Regression: a list of values inserts a ConditionOR between the atom and the
    SigmaDetectionItem. Reading only the direct parent loses the modifier."""
    r = an("""
    selection:
        Image|endswith:
            - '\\\\a.exe'
            - '\\\\b.exe'
    condition: selection
    """)
    assert r.min_s == 1
    assert "endswith" in r.modifiers


def test_modifiers_survive_nested_or_and_and():
    r = an("""
    sel:
        CommandLine|contains:
            - 'foo'
            - 'bar'
        Image|endswith: '\\\\x.exe'
    condition: sel
    """)
    assert r.min_s == 2
    assert set(r.modifiers) == {"contains", "endswith"}


# --- correlation rules ----------------------------------------------------

def test_correlation_rule_is_flagged_and_not_scored():
    doc = yaml.safe_load(textwrap.dedent("""
    title: C
    correlation:
        type: event_count
        rules:
            - some_rule
        group-by:
            - User
        timespan: 5m
        condition:
            gte: 10
    """))
    r = analyse_yaml_doc(doc, "corr.yml")
    assert r is not None
    assert r.is_correlation
    assert r.shape == "correlation"
    assert r.min_s is None


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))


def test_minimal_set_selection_is_deterministic():
    """Ties between equally-minimal sets must not be broken by string hashing.

    Without a canonical order, `min()` picks a different carrying set per process
    (PYTHONHASHSEED), so |S| stays stable but the reported FIELDS drift between
    runs and the field-concentration metric stops being reproducible.
    """
    src = """
    a:
        FieldA: 1
    b:
        FieldB: 2
    c:
        FieldC: 3
    condition: a or b or c
    """
    seen = {tuple(an(src).min_fields) for _ in range(20)}
    assert seen == {("FieldA",)}, seen


# --- D3a: necessary vs possible carrying fields ---------------------------

def test_same_field_two_values_is_necessary_not_ambiguous():
    """Image:a OR Image:b -> two minimal sets, empty ATOM intersection, but the
    detection unconditionally hinges on Image. Field level captures this."""
    r = an("""
    sel:
        Image:
            - 'a'
            - 'b'
    condition: sel
    """)
    assert r.min_s == 1
    assert r.n_minsets == 2
    assert r.necessary_fields == ["Image"]
    assert r.possible_fields == ["Image"]


def test_disjoint_fields_give_no_necessary_field():
    """Two minimal sets carried by different fields: no single chokepoint."""
    r = an("""
    a:
        FieldA: '1'
    b:
        FieldB: '2'
    condition: a or b
    """)
    assert r.min_s == 1
    assert r.n_minsets == 2
    assert r.necessary_fields == []
    assert r.possible_fields == ["FieldA", "FieldB"]


def test_unique_minimal_set_makes_necessary_equal_possible():
    r = an("""
    sel:
        Image: 'a'
        CommandLine: 'c'
    condition: sel
    """)
    assert r.n_minsets == 1
    assert r.necessary_fields == ["CommandLine", "Image"]
    assert r.necessary_fields == r.possible_fields


def test_carriage_is_independent_of_tiebreak_order():
    """necessary/possible must not depend on which representative min() picked."""
    src = """
    a:
        FieldA: '1'
    b:
        FieldB: '2'
    c:
        FieldC: '3'
    condition: a or b or c
    """
    res = [an(src) for _ in range(15)]
    assert {tuple(x.necessary_fields) for x in res} == {()}
    assert {tuple(x.possible_fields) for x in res} == {("FieldA", "FieldB", "FieldC")}


def test_costlier_satisfying_paths_do_count_toward_carriage():
    """Carriage is quantified over the full subset-minimal antichain, not over the
    minimum-cardinality sets alone.

    This test previously asserted the opposite — that a wider alternative path must not
    dilute the necessary-field intersection — and that is what made necessity and cut|F|
    disagree on 28 corpus rules. `FieldA` is the only cheapest path, but the rule still
    fires through {FieldB, FieldC} after `FieldA` is falsified, so `FieldA` is not an
    attribute the rule cannot fire without. Calling it necessary would claim a chokepoint
    that does not exist.
    """
    r = an("""
    narrow:
        FieldA: '1'
    wide:
        FieldB: '2'
        FieldC: '3'
    condition: narrow or wide
    """)
    assert r.min_s == 1
    assert r.n_minsets == 1     # one set of minimum cardinality
    assert r.n_antichain == 2   # two subset-minimal sets
    assert r.necessary_fields == []
    assert r.possible_fields == ["FieldA", "FieldB", "FieldC"]
    assert r.cut_f == 2         # and the cut agrees: two attributes to evade


def test_collective_forms_expand_to_the_plain_and_or_trees():
    """`all of them` / `1 of them` / the wildcard forms are not separate structures.

    The size of the metamorphic operator set (§2.7) rests on the argument that the
    quantified and collective forms (Supplementary S4) cannot supply a further operator,
    because pySigma expands them into exactly the trees `and` and `or` produce,
    which O1–O4 already perturb. That argument is load-bearing, so it is pinned
    here rather than asserted: same parse node, same antichain, for each pair.
    """
    from sigma.rule import SigmaRule
    from minsupport import minsets

    def tree(condition: str):
        doc = rule(f"""
        sel_a:
            Image: 'a'
        sel_b:
            User: 'u'
        condition: {condition}
        """)
        parsed = SigmaRule.from_dict(doc).detection.parsed_condition[0].parse()
        return type(parsed).__name__, sorted(sorted(a for a, _ in s) for s in minsets(parsed))

    assert tree("all of them") == tree("sel_a and sel_b")
    assert tree("all of sel_*") == tree("sel_a and sel_b")
    assert tree("1 of them") == tree("sel_a or sel_b")
    assert tree("1 of sel_*") == tree("sel_a or sel_b")


def test_modifiers_are_over_the_antichain_not_one_minimal_set():
    """`modifiers` must not be taken over a single canonical minimal set.

    D3a forbids aggregating anything over `best`: most rules have several equally
    minimal sets, so a figure taken over one representative is a choice rather
    than a measurement. Here the two branches of the disjunction carry different
    modifiers and each is a minimal set on its own, so a count over one of them
    sees one modifier and a count over the antichain sees both.
    """
    r = an("""
    sel:
        - CommandLine|contains: 'a'
        - Image|endswith: '\\b.exe'
    condition: sel
    """)
    assert r.min_s == 1
    assert r.n_antichain == 2
    assert set(r.modifiers) == {"contains", "endswith"}


def test_modifiers_all_counts_negated_atoms_too():
    """The construct census (Supplementary S2) asks which constructs the corpus uses, filters included.

    A filter written with `|contains` uses the construct as much as a selection
    does, but contributes no atom to any satisfying set, so it is invisible to
    `modifiers` and must be visible to `modifiers_all`.
    """
    r = an("""
    selection:
        Image|endswith: '\\x.exe'
    filter:
        CommandLine|contains: 'benign'
    condition: selection and not filter
    """)
    assert set(r.modifiers) == {"endswith"}
    assert set(r.modifiers_all) == {"endswith", "contains"}
