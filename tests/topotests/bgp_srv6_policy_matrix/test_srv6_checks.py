# SPDX-License-Identifier: ISC

from copy import deepcopy

import pytest

from srv6_checks import (
    COLOR_ONLY,
    IS_BACKUP,
    IS_HIDDEN,
    graph_member_ids,
    nexthops_error,
)


def _branch(ip="2001:db8::1", color=100, color_only=False):
    return {
        "ip": ip,
        "color": color,
        "colorOnly": color_only,
        "primary": ["primary"],
        "backup": ["backup"],
    }


def _parent(branch):
    return {
        "ip": branch["ip"],
        "srteColor": branch["color"],
        "active": True,
        "recursive": True,
        "flags": COLOR_ONLY if branch["colorOnly"] else 0,
    }


def _resolver(branch, name="primary", flags=0):
    return {
        "ip": branch["ip"],
        "srteColor": branch["color"],
        "resolver": True,
        "active": True,
        "flags": flags,
        "segment-list": name,
    }


def _resolved(branch):
    return {
        "nexthops": [_parent(branch)]
        + [_resolver(branch, name) for name in branch["primary"]]
        + [_resolver(branch, name, IS_BACKUP) for name in branch["backup"]]
        + [_resolver(branch, name, IS_HIDDEN) for name in branch.get("hidden", [])]
    }


@pytest.mark.parametrize("members", [1, 2])
def test_valid_resolved_branches(members):
    expected = [_branch(), _branch("2001:db8::2", 200, True)][:members]
    expected[0]["primary"].append("second-primary")
    output = {"nexthops": [nh for b in expected for nh in _resolved(b)["nexthops"]]}
    output["nexthops"].reverse()
    original = deepcopy((output, expected))
    assert nexthops_error(output, expected, True) is None
    assert (output, expected) == original


def test_valid_explicit_hidden():
    branch = _branch()
    branch["hidden"] = ["hidden-segment"]
    for resolved in (False, True):
        assert nexthops_error(_resolved(branch), [branch], resolved) is None


def test_unresolved_allows_absent_or_partial_resolvers():
    branch = _branch()
    parent = _parent(branch)
    parent.pop("recursive")
    output = {"nexthops": [parent]}
    assert nexthops_error(output, [branch], False) is None
    output["nexthops"].append(_resolver(branch))
    assert nexthops_error(output, [branch], False) is None


@pytest.mark.parametrize("flags", [0, IS_HIDDEN], ids=["visible", "hidden"])
@pytest.mark.parametrize("resolved", [False, True])
def test_orphan_resolver_is_rejected(flags, resolved):
    branch = _branch()
    orphan = _resolver(_branch("2001:db8::dead"), "stale", flags)
    output = _resolved(branch)
    output["nexthops"].append(orphan)
    assert "orphan resolver" in nexthops_error(output, [branch], resolved)
    assert "orphan resolver" in nexthops_error({"nexthops": [orphan]}, [], resolved)


@pytest.mark.parametrize("resolved", [False, True])
def test_resolver_with_wrong_color_is_rejected(resolved):
    branch = _branch()
    output = _resolved(branch)
    output["nexthops"][1]["srteColor"] = 200
    assert "orphan resolver" in nexthops_error(output, [branch], resolved)


def test_resolver_must_match_the_correct_existing_color():
    first, second = _branch(), _branch(color=200)
    second["primary"] = ["other-primary"]
    output = {"nexthops": _resolved(first)["nexthops"] + _resolved(second)["nexthops"]}
    assert nexthops_error(output, [first, second], True) is None
    output["nexthops"][1]["srteColor"] = second["color"]
    assert nexthops_error(output, [first, second], True) is not None


@pytest.mark.parametrize(
    "name,flags",
    [
        ("stale", 0),
        ("stale", IS_HIDDEN),
        ("primary", IS_HIDDEN),
        ("hidden-segment", IS_HIDDEN),
    ],
    ids=["extra-visible", "stale-hidden", "disguised-primary", "unlisted-hidden"],
)
@pytest.mark.parametrize("resolved", [False, True])
def test_unexpected_resolver_is_rejected(name, flags, resolved):
    branch = _branch()
    output = _resolved(branch)
    output["nexthops"].append(_resolver(branch, name, flags))
    assert nexthops_error(output, [branch], resolved) is not None


@pytest.mark.parametrize("name", ["primary", "backup", "hidden-segment"])
@pytest.mark.parametrize("duplicate", [False, True], ids=["missing", "duplicate"])
def test_exact_resolver_multiplicity(name, duplicate):
    branch = _branch()
    branch["hidden"] = ["hidden-segment"]
    output = _resolved(branch)
    resolver = next(nh for nh in output["nexthops"] if nh.get("segment-list") == name)
    if duplicate:
        output["nexthops"].append(deepcopy(resolver))
    else:
        output["nexthops"].remove(resolver)
    assert nexthops_error(output, [branch], True) is not None
    if duplicate:
        assert nexthops_error(output, [branch], False) is not None


@pytest.mark.parametrize(
    "field,value",
    [
        ("active", False),
        ("active", None),
        ("flags", None),
        ("flags", "invalid"),
        ("segment-list", None),
    ],
    ids=["inactive", "missing-active", "missing-flags", "invalid-flags", "missing-name"],
)
def test_invalid_resolver_structure(field, value):
    branch = _branch()
    branch["hidden"] = ["hidden-segment"]
    for name in ("primary", "hidden-segment"):
        output = _resolved(branch)
        resolver = next(nh for nh in output["nexthops"] if nh.get("segment-list") == name)
        if value is None:
            resolver.pop(field)
        else:
            resolver[field] = value
        for resolved in (False, True):
            assert "invalid resolver" in nexthops_error(output, [branch], resolved)


@pytest.mark.parametrize(
    "name,flags",
    [
        ("primary", IS_BACKUP),
        ("primary", IS_HIDDEN),
        ("backup", 0),
        ("backup", IS_HIDDEN),
        ("hidden-segment", 0),
        ("hidden-segment", IS_BACKUP | IS_HIDDEN),
    ],
)
def test_incorrect_resolver_role_flags(name, flags):
    branch = _branch()
    branch["hidden"] = ["hidden-segment"]
    output = _resolved(branch)
    resolver = next(nh for nh in output["nexthops"] if nh.get("segment-list") == name)
    resolver["flags"] = flags
    assert nexthops_error(output, [branch], True) is not None


@pytest.mark.parametrize("duplicate", [False, True], ids=["missing", "duplicate"])
def test_parent_multiplicity(duplicate):
    branch = _branch()
    output = _resolved(branch)
    if duplicate:
        output["nexthops"].append(_parent(branch))
    else:
        output["nexthops"].pop(0)
    for resolved in (False, True):
        assert "parent keys" in nexthops_error(output, [branch], resolved)


@pytest.mark.parametrize(
    "field,value", [("active", False), ("flags", None), ("flags", "invalid"), ("flags", COLOR_ONLY)]
)
def test_invalid_parent(field, value):
    branch = _branch()
    output = _resolved(branch)
    if value is None:
        output["nexthops"][0].pop(field)
    else:
        output["nexthops"][0][field] = value
    for resolved in (False, True):
        assert nexthops_error(output, [branch], resolved) is not None


def test_resolved_parent_must_be_recursive():
    branch = _branch()
    output = _resolved(branch)
    output["nexthops"][0].pop("recursive")
    assert nexthops_error(output, [branch], True) is not None


def _multi_graph(offset=0):
    first, second = _branch(), _branch(color=200)
    service, pic = 91 + offset, 17 + offset
    service_a, service_b = 44 + offset, 5 + offset
    pic_a, pic_b, tunnel = 210 + offset, 73 + offset, 900 + offset
    nodes = {
        tunnel: {"nexthops": [_parent(first)]},
        pic_b: _resolved(second),
        service_a: {
            "nexthops": [_parent(first)],
            "picNheId": pic_a,
            "srv6Depends": [tunnel],
        },
        service: {
            "nexthops": [_parent(second), _parent(first)],
            "picNheId": pic,
            "srv6Depends": [service_b, service_a],
        },
        service_b: {"nexthops": [_parent(second)], "picNheId": pic_b},
        pic_a: _resolved(first),
        pic: {
            "nexthops": _resolved(first)["nexthops"] + _resolved(second)["nexthops"],
            "srv6Depends": [pic_a, pic_b],
        },
    }
    expected = {
        (first["ip"], first["color"]): (service_a, pic_a),
        (second["ip"], second["color"]): (service_b, pic_b),
    }
    return (service, pic, nodes), expected


def test_graph_single_member_uses_roots():
    branch = _branch()
    graph = (81, 23, {
        81: {"nexthops": [_parent(branch)], "picNheId": 23, "srv6Depends": [9]},
        23: _resolved(branch),
        9: {"nexthops": [_parent(branch)]},
    })
    original = deepcopy(graph)
    assert graph_member_ids(graph) == {(branch["ip"], branch["color"]): (81, 23)}
    assert graph == original


@pytest.mark.parametrize("offset", [0, 1000])
def test_graph_multiple_members_use_direct_dependencies(offset):
    graph, expected = _multi_graph(offset)
    original = deepcopy(graph)
    assert graph_member_ids(graph) == expected
    assert graph == original


@pytest.mark.parametrize("side", [0, 1], ids=["service", "pic"])
@pytest.mark.parametrize("problem", ["missing", "duplicate", "non-singleton"])
def test_graph_invalid_dependencies(side, problem):
    graph, _ = _multi_graph()
    root = graph[2][graph[side]]
    if problem == "missing":
        root["srv6Depends"].pop()
    elif problem == "duplicate":
        root["srv6Depends"].append(root["srv6Depends"][0])
    else:
        child = graph[2][root["srv6Depends"][0]]
        child["nexthops"].append(_parent(_branch(color=300)))
    with pytest.raises(AssertionError):
        graph_member_ids(graph)


@pytest.mark.parametrize("side", [0, 1], ids=["service", "pic"])
def test_graph_duplicate_root_parents(side):
    graph, _ = _multi_graph()
    parents = graph[2][graph[side]]["nexthops"]
    parents.append(deepcopy(parents[0]))
    with pytest.raises(AssertionError, match="duplicate parent keys"):
        graph_member_ids(graph)


def test_graph_root_and_dependency_keys_must_match():
    graph, _ = _multi_graph()
    child_id = graph[2][graph[0]]["srv6Depends"][0]
    graph[2][child_id]["nexthops"][0]["srteColor"] = 300
    with pytest.raises(AssertionError, match="member keys"):
        graph_member_ids(graph)


def test_graph_service_and_pic_keys_must_match():
    graph = (81, 23, {
        81: {"nexthops": [_parent(_branch())], "picNheId": 23},
        23: _resolved(_branch(color=200)),
    })
    with pytest.raises(AssertionError, match="service/PIC member keys mismatch"):
        graph_member_ids(graph)


def test_graph_missing_dependency_node():
    graph, _ = _multi_graph()
    child_id = graph[2][graph[1]]["srv6Depends"][0]
    del graph[2][child_id]
    with pytest.raises(AssertionError, match="missing graph node"):
        graph_member_ids(graph)
