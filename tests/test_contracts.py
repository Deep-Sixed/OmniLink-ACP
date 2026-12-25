"""AC-M1 work package M1-A: the v1 contract schemas and their fixtures."""
from __future__ import annotations

import json
import re
from pathlib import Path

import jsonschema
import pytest

from omnilink import contracts

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "contracts" / "v1"
SPEC = ROOT / "docs" / "agent-collaboration-contracts.md"


def _cases(kind):
    for name in contracts.NAMES:
        data = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
        for case in data[kind]:
            yield pytest.param(name, case, id=f"{name}: {case['name']}")


def _walk(node, path="#"):
    if isinstance(node, dict):
        yield path, node
        for key, value in node.items():
            yield from _walk(value, f"{path}/{key}")
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from _walk(value, f"{path}/{i}")


@pytest.mark.parametrize("name", contracts.NAMES)
def test_schema_is_valid_2020_12_with_a_versioned_id(name):
    document = contracts.schema(name)
    jsonschema.Draft202012Validator.check_schema(document)
    assert document["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert document["$id"] == f"urn:omnilink:contracts:v1:{name}"
    assert document["properties"]["schema_version"] == {"$ref": "#/$defs/schema_version"}
    assert document["$defs"]["schema_version"]["const"] == contracts.SCHEMA_VERSION


@pytest.mark.parametrize("name", contracts.NAMES)
def test_every_object_is_closed(name):
    # A field outside the contract is refused everywhere, so nothing (an authority
    # claim, a payload in an audit record) can ride along unvalidated. The envelope's
    # payload and the error's details are the only open objects; details is bounded
    # by its own rules, and each payload kind gets its own schema later.
    allowed = {"#/properties/payload", "#/properties/details"}
    open_objects = []
    for path, node in _walk(contracts.schema(name)):
        # Conditional branches (if/then/oneOf) only constrain fields of an object
        # declared elsewhere; every declared object must be closed.
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            open_objects.append(path)
    assert set(open_objects) <= allowed


@pytest.mark.parametrize(("name", "case"), list(_cases("valid")))
def test_valid_fixture_conforms(name, case):
    assert contracts.problems(name, case["instance"]) == []
    contracts.validate(name, case["instance"])


@pytest.mark.parametrize(("name", "case"), list(_cases("invalid")))
def test_invalid_fixture_is_refused(name, case):
    assert case.get("reason"), "every invalid fixture says why it is invalid"
    assert case.get("validator"), "every invalid fixture names the expected validator keyword"
    with pytest.raises(contracts.ContractError) as raised:
        contracts.validate(name, case["instance"])
    # It must fail at the stated path AND for the stated validator keyword,
    # not accidentally for an unrelated constraint.
    errors = list(contracts._validator(name).iter_errors(case["instance"]))
    matched = [
        e for e in errors
        if (("/".join(str(p) for p in e.path) or "(document)") == case["at"])
        and e.validator == case["validator"]
    ]
    assert matched, (
        f"expected ({case['at']!r}, {case['validator']!r}), got "
        f"{[(('/'.join(str(p) for p in e.path) or '(document)'), e.validator, e.message) for e in errors]}"
    )
    assert any(p.startswith(f"{case['at']}: ") for p in raised.value.problems), \
        raised.value.problems


def test_each_contract_has_fixtures_both_ways():
    for name in contracts.NAMES:
        data = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
        assert len(data["valid"]) >= 3 and len(data["invalid"]) >= 5, name


def test_unknown_contract_is_refused():
    with pytest.raises(KeyError):
        contracts.validate("grant", {})


def test_newer_version_is_refused_not_interpreted():
    # Fail closed (SR-6): a reader never guesses what a newer version means.
    document = json.loads((FIXTURES / "error.json").read_text(encoding="utf-8"))["valid"][0]
    for version in ("1.1", "2.0", "1", 1.0):
        assert contracts.problems("error", {**document["instance"], "schema_version": version})


def test_error_taxonomy_matches_the_specification():
    # The table in the specification and the schema must name the same codes with
    # the same category and retry rule.
    table = {}
    row = re.compile(r"^\| `([a-z_]+)` \| `([a-z_]+)` \| `([a-z_]+)` \|", re.MULTILINE)
    for code, category, retry in row.findall(SPEC.read_text(encoding="utf-8")):
        table[code] = (category, retry)
    assert table == contracts.error_taxonomy()


def test_taxonomy_rules_that_matter_most():
    taxonomy = contracts.error_taxonomy()
    # An uncertain mutation is reconciled, never retried automatically.
    assert taxonomy["outcome_uncertain"] == ("outcome", "after_reconciliation")
    # Losing availability and losing authority are different failures.
    authority = {c for c, (k, _) in taxonomy.items() if k == "authority"}
    availability = {c for c, (k, _) in taxonomy.items() if k == "availability"}
    assert {"denied", "authority_compromised", "replay_detected"} <= authority
    assert {"unavailable", "audit_unavailable", "invocation_failed", "adapter_timeout"} <= availability
    # No authority failure is ever retried as is.
    assert all(taxonomy[c][1] == "never" for c in authority)
    # Cross-project fence, session, and isolation failure semantics.
    assert taxonomy["stale_fence"] == ("concurrency", "after_change")
    assert taxonomy["session_lost"] == ("concurrency", "after_change")
    assert taxonomy["instruction_leak"] == ("eligibility", "never")


def test_error_detail_integer_bounds_match_audit_log():
    from omnilink.core import audit

    base = json.loads((FIXTURES / "error.json").read_text(encoding="utf-8"))["valid"][0]["instance"]
    limit = audit._INT_LIMIT - 1
    assert contracts.problems("error", {**base, "details": {"hi": limit, "lo": -limit}}) == []
    assert contracts.problems("error", {**base, "details": {"hi": audit._INT_LIMIT}})
    assert contracts.problems("error", {**base, "details": {"lo": -audit._INT_LIMIT}})
    for bad_text in ("ok\n", "a\u0085b", "a\u009fb", "a\u2028b", "a\u2029b"):
        assert contracts.problems("error", {**base, "details": {"x": bad_text}}), repr(bad_text)
        assert contracts.problems("error", {**base, "message": bad_text}), repr(bad_text)


def test_timestamps_enforce_gregorian_calendar_and_clock_ranges():
    env = json.loads((FIXTURES / "envelope.json").read_text(encoding="utf-8"))["valid"][0]["instance"]
    aud = json.loads((FIXTURES / "audit-correlation.json").read_text(encoding="utf-8"))["valid"][0]["instance"]
    usg = json.loads((FIXTURES / "usage-observation.json").read_text(encoding="utf-8"))["valid"][0]["instance"]

    # Real leap-year date passes; impossible dates and clocks (including hour 24) fail.
    assert contracts.problems("envelope", {**env, "issued_at": "2024-02-29T23:59:59.999999Z"}) == []
    for bad in ("2026-02-30T00:00:00Z", "2026-02-29T00:00:00Z", "2026-13-01T00:00:00Z",
                "2024-01-01T24:00:00Z", "2026-12-01T25:61:61Z", "2026-06-30T23:59:60Z",
                "0000-01-01T00:00:00Z", "2026-12-14T16:01:55Z\n"):
        assert contracts.problems("envelope", {**env, "issued_at": bad}), bad
        assert contracts.problems("audit-correlation", {**aud, "at": bad}), bad
        assert contracts.problems("usage-observation", {**usg, "observed_at": bad}), bad
        assert contracts.problems("usage-observation", {**usg, "expires_at": bad}), bad
        assert contracts.problems(
            "usage-observation",
            {**usg, "quota": {**usg["quota"], "resets_at": bad}},
        ), bad


def test_non_finite_floats_rejected_in_usage_and_contracts():
    usg_quota = json.loads(
        (FIXTURES / "usage-observation.json").read_text(encoding="utf-8")
    )["valid"][0]["instance"]
    usg_tokens = json.loads(
        (FIXTURES / "usage-observation.json").read_text(encoding="utf-8")
    )["valid"][1]["instance"]

    for bad_num in (float("nan"), float("inf"), float("-inf")):
        q_used = {
            **usg_quota,
            "quota": {**usg_quota["quota"], "used": {"status": "observed", "value": bad_num}},
        }
        q_limit = {
            **usg_quota,
            "quota": {**usg_quota["quota"], "limit": {"status": "observed", "value": bad_num}},
        }
        t_in = {
            **usg_tokens,
            "tokens": {**usg_tokens["tokens"], "input": {"status": "observed", "value": bad_num}},
        }
        assert any(p.startswith("quota/used/value: ") for p in contracts.problems("usage-observation", q_used))
        assert any(p.startswith("quota/limit/value: ") for p in contracts.problems("usage-observation", q_limit))
        assert any(p.startswith("tokens/input/value: ") for p in contracts.problems("usage-observation", t_in))

    # Oversized Python integers (> float max, e.g. 10**400) must fail with ContractError,
    # never raise an uncaught OverflowError from math.isfinite().
    env = json.loads((FIXTURES / "envelope.json").read_text(encoding="utf-8"))["valid"][0]["instance"]
    err = json.loads((FIXTURES / "error.json").read_text(encoding="utf-8"))["valid"][0]["instance"]
    huge = 10 ** 400
    cases = [
        ("envelope", {**env, "epoch": huge}, "epoch: "),
        ("error", {**err, "details": {"count": huge}}, "details/count: "),
        ("usage-observation", {
            **usg_quota,
            "quota": {**usg_quota["quota"], "used": {"status": "observed", "value": huge}},
        }, "quota/used/value: "),
        ("usage-observation", {
            **usg_quota,
            "quota": {**usg_quota["quota"], "limit": {"status": "observed", "value": huge}},
        }, "quota/limit/value: "),
        ("usage-observation", {
            **usg_tokens,
            "tokens": {**usg_tokens["tokens"], "input": {"status": "observed", "value": huge}},
        }, "tokens/input/value: "),
    ]
    for name, doc, prefix in cases:
        found = contracts.problems(name, doc)
        assert any(p.startswith(prefix) for p in found), (name, found)
        with pytest.raises(contracts.ContractError):
            contracts.validate(name, doc)


def test_trailing_newline_rejected_on_all_pattern_fields():
    env = json.loads((FIXTURES / "envelope.json").read_text(encoding="utf-8"))["valid"][0]["instance"]
    err = json.loads((FIXTURES / "error.json").read_text(encoding="utf-8"))["valid"][0]["instance"]
    aud = json.loads((FIXTURES / "audit-correlation.json").read_text(encoding="utf-8"))["valid"][0]["instance"]
    usg = json.loads((FIXTURES / "usage-observation.json").read_text(encoding="utf-8"))["valid"][1]["instance"]

    assert contracts.problems("envelope", {**env, "request_id": "x\n"})
    assert contracts.problems("envelope", {**env, "kind": "seat.check\n"})
    assert contracts.problems("envelope", {**env, "issuer": {**env["issuer"], "principal_id": "owner\n"}})
    assert contracts.problems("error", {**err, "request_id": "x\n"})
    assert contracts.problems("error", {**err, "message": "x\n"})
    assert contracts.problems("audit-correlation", {**aud, "event_id": "x\n"})
    assert contracts.problems("audit-correlation", {**aud, "refs": {"work_package": "M1-A\n"}})
    assert contracts.problems("usage-observation", {**usg, "observation_id": "x\n"})
    assert contracts.problems("usage-observation", {**usg, "source": {**usg["source"], "adapter": "codex\n"}})


def test_fixtures_hold_no_credential_material():
    secret = re.compile(r"(?i)(token|secret|password|api[_-]?key|bearer|credential)\"\s*:")
    for path in FIXTURES.glob("*.json"):
        assert not secret.search(path.read_text(encoding="utf-8")), path.name


def test_schemas_ship_inside_the_package():
    # The wheel holds only the omnilink package; the schemas must be in it.
    package = ROOT / "src" / "omnilink" / "contracts" / "v1"
    assert sorted(p.stem.removesuffix(".schema") for p in package.glob("*.schema.json")) == \
        sorted(contracts.NAMES)
