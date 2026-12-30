"""Regression tests for independently pinned receipt-set completeness."""

import json

import pytest

from raucle.provenance import (
    AgentIdentity,
    ProvenanceLogger,
    ProvenanceVerifier,
    receipt_set_root,
)


def _make_chain(path):
    identity = AgentIdentity.generate(agent_id="agent:completeness")
    with ProvenanceLogger(agent=identity, sink_path=path) as logger:
        root = logger.record_user_input(text="source")
        logger.record_model_call(
            parents=[root], model="test-model", input_text="source", output_text="result"
        )
    verifier = ProvenanceVerifier(
        public_keys={identity.key_id: identity.public_key_pem()}
    )
    records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    hashes = [record["receipt_hash"] for record in records]
    return verifier, records, hashes


def test_receipt_set_root_is_order_independent_and_deduplicated_is_refused():
    hashes = ["sha256:" + "a" * 64, "sha256:" + "b" * 64]
    assert receipt_set_root(hashes) == receipt_set_root(list(reversed(hashes)))
    with pytest.raises(ValueError, match="unique"):
        receipt_set_root([hashes[0], hashes[0]])


def test_full_chain_passes_pinned_completeness(tmp_path):
    path = tmp_path / "chain.jsonl"
    verifier, records, hashes = _make_chain(path)
    report = verifier.verify_chain(
        path,
        expected_receipt_set_root=receipt_set_root(hashes),
        expected_receipt_count=len(hashes),
        require_complete=True,
    )
    assert report.valid is True
    assert report.completeness_status == "PASS"
    assert report.overall_verdict == "ALLOW"
    assert report.to_dict()["completeness_status"] == "PASS"


def test_truncated_chain_refuses_against_original_set_commitment(tmp_path):
    path = tmp_path / "chain.jsonl"
    verifier, records, hashes = _make_chain(path)
    path.write_text(json.dumps(records[0]) + "\n")
    report = verifier.verify_chain(
        path,
        expected_receipt_set_root=receipt_set_root(hashes),
        expected_receipt_count=len(hashes),
        require_complete=True,
    )
    # The remaining receipt is still authentic; the separate completeness
    # dimension detects that the exported set is only a prefix/subset.
    assert report.valid is True
    assert report.completeness_status == "REFUSE"
    assert report.overall_verdict == "REFUSE"


def test_missing_pin_is_not_evaluable_when_completeness_required(tmp_path):
    path = tmp_path / "chain.jsonl"
    verifier, _, _ = _make_chain(path)
    report = verifier.verify_chain(path, require_complete=True)
    assert report.valid is True
    assert report.completeness_status == "NOT_EVALUABLE"
    assert report.overall_verdict == "NOT_EVALUABLE"


def test_same_count_substitution_refuses(tmp_path):
    path = tmp_path / "chain.jsonl"
    verifier, records, hashes = _make_chain(path)
    # Replace one record with the other: count is unchanged, set root is not.
    path.write_text(json.dumps(records[1]) + "\n" + json.dumps(records[1]) + "\n")
    report = verifier.verify_chain(
        path,
        expected_receipt_set_root=receipt_set_root(hashes),
        expected_receipt_count=2,
        require_complete=True,
    )
    assert report.completeness_status == "REFUSE"
    assert report.overall_verdict == "REFUSE"


def test_root_and_count_must_be_supplied_together(tmp_path):
    path = tmp_path / "chain.jsonl"
    verifier, _, hashes = _make_chain(path)
    with pytest.raises(ValueError, match="supplied together"):
        verifier.verify_chain(
            path,
            expected_receipt_set_root=receipt_set_root(hashes),
        )


def test_legacy_call_keeps_integrity_only_report_shape(tmp_path):
    path = tmp_path / "chain.jsonl"
    verifier, _, _ = _make_chain(path)
    report = verifier.verify_chain(path)
    assert report.valid is True
    assert report.completeness_status is None
    assert "completeness_status" not in report.to_dict()
