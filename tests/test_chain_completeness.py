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


def test_audit_pack_can_require_an_external_receipt_set_pin(tmp_path):
    from raucle.audit_pack import build_pack, verify_pack

    chain = tmp_path / "chain.jsonl"
    identity = AgentIdentity.generate(agent_id="agent:pack-completeness")
    custodian = AgentIdentity.generate(agent_id="agent:custodian")
    with ProvenanceLogger(agent=identity, sink_path=chain) as logger:
        root = logger.record_user_input(text="pack source")
        logger.record_model_call(
            parents=[root], model="test-model", input_text="pack source", output_text="result"
        )
    hashes = [
        json.loads(line)["receipt_hash"]
        for line in chain.read_text().splitlines()
        if line.strip()
    ]
    trusted_root = receipt_set_root(hashes)
    keys = {identity.key_id: identity.public_key_pem()}
    full_pack = tmp_path / "full-pack"
    build_pack(
        chain_path=chain,
        public_keys=keys,
        audit_key_pem=custodian.private_key_pem(),
        out_dir=full_pack,
        generated_at=1700000000,
    )
    full = verify_pack(
        full_pack,
        expected_receipt_set_root=trusted_root,
        expected_receipt_count=2,
        require_complete=True,
    )
    assert full.ok is True
    assert full.completeness_status == "PASS"
    assert full.overall_verdict == "ALLOW"

    no_pin = verify_pack(full_pack, require_complete=True)
    assert no_pin.chain_valid is True
    assert no_pin.completeness_status == "NOT_EVALUABLE"
    assert no_pin.overall_verdict == "NOT_EVALUABLE"
    assert no_pin.ok is False

    # A second, internally consistent pack contains only the root receipt.
    # Its own PACK/manifest signatures and member hashes are all valid, but
    # the independently pinned original receipt-set commitment exposes loss.
    first = json.loads(chain.read_text().splitlines()[0])
    truncated = tmp_path / "truncated.jsonl"
    truncated.write_text(json.dumps(first) + "\\n")
    truncated_pack = tmp_path / "truncated-pack"
    build_pack(
        chain_path=truncated,
        public_keys=keys,
        audit_key_pem=custodian.private_key_pem(),
        out_dir=truncated_pack,
        generated_at=1700000000,
    )
    partial = verify_pack(
        truncated_pack,
        expected_receipt_set_root=trusted_root,
        expected_receipt_count=2,
        require_complete=True,
    )
    assert partial.integrity_ok is True
    assert partial.chain_valid is True
    assert partial.completeness_status == "REFUSE"
    assert partial.overall_verdict == "REFUSE"
    assert partial.ok is False


def test_cross_org_receipt_leg_carries_completeness_pin(tmp_path):
    from raucle.cross_org import _run_provenance_leg

    chain = tmp_path / "chain.jsonl"
    verifier, records, hashes = _make_chain(chain)
    full = _run_provenance_leg(
        verifier,
        records,
        expected_receipt_set_root=receipt_set_root(hashes),
        expected_receipt_count=2,
        require_complete=True,
    )
    assert full.valid is True
    assert full.completeness_status == "PASS"
    assert full.overall_verdict == "ALLOW"

    partial = _run_provenance_leg(
        verifier,
        records[:1],
        expected_receipt_set_root=receipt_set_root(hashes),
        expected_receipt_count=2,
        require_complete=True,
    )
    assert partial.valid is True
    assert partial.completeness_status == "REFUSE"
    assert partial.overall_verdict == "REFUSE"
