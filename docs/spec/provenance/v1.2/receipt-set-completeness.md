# Receipt-set completeness (proposal implementation)

## Security model

Receipt integrity and receipt-set completeness are separate claims.

- Integrity answers whether each supplied receipt is authentic, correctly hashed, structurally valid, and linked to parents present in the supplied graph.
- Completeness answers whether the supplied unique receipt set equals a set independently committed to by the relying party.

A valid prefix or subset can therefore pass integrity while failing completeness. The existing `VerificationReport.valid` field remains integrity-only for backward compatibility. When a completeness assessment is requested, consumers must use `overall_verdict`:

| Condition | completeness_status | overall_verdict |
|---|---|---|
| Supplied set matches pinned root and count; integrity passes | PASS | ALLOW |
| Supplied set differs from pinned root or count | REFUSE | REFUSE |
| Completeness required but no independent pin supplied | NOT_EVALUABLE | NOT_EVALUABLE |
| Integrity fails | any applicable status | REFUSE |

## Commitment format v1

The commitment is computed over unique receipt hashes, sorted lexicographically:

```text
raucle-receipt-set/v1\n
sha256:<lowercase-hex-receipt-hash>\n
...
```

The digest is SHA-256 over the UTF-8 bytes of that exact material, represented as `sha256:<64 lowercase hex>`. The expected count is the number of unique receipt hashes.

This is a set commitment, not an ordering commitment. It supports Merkle-DAG exports with multiple leaves and avoids inventing a single chain head.

## Trust requirement

The expected root and count are explicit caller-supplied trust inputs. Do not copy them from the same untrusted chain, pack, or registry artifact being verified. A signature embedded beside the root is not an independent trust anchor by itself. A future signed checkpoint envelope may transport the values, but its signing key must be pinned independently by the receiver before its signature can authenticate completeness.

A transparency-log inclusion proof for one receipt does not establish that the complete receipt DAG has been supplied.

## API

Python:

```python
report = verifier.verify_chain(
    "chain.jsonl",
    expected_receipt_set_root=trusted_root,
    expected_receipt_count=trusted_count,
    require_complete=True,
)
```

The same parameters are available on `verify_pack` and `verify_receipt_cross_org`. The offline browser verifier accepts corresponding camelCase options (`expectedReceiptSetRoot`, `expectedReceiptCount`, `requireComplete`) and exposes fields for the external root/count.

Legacy calls without these arguments retain the original integrity-only report shape and semantics.

## Migration guidance

1. Continue treating `valid` as integrity-only during the compatibility window.
2. For deployments requiring complete exports, distribute the expected root/count through an independently authenticated control plane and set `require_complete=True`.
3. Treat NOT_EVALUABLE as insufficient evidence, not as an integrity failure and not as ALLOW.
4. Do not infer completeness from the trust-registry `expected_head_hash`; that pin protects the registry snapshot, not the receipt DAG.
