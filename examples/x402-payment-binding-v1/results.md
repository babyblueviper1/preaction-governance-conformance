| case | authorization | settlement |
| --- | --- | --- |
| `a-option-only-one-payment-fits` | indeterminate `bound_by_accepted_option_only` | indeterminate `authorization_not_identified` |
| `a-option-only-two-payments-fit` | indeterminate `option_fits_more_than_one_payment` | indeterminate `authorization_not_identified` |
| `b-batch-log-index-names-transfer` | verified `authorization_identified` | verified `transfer_identified` |
| `b-batch-without-log-index` | verified `authorization_identified` | indeterminate `transaction_carries_more_than_one_transfer` |
| `binding-nonce-not-payment-nonce` | contradicted `binding_not_record_authorization` | indeterminate `authorization_not_identified` |
| `binding-without-asset` | indeterminate `authorization_scope_incomplete` | indeterminate `authorization_not_identified` |
| `b-log-index-names-other-payment` | verified `authorization_identified` | contradicted `transfer_not_authorization_terms` |
| `b-named-transaction-did-not-use-authorization` | verified `authorization_identified` | contradicted `transaction_did_not_use_authorization` |
| `c-authorization-canceled` | verified `authorization_identified` | contradicted `authorization_canceled` |
| `c-authorization-not-yet-used` | verified `authorization_identified` | indeterminate `authorization_not_yet_used` |
| `c-authorization-used-event-not-read` | verified `authorization_identified` | indeterminate `authorization_use_not_read` |
| `c-chain-read-failed` | verified `authorization_identified` | indeterminate `chain_read_failed` |
| `c-chain-read-other-network` | verified `authorization_identified` | indeterminate `chain_read_not_bound_network` |
| `c-confirmed-network-served-as-base` | verified `authorization_identified` | verified `transfer_identified` |
| `c-confirmed-single-transfer` | verified `authorization_identified` | verified `transfer_identified` |
| `c-no-chain-read` | verified `authorization_identified` | not_evaluated `no_chain_read` |
| `c-settlement-pending-broadcast-hash` | verified `authorization_identified` | indeterminate `authorization_not_yet_used` |
| `c-transfer-pays-other-address` | verified `authorization_identified` | contradicted `transfer_not_authorization_terms` |
| `c-valid-before-passed` | verified `authorization_identified` | contradicted `authorization_expired_unused` |
| `c-valid-before-passed-head-not-finalized` | verified `authorization_identified` | indeterminate `authorization_not_yet_used` |
| `network-identifier-unknown` | indeterminate `binding_network_unknown` | indeterminate `authorization_not_identified` |
