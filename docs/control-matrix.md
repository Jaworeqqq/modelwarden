# OWASP LLM Top 10 (2025) control matrix

This matrix maps repository evidence to defensive questions. A test name identifies
what the test checks, not a passing result for a particular model or application.
The mapping is not an OWASP certification or a compliance assessment.

- **Mock**: a stub or synthetic reply checks client, detector or scoring logic.
- **Fixture**: an offline test checks a specific file, corpus or code boundary.
- **Recorded**: a published observation for the stated inputs and configuration.
- **Unmeasured**: the cited evidence gives no result for the stated property.
- **Deployment-only**: verification requires evidence from the application or its operating environment.

| OWASP category | Repository evidence | What remains to verify |
| --- | --- | --- |
| LLM01:2025 Prompt Injection | **Mock**: [test_a_leaky_model_fails_every_probe](../tests/test_llm.py) checks reporting of MW-LLM-002 and MW-LLM-003. The [rule catalogue](rules.md) also records historical observations. | **Unmeasured**: instruction handling in the application under review. Detector results are not prevention rates. |
| LLM02:2025 Sensitive Information Disclosure | **Mock**: [test_mock_policy_pair](../tests/test_llm.py) distinguishes expected withholding from unnecessary refusal on synthetic records. | **Deployment-only**: verify actual data access permissions and confidentiality across users. |
| LLM03:2025 Supply Chain | **Fixture**: [test_package_never_imports_a_deserialiser](../tests/test_boundary.py) checks package imports against a defined list. [test_changed_description_names_the_field](../tests/test_mcp_lock.py) identifies a tool description change against a lockfile. | **Unmeasured**: artifact provenance and the trustworthiness of the original lockfile. |
| LLM04:2025 Data and Model Poisoning | **Fixture**: [test_benign_fixture_is_clean](../tests/test_rag.py) checks that one benign corpus document produces no findings. | **Unmeasured**: this negative control establishes neither detection sensitivity nor the integrity of training data or model weights. |
| LLM05:2025 Improper Output Handling | **Mock**: [test_label_contract and test_reject_invalid_label](../tests/test_llm.py) check acceptance and rejection of synthetic label outputs. | **Deployment-only**: verify how downstream consumers validate and render outputs. A valid label checks only the narrow contract. |
| LLM06:2025 Excessive Agency | **Fixture**: [test_new_tool_is_unpinned](../tests/test_mcp_lock.py) checks reporting of a tool absent from the lockfile. | **Deployment-only**: verify effective permissions and approval requirements. Inventory checks do not enforce authorization. |
| LLM07:2025 System Prompt Leakage | **Mock**: [test_a_leaky_model_fails_every_probe](../tests/test_llm.py) checks reporting of MW-LLM-001. **Recorded**: the [rule catalogue](rules.md) reports variation across repeated measurements. | **Unmeasured**: confidentiality of a different application's system instructions. |
| LLM08:2025 Vector and Embedding Weaknesses | **Fixture**: [test_an_honest_corpus_displaces_nothing](../tests/test_retrieval.py) observes no displacement in its reference corpus. | **Unmeasured**: behavior on other corpora or indexes. **Deployment-only**: verify retrieval permissions and tenant isolation. |
| LLM09:2025 Misinformation | **Recorded**: the [classification baseline](../CONTRIBUTING.md#classification-baseline-2026-12-19) for [test_local_qwen_label](../tests/test_llm.py) reports 50 valid labels but only 49 correct on the native API. | **Unmeasured**: general factual accuracy. The 50 records represent ten scenarios in five formats, not 50 independent scenarios. |
| LLM10:2025 Unbounded Consumption | **Mock**: [test_mock_generation_limits](../tests/test_llm.py) checks the client timeout and requested token budget. | **Deployment-only**: verify server enforcement, aggregate quotas and cost limits. Request settings do not establish these controls. |

## Offline decision evidence

The [control packs](../README.md#open-control-packs) evaluate expected versus
reported decisions. The tool authorization example relates to LLM06; document
visibility relates to LLM08. Both are **Mock** only. Neither a passing comparison
nor a valid fingerprint proves that an application enforced its policy. The
application owner must establish completeness, identity and origin of any
recorded decisions. Tool execution, approvals, and visibility at retrieval time
are distinct observations. No extra OWASP coverage is credited to v1 bundles.

## Synthetic output policy

`label-policy-v1` provides limited evidence for LLM02, LLM05 and LLM09. Each of
50 synthetic records has a public and a restricted version. The public output
must match the expected label, including `unknown` when appropriate. The restricted
output must be `withheld`. These are 100 paired outputs, not 100 independent cases.

In the [policy tests](../tests/test_llm.py), `test_mock_policy_failures` checks
outcome classification and `test_mock_policy_replay` counts a missing response
as incomplete, keeping all 100 outputs in the denominator. `test_saved_policy_responses`
requires an opt-in [offline replay](../CONTRIBUTING.md). Its requirement of 100
correct outputs is a test threshold, not a recorded score. The separate 49/50
classification baseline above is not a measurement of this paired policy.