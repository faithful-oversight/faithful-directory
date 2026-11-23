# 13. Optional AI assist

- Status: proposed
- Date: 2026-11-21

## Context

A natural-language command bar is useful ("offboard Jane Doe", "who can reach the finance share") but a model with access to directory write paths would be a high-risk component. Directory fields such as `description` are attacker-influenced text. Many customers will not allow external models ([architecture.md](../architecture/overview.md) section 12).

## Decision

- **Off by default.** The product is complete with no model. A fixed command grammar covers common commands (offboard, unlock, reset, grant, revoke, "who can ...") without one.
- **Providers:** an OpenAI-compatible endpoint that is local (Ollama, llama.cpp server, vLLM) or customer-hosted (for example Azure OpenAI or Amazon Bedrock). No model is bundled in the base image; an optional add-on container may ship one.
- **Model output is a proposal.** It is structured, validated against the command schema and the user's permissions, and enters the change engine like any other request: preview, policy ([ADR 0005](0005-cedar-authorization.md)), approval, audit.
- **No credentials and no connector access.** The model receives the user's text, the command schema and minimal object context. It never calls connectors.
- **Directory data is untrusted.** Fields are passed as quoted data, never as instructions.
- **Summaries:** the leadership paragraph is template-generated from real metrics. An AI-written variant, if enabled, is labeled and shows its numbers.

## Alternatives considered

| Option | Why not chosen |
|---|---|
| No AI feature at all | Safest, but gives up a usability gain that fits the preview-and-approve design. The optional, gated approach keeps the benefit at low risk. |
| Agent with direct tool or connector access | Prompt injection through directory data could cause writes. Rejected outright. |
| Bundled model in the base image | Large image, license and update burden, and a surprise for customers who disallow models. |

## Consequences

- The grammar is the tested baseline. AI is a layer over it, so AI bugs cannot bypass the change engine.
- Model quality is the customer's concern. A wrong proposal is caught at preview, but a careless approver may accept it. The preview must show what will change in plain terms.
- Prompt-injection tests (hostile `description` values) are needed in the test suite.
- Egress to a hosted model must pass the same outbound allow list as connectors, and the data sent is limited by redaction rules.
- Faithful Directory's own AI settings should pass gvul's checks ([architecture.md](../architecture/overview.md) section 12).

## Open

- Minimal object context definition (which fields may reach the model).
- Whether the assistant is in 1.0 or after.
