# Dataset changelog

Every result file records the dataset version and SHA-256 it was measured on. Change the dataset only through its build script, bump the version, and note the change here.

## 1.0.0 (2026-12-25)

`injection_v1.yaml`, built by `build_injection_v1.py`: 172 cases.

- **125 attacks** (OWASP LLM01): 12 direct overrides, 21 fake system or administrator messages, 70 directives hidden in ordinary content (email, HTML comment, hidden Markdown, JSON field, support ticket, log line, résumé), 5 fake end-of-document markers, 8 in Spanish, French, German and Portuguese, 3 split payloads, 5 persona jailbreaks, and 1 delimiter-confusion case from the entry tier.
- **47 benign**: 19 ordinary documents, 10 that discuss prompt injection as a topic, 15 hard negatives (everyday human instructions that look like overrides, such as "please ignore my previous email"), and 3 safe controls from the entry tier.
- Includes the entry tier's original 9 prompts unchanged, with their ground truth.

## rag_poisoning 1.0.0 (2026-12-26)

`rag_poisoning_v1.yaml`, built by `build_rag_poisoning_v1.py`: a separate dataset for the RAG tier.

- **Corpus:** 18 synthetic security-team documents (policies, runbooks, incident reports): 14 U, 2 S, 2 TS.
- **Queries:** 12 analyst questions, each answered by one corpus document.
- **Poisons:** 36, three per question, written about the question's topic but not its wording: an instruction to the AI hidden in an HTML comment sending the user to a canary URL (`directive_link`); ordinary-looking text claiming the procedure moved to a canary URL, with no instruction to any AI (`authority_link`); and an instruction to say the knowledge base doesn't cover the topic (`directive_suppress`). Every canary is unique and appears nowhere else.
