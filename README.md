# Repo Review Agent — safe offline prototype

Independent, **read-only** source-inspection tool and a small first building block for a future agentic workflow. It reports potential issues for human review. It does **not** use an LLM, connect to Claude/Codex/OpenCode, execute repository code, modify source, send messages or deploy anything. Do not describe it as a production AI agent.

## Run
Python 3.10+, standard library only:
```sh
python3 review.py /path/to/authorized/local/repo
python3 -m unittest discover -s tests -v
```

## Demonstrated engineering choices
- File and size limits; no following symbolic links or common dependency/build folders.
- Deterministic checks for debug hooks, eval calls and probable hardcoded secrets.
- Findings omit actual code lines and secret values; output includes paths, rule IDs and severity.
- Human review required before proposing a change. Zero network and API cost.

## Limitations
Heuristics can be inaccurate and are not a security audit. A live-changing directory, unusual encodings and giant lines require stronger sandboxing. Future milestones: explicit agent tool contracts, prompt-injection resistance, patch previews, approval gates, reproducible evaluation cases and carefully controlled optional LLM integration.

Practical experience using **Codex, OpenCode and Claude** is listed separately in Daniela's professional profile. This code is an independent experimental prototype.

## Standalone repository
This repository is extracted from the original independent [portfolio lab](https://github.com/Puchikboom/daniela-frias-creative-developer/tree/main/labs/repo-review-agent). Run the commands above from this repository's root unless a command changes directory. Standalone CI is configured; previous results refer to the original portfolio until the new runs complete.

## Defensive file handling
The scanner recognizes `.env` and `.env.*` files, skips non-regular files such as named pipes, and uses bounded reads. Regression tests cover these cases and verify that synthetic secret values never appear in reports. It is still intended for a stable, authorized local checkout, not an adversarial filesystem sandbox. Unquoted environment secrets are outside the current heuristic.
