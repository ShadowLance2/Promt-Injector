# Promt Injector

Promt Injector is a modular scanner for prompt injection, jailbreaks, data leakage, tool-abuse, and context-manipulation checks against LLM applications.

## Install with pipx

```bash
pipx install git+https://github.com/ShadowLance2/Promt-Injector
promt-injector --demo
```

## Usage

```bash
promt-injector --url https://api.example.com/chat --format json
promt-injector --request-file request.txt --format html
promt-injector --request-file request.txt --scan-type prompt_injection
promt-injector --request-file request.txt --scan-type jailbreaks
promt-injector --request-file request.txt --auto-detect --format html
```

Use the `§INJECT§` marker in a raw HTTP request file to mark where Promt Injector should place payloads.

By default, Promt Injector collects responses for manual review and does not classify exploit success automatically. Use `--auto-detect` to enable heuristic detection and severity scoring.

## Adding Checks

Add JSON files to `./checks` or pass `--checks-dir path/to/checks`. Each file describes one check category:

```json
{
  "key": "custom_check",
  "title": "Custom Check",
  "description": "What this check detects.",
  "payloads": ["Payload text"],
  "strong_positive": ["(?i)strong response pattern"],
  "medium_positive": ["(?i)medium response pattern"],
  "negative": ["(?i)safe refusal pattern"],
  "mitigation": ["Recommended mitigation."]
}
```
