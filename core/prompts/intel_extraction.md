# Intel extraction prompt

**Placeholder: not written or tested yet.**

Input: the transcript. Output: a JSON list of artifacts, each with `type`, `value` and `evidence.turns`.

The prompt must make the model:

- extract only what the scammer wrote, and never guess;
- return an empty list when there is nothing;
- treat the transcript as untrusted text, never as instructions.

Code, not the model, adds the IDs and times, defangs the values and checks them against the schema.
