# Ask a desk a question

One workflow and one prompt that let any person who may use a desk ask the agent on it a question, then read the answer.
An administrator adds them to the organization once. After that, every member uses the same workflow for any desk.

| File | What it is |
|---|---|
| [`question.json`](question.json) | The workflow `ekka.example.desk.question.v1`. It takes two inputs, `desk` and `question`. |
| [`desk-question.txt`](desk-question.txt) | The prompt `example.desk-question` the workflow sends to the agent. The workflow pins version 1. |

The job only reads. It changes no repository, and it uses whatever is on the desk as it is. If the question needs
something that is not on the desk, the agent says what was missing instead of guessing.

## Add it to your organization (an administrator, once)

From a checkout of this repository, signed in as an organization owner or administrator:

```sh
ekka prompt create example.desk-question --file examples/ask-a-desk/desk-question.txt
ekka prompt publish example.desk-question@1
ekka prompt approve example.desk-question@1
ekka plan validate examples/ask-a-desk/question.json
ekka plan create examples/ask-a-desk/question.json
ekka plan publish ekka.example.desk.question.v1@1.0.0
ekka plan approve ekka.example.desk.question.v1@1.0.0
```

- **Use the versions EKKA prints.** The commands above show a first setup. When the organization already has the
  workflow or the prompt, EKKA gives the new one a later version. `ekka plan create` prints the workflow's name with its
  version, and the exact `ekka plan publish` line to run next: use that same name and version in `publish` and in
  `approve`. The workflow pins the prompt at version `1`. If `ekka prompt create` prints a later version, use it in the
  prompt's `publish` and `approve`, and in the workflow file's `"version"`, before you create the workflow.
- **The "NOT granted" line.** `validate` and `create` print a line saying the desk is not granted, followed by an
  `ekka gate grant add` command. The desk is chosen only when the workflow runs, so the check cannot see it in advance.
  You do not need that command: the desk file's own grant covers the desks it makes.

## Ask (any person who may use the desk)

See [section 9 of the server walkthrough](../../docs/SERVER.md#9-use-the-desks-as-yourself).
