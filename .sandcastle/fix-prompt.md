Another agent verified your change before its pull request is opened, and reports these findings:

```json
{{FINDINGS}}
```

Handle every one of them, and nothing else. How is in `.sandcastle/revise-prompt.md`, from "A finding is a claim, not an order" to its end: fix it with a test that fails without the fix, or reject it with evidence, then verify and make a new commit, and end with your answer in `<reply>`. Four things differ here:

- There is no pull request yet: these findings are the review.
- Your answer goes to the next verifier, who checks it together with your commit. It is posted only if the pull request is opened as a draft.
- Commit everything that belongs to the fix: only commits are pushed.
- If your commit makes the description of the pull request wrong or incomplete, write the whole description again between `<pr>` and `</pr>`, before `<reply>`. Otherwise leave the tag out.
