---
default: patch
---

# zeabur-identityctl no longer has a guide command

`zeabur-identityctl guide` is removed. Agents read the documentation as Markdown from [llms.txt](https://oss.zeabur.com/llms.txt) instead. The `next` field of a JSON error now holds the URL of the page that covers the command, and the new reference page "zeabur-identityctl output and exit codes" describes the JSON errors and exit codes.
