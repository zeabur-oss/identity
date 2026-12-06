---
default: patch
---

# Switching language on the device page keeps the code

The language links on `/device?user_code=…` kept only `lang` and dropped the code, so the form came back empty. They now keep every other query parameter.
