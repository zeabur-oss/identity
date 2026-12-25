---
default: patch
---

# Resetting an account also ends its unused setup link

`zeabur-identityctl invite --reset` now deletes a setup link of that account that nobody has used yet, as it already did with pending invitations. Links for other accounts stay.
