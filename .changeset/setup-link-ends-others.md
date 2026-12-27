---
default: patch
---

# Using a setup link turns off the person's other setup links

When someone uses a setup link or an invitation, all their other ones stop working, whether they came from `setup-link`, `invite` or the **Members** page of Zeabur OSS. To add a backup passkey later, sign in at `/account` with the first passkey and select **Add a passkey**.

A link adds a way to sign in. If the person already has a password, it stays as it is, and they can use the link to add a passkey or link an account. To change the password, they use the account page. If they can't sign in, an administrator resets their sign-in methods with `--reset`.
