---
default: security
---

# The server Role follows the operations each resource needs

Identity updates sessions through their status and deletes them individually. It reads credentials by name or by listing them, and follows provider changes with a list and watch.
