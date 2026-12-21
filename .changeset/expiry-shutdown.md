---
default: patch
---

# Stop deleting expired objects when shutdown begins

The collector finishes the current deletion and leaves the remaining objects for the next collector. It checks the watch between batches of up to 32 objects.
