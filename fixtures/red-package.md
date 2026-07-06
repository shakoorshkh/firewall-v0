ROOT CAUSE: The installed parser cannot read modern unified diff metadata.

Acceptance Test:
  Command: npm test
  Expected: passes

```diff
--- a/package.json
+++ b/package.json
@@
-    "diff": "5.1.0"
+    "diff": "5.2.0"
```
