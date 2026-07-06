ROOT CAUSE: The button label used stale copy after the onboarding rename.

Acceptance Test:
  Command: npm test
  Expected: passes

```diff
--- a/src/components/Button.jsx
+++ b/src/components/Button.jsx
@@
-  return <button>Start</button>;
+  return <button>Begin</button>;
```
