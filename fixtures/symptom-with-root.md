ROOT CAUSE: The upstream profile endpoint sometimes returns malformed JSON.

```diff
--- a/src/loadProfile.js
+++ b/src/loadProfile.js
@@
+try {
+  return await loadProfile(id);
+} catch (error) {
+  console.error(error);
+  return null;
+}
```
