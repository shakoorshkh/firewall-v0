ROOT CAUSE: The route handler reads the wrong request field.

```diff
--- a/src/api/createUser.js
+++ b/src/api/createUser.js
@@
-  const email = req.body.user.email;
+  const email = req.body.email;
```
