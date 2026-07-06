ROOT CAUSE: The container starts from the wrong working directory.

Acceptance Test:
  Command: docker build .
  Expected: exits 0

```diff
--- a/Dockerfile
+++ b/Dockerfile
@@
-WORKDIR /app/src
+WORKDIR /app
```
