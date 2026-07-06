ROOT CAUSE: The users table does not store invite attribution.

Acceptance Test:
  Command: npm test
  Expected: passes

```diff
--- a/migrations/20260704_add_invite_id.sql
+++ b/migrations/20260704_add_invite_id.sql
@@
+alter table users add column invite_id uuid;
```
