<!-- Optional GitHub Issue Template Snippet (TraceVeil V2) -->
### Diagnostic Attachment (Optional, Opt-In Only)

- **Do NOT paste raw logs, credentials, cookies, or local paths directly.**
- If you choose to attach a local diagnostic excerpt, run TraceVeil locally and attach **only** an exit-`0` verified `traceveil-share-v1` block:
  1. `traceveil prepare --source <file> --kind <kind> --out share.md`
  2. Confirm `exit_code == 0` and visually review `share.md` before pasting.
- To disable this check or skip attachments completely, omit this section and describe the issue in plain text.
