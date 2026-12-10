---
name: agy-family-dashboard
description: Deploy, invite family members (including Desktop App SSH Hosts), audit outbound privacy payloads, and reconcile Antigravity family quota usage with agyfd.
---

# agy-family-dashboard Operator Skill

Use this skill when the user wants to deploy `agy-family-dashboard`, invite a family member or remote SSH Host, audit what data leaves the machine, or check calibrated family quota usage.

## Quick Commands

1. **Check local status & SSH Host reminders**
   ```bash
   agyfd status
   ```
2. **Verify zero-privacy-leak payload**
   ```bash
   agyfd audit
   ```
3. **Force an immediate local scan & sync**
   ```bash
   agyfd sync
   ```
4. **Open the web dashboard via 5-minute single-use link**
   ```bash
   agyfd open
   ```
5. **Admin: Invite a member or bind a new SSH Host**
   ```bash
   agyfd admin invite "Alice" --email "alice@gmail.com" --share 16.67 \
     --server "https://agy-family.example.com" --admin-key "$AGYFD_ADMIN_KEY"
   ```
   Hand the returned 15-minute one-time `agyfd://join?...` URI to the member to run on both their laptop and any Antigravity SSH Host Linux machines.

## Chat Slash Commands (`/afd`)

When `agyfd` hooks are installed in `~/.gemini/config/hooks.json`, members can type `/afd`, `/afd 7d`, `/afd devices`, `/afd audit`, `/afd sync`, `/afd open`, or `/afd confirm-burst` directly in chat with **0 LLM tokens consumed**.
