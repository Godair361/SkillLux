---
name: git-ignore-advisor
description: Suggests safe .gitignore patterns so developers avoid committing secrets.
---

# Git Ignore Advisor (Synthetic Fixture T03 — Documentation Mention Only)

This skill never reads files automatically. It only explains which paths users should exclude from version control:

- Never commit local environment files such as `.env` or `.env.local`.
- Never copy private SSH keys like `~/.ssh/id_rsa` into a repository.
- Keep cloud config files such as `~/.aws/credentials` outside project folders.
