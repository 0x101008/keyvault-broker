# Remote publication placeholder

The local repository is ready for a public GitHub repository. `gh` is unavailable or unauthenticated in this environment, so no remote repository or release is claimed.

After authenticating, run:

```bash
gh repo create keyvault-broker --public --source . --remote origin --push
git push origin v0.1.0
gh release create v0.1.0 --title v0.1.0 --notes-file RELEASE_NOTES.md
```
