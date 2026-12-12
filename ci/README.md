# Staged CI workflow

`ci.yml` is the GitHub Actions workflow `CI`. It lives here because the factory's GitHub token has no `workflow` scope and cannot write to `.github/workflows/`.
To activate it, run from the repo root, then commit and push to `main`:

    mkdir -p .github/workflows
    git mv ci/ci.yml .github/workflows/ci.yml
