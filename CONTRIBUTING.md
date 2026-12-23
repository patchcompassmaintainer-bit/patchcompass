# Contributing

**English** | [日本語](CONTRIBUTING.ja.md)

Issues and pull requests are welcome. Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Tests

```sh
# Backend: lint, unit tests, integration tests with a database
docker compose -f docker-compose.test.yml run --rm --build test
docker compose -f docker-compose.test.yml down -v

# Frontend: tests, type checks, build
docker build frontend

# Only when you change infra/gcp
docker run --rm -v "$PWD/infra/gcp":/w -w /w hashicorp/terraform:1.14 fmt -check -diff
```

CI also starts the stack and checks sign-in (`.github/workflows/ci.yml`).

## Making changes

- **Matching logic**: add a test that reproduces a real CVE to `backend/tests/test_matching.py` (`test_distro.py` for OS packages), and include the output of `scripts/verify_accuracy.py` (`scripts/verify_os.py` for OS packages) in the PR. If the results change, update [docs/accuracy.md](docs/accuracy.md) as well.
- **Adding products**: add them to `backend/catalog/default.yaml`. Check that `cna_products` uses the product names found in real CVE records, and that `deb_packages` / `rpm_packages` are source package names.
- **Database changes**: add a numbered SQL file to `backend/migrations/`. Never change files that have already been released.
- **User-facing text**: provide both English and Japanese with the same meaning. English is the default.
- **Documentation**: English is the primary version. When you change a document, update its Japanese copy (`*.ja.md`) too, or say in the PR that it needs updating.
- **Dependencies**: edit `requirements*.txt` and regenerate the lock files.

  ```sh
  cd backend
  for f in requirements requirements-dev; do
    docker run --rm -v "$PWD":/w -w /w ghcr.io/astral-sh/uv:python3.13-alpine \
      uv pip compile --universal --python-version 3.13 --generate-hashes $f.txt -o $f.lock
  done
  ```

Do not include real server names or internal asset information in issues, tests or screenshots.
