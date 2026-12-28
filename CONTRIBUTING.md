# Contributing to TokenTimer

Thank you for your interest in contributing to TokenTimer!

## Getting Started

1. Fork the repository
2. Clone your fork locally
3. Install dependencies: `pnpm install`
4. Set up your environment: copy `.env.example` files and configure

See [DEVELOPMENT.md](DEVELOPMENT.md) for detailed local setup instructions.
See [QUICKSTART.md](QUICKSTART.md) for deployment options.

## Development Workflow

1. Create a feature branch from `main`
2. Make your changes
3. Run the quality checks:
   ```bash
   pnpm run lint
   pnpm run build
   pnpm run test:contracts
   ```
   If the dashboard is affected, also run the relevant Prettier checks.
   For a complete pre-merge validation, you can run:
   ```bash
   pnpm run test:ci
   ```
4. Commit using [Conventional Commits](https://www.conventionalcommits.org/) format:
   ```
   feat(core-api): add new endpoint for X
   fix(core-ui): resolve rendering issue in Y
   ```
5. Open a pull request against `main` and complete the
   [pre-review checklist](#before-requesting-review) before requesting approval.

### Before requesting review

1. Scan the complete diff and public metadata, including filenames, fixtures,
   branch and commit names, and the pull request title and body. Use
   functionality-oriented names and public GitHub references. Keep private
   tracker IDs and links, internal discussions, credentials, and machine-local
   paths out of public contributions.
2. Keep the change focused and read it as a developer who has never seen the
   implementation. Name behavior clearly and explain important design choices,
   security constraints, and non-obvious behavior where they matter. Remove
   comments that repeat the code.
3. Describe the problem, scope, behavior and actual validation results in the
   pull request. For complex changes, give reviewers a recommended file order
   and explain what each part does. Run the relevant checks for the revision
   under review and disclose any gaps before requesting approval.

### Maintainer pre-merge validation

Contributor pull-request Actions are intentionally disabled to avoid executing untrusted contributor code in GitHub Actions.

Local validation is the normal pre-merge path. Maintainers should run the relevant local checks before merging. For a complete validation, `pnpm run test:ci` can be used.

For workflow changes, use the same [Actionlint 1.7.12](https://github.com/rhysd/actionlint/releases/tag/v1.7.12) as CI and run `actionlint -shellcheck= -pyflakes=` from the checkout root. This checks all workflow schemas and expressions. ShellCheck and Pyflakes are disabled so installed tools do not change the result.

A maintainer may use `workflow_dispatch` for a validation run only when the selected code/ref has already been reviewed and is considered trusted. It must not be used to execute unreviewed contributor code.

The default Docker integration run also checks CSRF and login throttling in a
disposable API process. With the test stack running, use
`node scripts/test-http-security.cjs` to rerun that fixture.

After a change is merged, the push CI run on `main` remains the authoritative post-merge validation and must be green before a release.

### Maintainer documentation

Run `node scripts/ci-guards/doc-anchors.cjs` after editing guides. If you rename a heading, keep its old ID on the original page with `<a id="old-name"></a>`. If the section moved, link to its new location beside the alias. Run the same command with `--update` to add new bookmarks and review the additions to `doc-anchors.txt`.

Repository maintenance workflows live under
[.github/maintainers/](.github/maintainers/README.md), separate from the
installation, configuration and operations guides in `docs/`.
See the [Core release runbook](.github/maintainers/release/README.md) for
publication, independent verification and recovery.
See the [roadmap maintenance guide](.github/maintainers/roadmap.md) for
release reconciliation and the read-only consistency check.

## Code Style

- Follow existing patterns in the codebase
- Use `camelCase` for variables and functions
- Use `PascalCase` for components and classes
- Use `kebab-case` for file and directory names
- Use `UPPER_CASE` for constants and environment variables

## Testing

- Run contract tests: `pnpm run test:contracts`
- Run integration tests: `pnpm run test:core` (requires Docker)
- Run frontend tests: `pnpm --filter @tokentimer/dashboard test`
- Check dashboard accessibility: `pnpm test:accessibility` (requires Docker). See the [accessibility gate](.github/maintainers/accessibility-gate.md)

## Reporting Issues

- Use GitHub Issues for bug reports and feature requests
- Include steps to reproduce for bugs
- Check existing issues before opening a new one

## Security Issues

Please do **not** open public issues for security vulnerabilities. See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.

## License

By contributing, you agree that your contributions will be licensed under the same [AGPLv3 license](LICENSE) that covers the project. To keep the option of commercial dual-licensing (AGPLv3 + a separate commercial license) open, we may ask contributors to sign a contributor license agreement (CLA) granting Tokentimer Sàrl the rights needed to offer that commercial license.
