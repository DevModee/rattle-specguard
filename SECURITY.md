# Security Policy

## Supported versions

The latest `0.x` release line on `main` receives security fixes.

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories on this repository instead of opening a public issue. Include a minimal reproduction file or diff, the version or commit SHA tested, and the expected versus actual finding output.

`rattle-specguard` executes arbitrary commands only when the user explicitly supplies `mutate --cmd`. Treat untrusted verifier command strings carefully and avoid passing untrusted pull request content directly into shell command arguments.
