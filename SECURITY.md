# Security Policy

promptshield is a security tool, so we take reports about it seriously — including both
vulnerabilities in the project's own code (e.g. the API service) and reliable bypasses
that let a known attack pattern slip past detection undetected.

## Supported versions

promptshield is pre-1.0. Only the latest released version is supported with security
fixes.

## Reporting a vulnerability

**Please do not open a public GitHub issue for security reports.**

Instead, email **gurveensingh45@gmail.com** with:

- A description of the issue (vulnerability, or the exact input that produces an
  incorrect verdict and why that matters).
- Steps to reproduce, or a minimal proof-of-concept input/request.
- The affected version (e.g. `promptshield.__version__`) and how you're using it
  (library vs. API service).

This is a small, independently maintained project, so there's no formal SLA — but
reports will get a response as soon as possible, and credit will be given in the
release notes once a fix ships, unless you'd prefer to stay anonymous.

## Scope

In scope:
- Bugs in `promptshield.api` (e.g. auth bypass, injection into the service itself).
- Detection bypasses for the attack categories already listed in the README that are
  reliable and not already called out under "Limitations".

Out of scope (please use regular issues instead):
- General false positives/negatives on edge cases the README already documents as
  limitations (e.g. non-English attacks, novel phrasing).
- Feature requests for new detection categories.
