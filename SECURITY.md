# Security boundaries

RepoRisk serves a single local user at 127.0.0.1:8765. It does not defend against a malicious process running as that same OS user. Do not expose it through a public tunnel or reverse proxy without a separate authenticated isolation design.

Public GitHub URLs and relative scope are validated; files are fetched only from api.github.com without following arbitrary redirects. Blob hashes are checked. Symlinks/submodules, oversized scope and incomplete trees cannot become complete scan results. The scanner receives argument lists without a shell and cannot run repository install/build scripts. Remote requirements includes are not followed.

State-changing browser requests require a local Origin and a session CSRF token. Sessions use HttpOnly/SameSite cookies and reset on application restart. Dashboard/export content is escaped and untrusted URL schemes are not linked. SQL is parameterized. Queue, network, subprocess and model-output work is bounded.

Advisories and model responses are untrusted. Models receive bounded public evidence only and have no tools or command authority. Model output cannot overwrite verified finding fields. Invalid schema/reference IDs are rejected, but valid output can still contain semantic mistakes requiring human review.

Credentials remain in the ignored .env file. Error text is redacted and provider error response bodies are not displayed. Hosted evidence is processed by your configured provider under its terms; use local Ollama if that is inappropriate.

For a newly identified RepoRisk security issue, coordinate privately with the maintainer rather than placing credentials or private data in a public issue. This repository is not yet published; no public reporting address is invented here.
