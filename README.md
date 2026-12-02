# PublicServe

Self-hosted portal for HTML reports. Publish rendered Quarto, pandoc or notebook output, control who reads it, and keep a tamper-evident record of every read.

Website and docs: https://thomasteoh.github.io/publicserve/

One Rust binary in a 12 MB static distroless image. SQLite and encrypted report files live on one volume. `PRD.md` governs scope.

## Run it

```sh
docker run -d --name publicserve -p 8080:8080 -v publicserve:/data \
  -e PUBLICSERVE_BASE_URL=https://reports.example.com \
  -e PUBLICSERVE_MASTER_KEY="$(docker run --rm ghcr.io/OWNER/publicserve gen-key)" \
  -e PUBLICSERVE_BOOTSTRAP_ADMIN_EMAIL=you@example.com \
  -e PUBLICSERVE_SMTP_URL='smtps://user:pass@smtp.example.com:465' \
  -e PUBLICSERVE_MAIL_FROM='PublicServe <reports@example.com>' \
  -e PUBLICSERVE_TRUSTED_PROXIES=172.16.0.0/12 \
  ghcr.io/OWNER/publicserve:latest
```

Put it behind a TLS reverse proxy, and set `PUBLICSERVE_TRUSTED_PROXIES` to the proxy's address range. Without it every visitor shares the proxy's address, and its sign-in rate limits, and the server logs a warning saying so. Keep the master key somewhere other than the volume: lose it and the content is unreadable. Every variable also accepts `NAME_FILE` for Docker or Kubernetes secrets. The full list is in PRD section 4.

Sign in at `/login` with the bootstrap address. You become platform admin. Create an organisation and name its first admin, who then adds members, creates spaces and issues publish tokens.

For local development use `PUBLICSERVE_DEV=1` with an `http://` base URL. Sign-in links go to the log instead of email.

## Publish from CI

An org admin creates a token on the organisation's **Publish tokens** page. The token is tied to one space.

```sh
curl -fsS -X POST "$PUBLICSERVE_URL/api/v1/reports/q3-board-pack/versions" \
  -H "Authorization: Bearer $PUBLICSERVE_TOKEN" \
  -H "Content-Type: text/html" \
  -H "X-PublicServe-Title: Q3 board pack" \
  -H "X-PublicServe-Promote: true" \
  --data-binary @_output/report.html
```

Or use the GitHub Action:

```yaml
# Pin to the release tag that matches your server, or a commit SHA: the
# action handles your token, so don't follow a moving branch.
- uses: thomasteoh/publicserve/publish@v0.7.0
  with:
    url: https://reports.example.com
    token: ${{ secrets.PUBLICSERVE_TOKEN }}
    slug: q3-board-pack
    file: report.html
    title: Q3 board pack
```

Send `application/zip` for a multi-file site. Self-contained output (`embed-resources: true` in Quarto) works best.

## Security model in brief

- Reports run in a sandboxed iframe with an opaque origin. Their script can't read the session, call the app or contact other hosts. `e2e/sandbox-probe.js` checks this in Chromium.
- Report files are authorised by a short-lived capability in the URL, re-checked against current permissions on every request.
- Report files are encrypted per organisation with AES-256-GCM. Platform admins manage organisations but can't see inside them.
- Every change and every report view is written to an HMAC-chained audit log in the same transaction. `publicserve audit-verify` checks the chains; org admins can export them and check the daily digest fingerprints against the log.

## Commands

| Command | Does |
|---|---|
| `publicserve serve` | Run the server (default) |
| `publicserve gen-key` | Print a new master key |
| `publicserve audit-verify [--file export.jsonl]` | Verify audit chains in the database or an export |
| `publicserve backup /data/backup.db` | Consistent SQLite snapshot. Back it up with `content/` |
| `publicserve healthcheck` | Used by the image's `HEALTHCHECK` |

## Develop

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

CI runs fmt, clippy, tests, `cargo deny`, the S3 and Azure store tests, a browser sandbox probe and a container smoke test. Pushing to `main` publishes `:edge` to GHCR, and a `vX.Y.Z` tag publishes `:X.Y.Z`, `:X.Y` and `:latest`, each only after that suite passes and a Trivy scan of every architecture, with SBOM and provenance attestations. Bump `version` in `Cargo.toml` before tagging; the release checks they match.
