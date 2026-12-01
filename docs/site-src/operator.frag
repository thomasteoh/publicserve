<h1>Run it</h1>
<p class="lead">PublicServe is one container with one volume. It needs a reverse proxy for TLS and an SMTP server for sign-in emails.</p>

<h2>Requirements</h2>
<ul>
  <li>Docker, Podman or Kubernetes. The image is <code>ghcr.io/thomasteoh/publicserve</code> for amd64 and arm64.</li>
  <li>A hostname with TLS in front of the container. Session cookies use the <code>__Host-</code> prefix, which browsers only accept over HTTPS.</li>
  <li>An SMTP server, including Microsoft 365, Google Workspace, Amazon SES or Postmark SMTP relays.</li>
  <li>Somewhere to keep the master key that isn't the data volume.</li>
</ul>

<h2>Image tags</h2>
<table>
  <tr><th>Tag</th><th>Meaning</th></tr>
  <tr><td><code>X.Y.Z</code></td><td>A release. Pin this in production</td></tr>
  <tr><td><code>X.Y</code>, <code>latest</code></td><td>The newest release in that line, or overall</td></tr>
  <tr><td><code>edge</code></td><td>The current <code>main</code> branch</td></tr>
</table>
<p>The image is a static binary on <code>distroless/static</code>. It runs as UID 65532, writes only to <code>/data</code>, and works with a read-only root filesystem.</p>

<h2>Configuration</h2>
<p>Every value can also be read from a file by appending <code>_FILE</code> to the name, for Docker and Kubernetes secrets.</p>
<table>
  <tr><th>Variable</th><th>Required</th><th>Purpose</th></tr>
  <tr><td><code>PUBLICSERVE_BASE_URL</code></td><td>yes</td><td>The public <code>https://</code> URL</td></tr>
  <tr><td><code>PUBLICSERVE_MASTER_KEY</code></td><td>yes</td><td>32 random bytes, base64. Generate with <code>publicserve gen-key</code></td></tr>
  <tr><td><code>PUBLICSERVE_BOOTSTRAP_ADMIN_EMAIL</code></td><td>first start</td><td>The only address that can sign in while no platform admin exists</td></tr>
  <tr><td><code>PUBLICSERVE_SMTP_URL</code></td><td>yes</td><td><code>smtps://user:pass@host:465</code>, or <code>smtp://…:587</code> for STARTTLS</td></tr>
  <tr><td><code>PUBLICSERVE_MAIL_FROM</code></td><td>yes</td><td>From address, such as <code>PublicServe &lt;reports@example.com&gt;</code></td></tr>
  <tr><td><code>PUBLICSERVE_DATA_DIR</code></td><td>no</td><td>Default <code>/data</code></td></tr>
  <tr><td><code>PUBLICSERVE_LISTEN</code></td><td>no</td><td>Default <code>0.0.0.0:8080</code></td></tr>
  <tr><td><code>PUBLICSERVE_TRUSTED_PROXIES</code></td><td>no</td><td>Comma-separated CIDRs whose <code>X-Forwarded-For</code> is believed. Without it, the audit log records the proxy's address</td></tr>
  <tr><td><code>PUBLICSERVE_AUDIT_IP</code></td><td>no</td><td><code>full</code> (default), <code>truncated</code> to /24 and /48, or <code>none</code></td></tr>
  <tr><td><code>PUBLICSERVE_CONTENT_ALLOWED_HOSTS</code></td><td>no</td><td>https origins every organisation's reports may load from. Org admins can add their own</td></tr>
  <tr><td><code>PUBLICSERVE_DEV</code></td><td>no</td><td>Allows <code>http://</code> and writes sign-in links to the log instead of sending them. Never in production</td></tr>
</table>

<h2>Deploy with Compose and Caddy</h2>
<pre><span class="c"># Generate the master key once and keep a copy somewhere safe.</span>
docker run --rm ghcr.io/thomasteoh/publicserve:edge gen-key &gt; master_key
chmod 600 master_key</pre>
<pre><span class="k">services</span>:
  <span class="k">publicserve</span>:
    <span class="k">image</span>: <span class="s">ghcr.io/thomasteoh/publicserve:edge</span>
    <span class="k">read_only</span>: <span class="s">true</span>
    <span class="k">restart</span>: <span class="s">unless-stopped</span>
    <span class="k">environment</span>:
      <span class="k">PUBLICSERVE_BASE_URL</span>: <span class="s">https://reports.example.com</span>
      <span class="k">PUBLICSERVE_MASTER_KEY_FILE</span>: <span class="s">/run/secrets/master_key</span>
      <span class="k">PUBLICSERVE_BOOTSTRAP_ADMIN_EMAIL</span>: <span class="s">you@example.com</span>
      <span class="k">PUBLICSERVE_SMTP_URL_FILE</span>: <span class="s">/run/secrets/smtp_url</span>
      <span class="k">PUBLICSERVE_MAIL_FROM</span>: <span class="s">PublicServe &lt;reports@example.com&gt;</span>
      <span class="k">PUBLICSERVE_TRUSTED_PROXIES</span>: <span class="s">172.16.0.0/12</span>
    <span class="k">volumes</span>: [<span class="s">publicserve:/data</span>]
    <span class="k">secrets</span>: [<span class="s">master_key</span>, <span class="s">smtp_url</span>]
  <span class="k">caddy</span>:
    <span class="k">image</span>: <span class="s">caddy:2</span>
    <span class="k">restart</span>: <span class="s">unless-stopped</span>
    <span class="k">command</span>: <span class="s">caddy reverse-proxy --from reports.example.com --to publicserve:8080</span>
    <span class="k">ports</span>: [<span class="s">"80:80"</span>, <span class="s">"443:443"</span>]
    <span class="k">volumes</span>: [<span class="s">caddy:/data</span>]
<span class="k">volumes</span>: { <span class="k">publicserve</span>: {}, <span class="k">caddy</span>: {} }
<span class="k">secrets</span>:
  <span class="k">master_key</span>: { <span class="k">file</span>: <span class="s">./master_key</span> }
  <span class="k">smtp_url</span>: { <span class="k">file</span>: <span class="s">./smtp_url</span> }</pre>
<p>Uploads can be up to 250 MB. If your proxy limits request bodies, raise the limit on <code>/o/</code> and <code>/api/v1/</code> paths. Caddy has no limit by default; nginx needs <code>client_max_body_size 260m;</code>.</p>

<h2>First sign-in</h2>
<p>Open <code>/login</code> and enter the bootstrap address. Your first sign-in makes you the platform admin, and from then on the bootstrap variable does nothing. If every platform admin is later removed or disabled, the bootstrap address can sign in again to recover.</p>

<h2>Backups</h2>
<p>Back up three things: the database, the <code>content/</code> directory, and the master key. The first two live on the volume. The key must not.</p>
<pre>docker compose exec publicserve publicserve backup /data/backup-$(date +%F).db
<span class="c"># then copy /data/backup-*.db and /data/content/ off the host</span></pre>
<p><code>backup</code> takes a consistent snapshot with <code>VACUUM INTO</code> while the server keeps running. Report files are encrypted, so a backup is only as sensitive as wherever the master key is. Without the key, nobody can decrypt the backup, including you.</p>

<h2>Upgrades</h2>
<ol>
  <li>Back up as above.</li>
  <li>Change the image tag and restart. Database migrations run on start-up and only move forward.</li>
  <li>Check <code>/healthz</code>, then the background jobs table on the platform admin page.</li>
</ol>
<p>Downgrading to an older release after a migration isn't supported. Restore the backup instead.</p>

<h2>Health, logs and jobs</h2>
<ul>
  <li><code>GET /healthz</code> returns 200 when the database answers. The image's <code>HEALTHCHECK</code> runs <code>publicserve healthcheck</code>.</li>
  <li>Logs are JSON lines on stdout. Every response carries an <code>x-request-id</code> header, and error pages show the same id, so a user's screenshot leads you straight to the log line.</li>
  <li>Housekeeping runs hourly and audit verification daily. The platform admin page shows their last results, and a failed verification puts a warning at the top.</li>
</ul>

<h2>Verifying the audit log</h2>
<pre>docker compose exec publicserve publicserve audit-verify
<span class="c"># ok      platform (412 events)</span>
<span class="c"># ok      01M8H3... (2210 events)</span></pre>
<p>An org's exported log verifies offline with the same command and <code>--file export.jsonl</code>, given the master key.</p>
