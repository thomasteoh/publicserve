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
  <tr><td><code>PUBLICSERVE_BOOTSTRAP_ADMIN_EMAIL</code></td><td>first start</td><td>The only address that can sign in before the first platform admin exists. Ignored after that</td></tr>
  <tr><td><code>PUBLICSERVE_SMTP_URL</code></td><td>yes</td><td><code>smtps://user:pass@host:465</code>, or <code>smtp://…:587</code> for STARTTLS</td></tr>
  <tr><td><code>PUBLICSERVE_MAIL_FROM</code></td><td>yes</td><td>From address, such as <code>PublicServe &lt;reports@example.com&gt;</code></td></tr>
  <tr><td><code>PUBLICSERVE_DATA_DIR</code></td><td>no</td><td>Default <code>/data</code></td></tr>
  <tr><td><code>PUBLICSERVE_LISTEN</code></td><td>no</td><td>Default <code>0.0.0.0:8080</code></td></tr>
  <tr><td><code>PUBLICSERVE_TRUSTED_PROXIES</code></td><td>no</td><td>Comma-separated CIDRs whose <code>X-Forwarded-For</code> is believed. Set it whenever there's a reverse proxy: without it every visitor shares the proxy's address, so the sign-in rate limits apply to everyone at once, and the audit log records the proxy. The server logs a warning when it sees this</td></tr>
  <tr><td><code>PUBLICSERVE_AUDIT_IP</code></td><td>no</td><td><code>full</code> (default), <code>truncated</code> to /24 and /48, or <code>none</code></td></tr>
  <tr><td><code>PUBLICSERVE_CONTENT_ALLOWED_HOSTS</code></td><td>no</td><td>https origins every organisation's reports may load from. Org admins can add their own</td></tr>
  <tr><td><code>PUBLICSERVE_PLATFORM_AUDIT_RETENTION_DAYS</code></td><td>no</td><td>Days of platform audit history (sign-ins, admin changes) to keep. Default 730, at least 90, 0 keeps everything</td></tr>
  <tr><td><code>PUBLICSERVE_CONTENT_URL</code></td><td>no</td><td>A second origin that serves only report content. See below</td></tr>
  <tr><td><code>PUBLICSERVE_STORE</code></td><td>no</td><td>Where report files live: <code>s3://bucket/prefix</code> or <code>az://container/prefix</code>. Default is <code>content/</code> on the data volume</td></tr>
  <tr><td><code>PUBLICSERVE_SOURCE_ENDPOINTS</code></td><td>no</td><td>Extra S3 or Azure endpoints that sources may connect to, such as a MinIO server or a sovereign cloud. Without it, sources can only reach the public AWS and Azure endpoints</td></tr>
  <tr><td><code>PUBLICSERVE_OIDC</code></td><td>no</td><td>Sign-in providers to offer, such as <code>entra,google</code>. See below</td></tr>
  <tr><td><code>PUBLICSERVE_REQUIRE_MFA_PLATFORM_ADMINS</code></td><td>no</td><td><code>true</code> makes platform admins use two-step sign-in</td></tr>
  <tr><td><code>PUBLICSERVE_DEV</code></td><td>no</td><td>Allows <code>http://</code> and writes sign-in links to the log instead of sending them. Never in production</td></tr>
</table>

<h2>Deploy with Compose and Caddy</h2>
<pre><span class="c"># Generate the master key once and keep a copy somewhere safe.</span>
docker run --rm ghcr.io/thomasteoh/publicserve:0.7.0 gen-key &gt; master_key
chmod 600 master_key</pre>
<pre><span class="k">services</span>:
  <span class="k">publicserve</span>:
    <span class="k">image</span>: <span class="s">ghcr.io/thomasteoh/publicserve:0.7.0</span>  <span class="c"># pin a release; :edge follows main</span>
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

<h2>A separate domain for report content</h2>
<p>Reports always run sandboxed, so their scripts can't touch a reader's session. A second domain adds another layer: if a browser bug ever broke the sandbox, report code would find itself on a domain that has never held a PublicServe cookie.</p>
<p>Set <code>PUBLICSERVE_CONTENT_URL</code> to an origin on a <em>different site</em>, meaning a different registrable domain, not just a subdomain. <code>reports.example.com</code> with <code>example-reports.net</code> works. <code>reports.example.com</code> with <code>content.example.com</code> doesn't, because browsers treat subdomains of one site as the same site for cookies, and PublicServe refuses to start with it.</p>
<p>Point both names at the same container and have the proxy keep the <code>Host</code> header, which Caddy and nginx do by default. PublicServe serves report content only on the content domain and everything else only on the main one.</p>
<pre>caddy reverse-proxy --from reports.example.com --to publicserve:8080
caddy reverse-proxy --from example-reports.net --to publicserve:8080</pre>

<h2>Storing report files in S3 or Azure</h2>
<p>By default report files live on the data volume. To keep them in object storage instead, set <code>PUBLICSERVE_STORE</code>:</p>
<table>
  <tr><th>Store</th><th>Value</th><th>Credentials</th></tr>
  <tr><td>Amazon S3</td><td><code>s3://my-bucket/publicserve</code></td><td><code>AWS_ACCESS_KEY_ID</code>, <code>AWS_SECRET_ACCESS_KEY</code>, <code>AWS_REGION</code>, or the instance or task role</td></tr>
  <tr><td>S3-compatible (R2, MinIO, SeaweedFS)</td><td><code>s3://my-bucket/publicserve</code></td><td>As above, plus <code>AWS_ENDPOINT</code></td></tr>
  <tr><td>Azure Blob</td><td><code>az://my-container/publicserve</code></td><td><code>AZURE_STORAGE_ACCOUNT_NAME</code> with <code>AZURE_STORAGE_ACCOUNT_KEY</code>, a service principal, or managed identity</td></tr>
</table>
<p>The bucket only ever holds encrypted files, each organisation under its own key, so whoever runs the storage can't read reports. The database and the master key stay on your side. PublicServe needs read, write, list and delete on the prefix, and nothing else.</p>

<h3>Moving between stores</h3>
<ol>
  <li>Stop PublicServe, so nothing is uploaded mid-copy.</li>
  <li>Run <code>publicserve store-migrate --to s3://my-bucket/publicserve</code> with the target's credentials set. It copies every file and checks each size.</li>
  <li>Set <code>PUBLICSERVE_STORE</code> to the target and start PublicServe.</li>
  <li>Delete the old copy once you're satisfied. The command never deletes anything.</li>
</ol>

<h2>First sign-in</h2>
<p>Open <code>/login</code> and enter the bootstrap address. Your first sign-in makes you the platform admin, and from then on the bootstrap variable does nothing, even if every platform admin is later removed or disabled. To recover from that, run <code>publicserve add-platform-admin you@example.com</code> in the container. It makes that address a platform admin (creating the account if needed) and records it in the platform audit log.</p>

<h2>Backups</h2>
<p>Back up three things: the database, the report files, and the master key. The database lives on the volume, and so do the report files unless you've moved them to S3 or Azure, in which case use that service's own versioning or backup. The key must not live on the volume.</p>
<pre>docker compose exec publicserve publicserve backup /data/backup-$(date +%F).db
<span class="c"># then copy /data/backup-*.db and /data/content/ off the host</span></pre>
<p><code>backup</code> takes a consistent snapshot with <code>VACUUM INTO</code> while the server keeps running, and makes the file readable only by its owner. The snapshot isn't encrypted: it holds names, email addresses and the audit log, so store it encrypted. Report files are encrypted, so they're only as sensitive as wherever the master key is.</p>
<p>Restoring a database into a fresh container is safe. PublicServe only ever sweeps away uploads its own database recorded as unfinished, so files in the store that the restored database doesn't know about are left alone.</p>

<h2>Upgrades</h2>
<ol>
  <li>Back up as above.</li>
  <li>Change the image tag and restart. Database migrations run on start-up and only move forward.</li>
  <li>Check <code>/healthz</code>, then the background jobs table on the platform admin page.</li>
</ol>
<p>Downgrading to an older release after a migration isn't supported. Restore the backup instead.</p>

<h2>Signing in with Microsoft or Google</h2>
<p>People can sign in through any OpenID Connect provider as well as with email links. Providers sign people in to accounts that already exist; adding people still happens in PublicServe.</p>
<p>Register PublicServe with the provider as a web application with this redirect address, replacing <code>&lt;id&gt;</code> with the name you give the provider below:</p>
<pre>https://reports.example.com/auth/oidc/&lt;id&gt;/callback</pre>
<p>Then configure it:</p>
<pre>PUBLICSERVE_OIDC=entra,google

PUBLICSERVE_OIDC_ENTRA_LABEL=Microsoft
PUBLICSERVE_OIDC_ENTRA_ISSUER=https://login.microsoftonline.com/&lt;tenant-id&gt;/v2.0
PUBLICSERVE_OIDC_ENTRA_CLIENT_ID=...
PUBLICSERVE_OIDC_ENTRA_CLIENT_SECRET_FILE=/run/secrets/entra_secret
PUBLICSERVE_OIDC_ENTRA_TRUST_EMAIL=true
PUBLICSERVE_OIDC_ENTRA_ALLOWED_DOMAINS=example.com,example.org
PUBLICSERVE_OIDC_ENTRA_SATISFIES_MFA=true

PUBLICSERVE_OIDC_GOOGLE_LABEL=Google
PUBLICSERVE_OIDC_GOOGLE_ISSUER=https://accounts.google.com
PUBLICSERVE_OIDC_GOOGLE_CLIENT_ID=...
PUBLICSERVE_OIDC_GOOGLE_CLIENT_SECRET_FILE=/run/secrets/google_secret</pre>
<p>The first time someone signs in through a provider, PublicServe matches them to their account by email, but only if the provider says the email is verified. After that it recognises them by the provider's own id for them, so a later email change at the provider doesn't matter.</p>
<p>Platform admins, and anyone who has set up an authenticator app, aren't matched by email. They sign in with an email link once and choose <strong>Link</strong> under <strong>Sign-in providers</strong> on their account page. Whoever administers a provider's directory can put any address on an account there, so the accounts that matter most don't take its word for it. The very first sign-in to a new instance also has to use an email link.</p>
<ul>
  <li><code>_ALLOWED_DOMAINS</code> lists the email domains the provider may vouch for. Addresses in other domains aren't matched.</li>
  <li><code>_TRUST_EMAIL</code> accepts the email without the provider's verified flag. Microsoft Entra doesn't send that flag, so set it for Entra, and only for a single tenant you control. It requires <code>_ALLOWED_DOMAINS</code> with the domains that tenant owns. PublicServe refuses <code>common</code> and <code>organizations</code> issuers.</li>
  <li><code>_SATISFIES_MFA</code> treats a sign-in through that provider as having passed two-step sign-in, for people who haven't set up an authenticator app in PublicServe. Set it only if the provider enforces its own second factor, for example through Entra Conditional Access.</li>
</ul>

<h2>Rotating the master key</h2>
<p>Rotate the master key if it may have been exposed, or on whatever schedule your policy sets.</p>
<ol>
  <li>Generate a new key with <code>publicserve gen-key</code> and back it up.</li>
  <li>Stop PublicServe and back up the database. <code>rotate-keys</code> refuses to run while the server holds the data directory.</li>
  <li>Run <code>publicserve rotate-keys</code> with <code>PUBLICSERVE_MASTER_KEY</code> set to the new key and <code>PUBLICSERVE_MASTER_KEY_PREVIOUS</code> set to the current one.</li>
  <li>Start PublicServe with the new key. The previous key isn't needed any more.</li>
</ol>
<p>The command works in one transaction. It rewraps every organisation's key, reseals everyone's authenticator-app secrets, and keeps the old key version's signing keys inside the database, wrapped under the new key. API tokens, share links and the whole audit history keep working and keep verifying. Report files aren't re-encrypted: their keys are random per organisation and are now wrapped only under the new master key. Rotation protects everything from then on, but if an old key and a copy of the database were both exposed, treat the content in that copy as exposed. Readers with a report open need to reload it. If <code>PUBLICSERVE_MASTER_KEY_PREVIOUS</code> isn't the current key, nothing changes and the command says so. If the old key may have been exposed, add <code>--revoke-old</code>: every API token and share link made under it or an earlier key stops working, and their owners need new ones. The audit history still verifies.</p>

<h2>Health, logs and jobs</h2>
<ul>
  <li><code>GET /healthz</code> returns 200 when the database answers and the job scheduler has looked for work in the last five minutes. The image's <code>HEALTHCHECK</code> runs <code>publicserve healthcheck</code>.</li>
  <li>The server holds a lock file, <code>publicserve.lock</code>, in the data directory. A second server on the same directory refuses to start, as do <code>rotate-keys</code> and <code>store-migrate</code> while a server runs. The lock needs a local filesystem; don't share the data directory over NFS.</li>
  <li>Command-line tools (<code>backup</code>, <code>audit-verify</code>, <code>rotate-keys</code>, <code>add-platform-admin</code>) never create or upgrade a database. A wrong <code>PUBLICSERVE_DATA_DIR</code> is an error, and a database from another version is refused until the matching server has started on it.</li>
  <li>Logs are JSON lines on stdout. Every response carries an <code>x-request-id</code> header, and error pages show the same id, so a user's screenshot leads you straight to the log line.</li>
  <li>Background jobs run on their own: housekeeping hourly; email notifications and source syncs every minute; audit verification, retention and the daily digest once a day. Each runs in its own task with a time limit, so a slow mail server doesn't hold up the others, and never twice at once. <strong>Run now</strong> on the platform admin page queues a job for the scheduler. The page shows each job's last result, and a failed verification puts a warning at the top.</li>
  <li>Update notifications that fail are retried with growing gaps for about a day. Any still undelivered after that show as a warning on the platform admin page.</li>
</ul>

<h2>Verifying the audit log</h2>
<pre>docker compose exec publicserve publicserve audit-verify
<span class="c"># ok      platform (412 events)</span>
<span class="c"># ok      01M8H3... (2210 events)</span></pre>
<p>It also checks that each chain ends where its recorded head says, that every organisation has a chain, and that no retired key signed events after its successor. An org's exported log verifies with the same command and <code>--file export.jsonl</code>, given the master key in the environment.</p>
<p>The daily digest emails give a chain, an event number and a fingerprint. To confirm the log still holds that event unchanged:</p>
<pre>docker compose exec publicserve publicserve audit-verify --expect 01M8H3...:2210:9f1c2a...
<span class="c"># ok      01M8H3... still holds event 2210 with that fingerprint</span></pre>
<p>Org admins can do the same check themselves on their audit page. Keep the digest emails: they're what catches a log cut back by someone with access to the database.</p>
