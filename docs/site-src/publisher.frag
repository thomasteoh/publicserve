<h1>Publish</h1>
<p class="lead">Upload one self-contained HTML file or a zip of a rendered site, from the browser or from CI.</p>

<h2>Prepare the output</h2>
<p>A single self-contained file works best. It has every script, style and image inlined, so it needs nothing from other websites.</p>
<table>
  <tr><th>Tool</th><th>Setting</th></tr>
  <tr><td>Quarto</td><td><code>format: html: embed-resources: true</code></td></tr>
  <tr><td>R Markdown</td><td><code>output: html_document: self_contained: true</code> (the default)</td></tr>
  <tr><td>pandoc</td><td><code>pandoc --embed-resources --standalone</code></td></tr>
  <tr><td>Jupyter</td><td><code>jupyter nbconvert --to html --embed-images</code>. If interactive charts load their library from a CDN, an org admin has to allow that host</td></tr>
</table>
<p>Multi-page sites also work: a Quarto website or book, a deck with its <code>_files/</code> folder, or a report with sibling assets. Zip the output folder. If the zip has one top-level folder, PublicServe strips it.</p>

<h3>Entry page</h3>
<p>PublicServe opens, in order: the entry point you name, the only <code>.html</code> file at the top level, or <code>index.html</code> at the top level. If there are several top-level HTML files and none is <code>index.html</code>, name one.</p>

<h3>Limits</h3>
<p>250 MB per upload and once unzipped, 2,000 files, folders up to 20 deep, and a zip may expand to at most 100 times its own size. Absolute paths, <code>..</code> and symlinks are rejected. These limits can't be changed by settings.</p>

<h3>Warnings at upload</h3>
<ul>
  <li><strong>Uses localStorage, sessionStorage or cookies.</strong> Reports run in a sandbox where those throw an error, so a script that uses them without a <code>try</code> stops partway. Some htmlwidgets and map tile caches do this.</li>
  <li><strong>Loads scripts or styles from another site.</strong> Blocked unless an org admin allows the host. Render self-contained to avoid it.</li>
  <li><strong>Opens links in a new tab.</strong> Blocked unless an org admin allows new windows. Links that open in the same frame still work.</li>
</ul>

<h2>Publish from the browser</h2>
<p>On a space page, fill in a title and slug and choose the file. The slug becomes part of the report's URL. A new report's first version is current straight away.</p>
<p>On a report page, open the versions panel to upload a new version. Untick <strong>Make current</strong> to publish a draft that readers don't see until you promote it.</p>

<h2>Publish from CI</h2>
<p>Ask an org admin for a publish token for your space, and store it as a CI secret.</p>
<h3>GitHub Actions</h3>
<pre><span class="k">- run</span>: quarto render report.qmd
<span class="k">- uses</span>: <span class="s">thomasteoh/publicserve/publish@v0.7.0</span>  <span class="c"># the release your server runs</span>
  <span class="k">with</span>:
    <span class="k">url</span>: <span class="s">https://reports.example.com</span>
    <span class="k">token</span>: <span class="s">${{ secrets.PUBLICSERVE_TOKEN }}</span>
    <span class="k">slug</span>: <span class="s">q3-board-pack</span>
    <span class="k">file</span>: <span class="s">report.html</span>
    <span class="k">title</span>: <span class="s">Q3 board pack</span></pre>
<p>Pin the action to the release tag your server runs, or to a commit SHA. It handles your token, so it shouldn't follow a branch that can change under you. Titles and messages in any language are sent percent-encoded.</p>
<p>Set <code>promote: false</code> to publish drafts from pull requests, or <code>notify: true</code> with an optional <code>message</code> to email every reader. The step outputs <code>version-id</code> and <code>url</code>, turns upload warnings into annotations, and fails the job if publishing fails.</p>
<h3>Anything else</h3>
<pre>curl -fsS -X POST "$PUBLICSERVE_URL/api/v1/reports/q3-board-pack/versions" \
  -H "Authorization: Bearer $PUBLICSERVE_TOKEN" \
  -H "Content-Type: text/html" \
  -H "X-PublicServe-Title: Q3 board pack" \
  -H "X-PublicServe-Promote: true" \
  --data-binary @report.html</pre>
<table>
  <tr><th>Header</th><th>Purpose</th></tr>
  <tr><td><code>Content-Type</code></td><td><code>text/html</code> or <code>application/zip</code></td></tr>
  <tr><td><code>X-PublicServe-Title</code></td><td>Title, used when the slug is new. Send it as UTF-8, or percent-encoded in <code>X-PublicServe-Title-Encoded</code>. The same <code>-Encoded</code> form works for the entry page and message</td></tr>
  <tr><td><code>X-PublicServe-Promote</code></td><td><code>true</code> makes this version current. A new report's first version is always current</td></tr>
  <tr><td><code>X-PublicServe-Entrypoint</code></td><td>Entry page inside a zip</td></tr>
  <tr><td><code>X-PublicServe-Notify</code></td><td><code>true</code> emails everyone who can read the report</td></tr>
  <tr><td><code>X-PublicServe-Message</code></td><td>Message for that email, up to 1,000 characters</td></tr>
</table>
<p>A <code>201</code> response returns JSON with <code>version_id</code>, <code>url</code>, <code>entrypoint</code>, <code>file_count</code>, <code>current</code> and <code>warnings</code>. Errors return JSON with an <code>error</code> message. Each token is limited to 60 publishes a minute.</p>

<h2>Publish from a bucket</h2>
<p>If your pipeline already writes output to S3 or Azure, an org admin can set up a <a href="admin.html">source</a> to pick reports up from there. Lay the output out as one folder per report, or one HTML file per report. To set a folder's title, address or entry page, add a <code>publicserve.yaml</code> to it:</p>
<pre><span class="k">title</span>: <span class="s">Ward 7 safety, November</span>
<span class="k">slug</span>: <span class="s">ward-7-safety</span>
<span class="k">entrypoint</span>: <span class="s">index.html</span></pre>
<p>Every line is optional. Without a title, the folder name is used. To sync straight after your pipeline writes, call <code>POST /api/v1/sources/&lt;id&gt;/sync</code> with a <em>sync</em> token. It returns at once and the import runs in the background.</p>

<h2>Telling readers</h2>
<p>Readers can <strong>Follow</strong> a report or a whole space. They get an email whenever a version becomes current, whether it was just published or promoted later.</p>
<p>When you publish, tick <strong>Email everyone who can read it</strong> to tell all current readers, with an optional message. That's the replacement for attaching the file to an email. Either way, emails carry a link to the report, never its content, and PublicServe checks access when it sends, so someone who lost access in the meantime gets nothing. Emails go out within a minute.</p>

<h2>Versions</h2>
<ul>
  <li>Every upload is a new, unchangeable version. Readers see the current one, and can open older ones from the versions panel.</li>
  <li><strong>Make current</strong> on any version to roll back or forward.</li>
  <li>Managers can <strong>withdraw</strong> a version that isn't current. Its files are deleted, and the audit log keeps the record that it existed.</li>
  <li>Renaming a report's slug keeps the old one working, for links in emails and for CI pipelines still publishing to it.</li>
</ul>
