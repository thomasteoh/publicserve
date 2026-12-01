<h1>Documentation</h1>
<p class="lead">PublicServe hosts rendered HTML reports for the people allowed to read them, and records every read. These pages cover running it, administering it and publishing to it.</p>

<h2>How it's organised</h2>
<pre>Platform                 run by the operator and platform admins
└── Organisation         a tenant: its own members, encryption key and audit log
    └── Space            closed by default; only people you add can see it
        └── Report       has a slug, a title and a current version
            └── Version  an immutable set of files, one of them the entry page</pre>
<p>A <strong>platform admin</strong> creates organisations and names their admins, but can't see inside them. An <strong>org admin</strong> manages members, spaces and publish tokens. Inside a space, <strong>managers</strong> run membership, <strong>publishers</strong> upload, and <strong>readers</strong> read. <strong>Auditors</strong> read the audit log and never the content.</p>

<h2>Where to start</h2>
<table>
  <tr><th>You are</th><th>Read</th></tr>
  <tr><td>Setting up an instance</td><td><a href="operator.html">Run it</a>: container, configuration, reverse proxy, backups, upgrades</td></tr>
  <tr><td>A platform or organisation admin</td><td><a href="admin.html">Administer</a>: organisations, members, spaces, tokens, audit</td></tr>
  <tr><td>Producing reports</td><td><a href="publisher.html">Publish</a>: preparing output, uploading, CI</td></tr>
  <tr><td>Reading reports</td><td>The questions below</td></tr>
</table>

<h2>For readers</h2>
<h3>How do I sign in?</h3>
<p>Enter your email on the sign-in page. If you've been given access, a link arrives within a minute. It works once, for 15 minutes. There's no password. If you don't get an email, check spam, then ask whoever invited you to check the address they used.</p>
<h3>Can I sign in with my work Microsoft or Google account?</h3>
<p>If your organisation has set it up, the sign-in page shows a button for it. Use the same email address your PublicServe account was created with the first time.</p>
<h3>What's two-step sign-in?</h3>
<p>After the email link or provider sign-in, PublicServe asks for a 6-digit code from an authenticator app on your phone. Turn it on from your account page; some organisations require it for admins. Keep your recovery codes safe: each one gets you in once if you lose your phone.</p>
<h3>The link says it didn't work</h3>
<p>Links expire after 15 minutes and can only be used once. Requesting a new link also cancels older ones. Request a fresh one and use the newest email.</p>
<h3>The link only works in the browser where I asked for it</h3>
<p>Some organisations require that, so a forwarded link can't be used by someone else. Request a new link from the browser you want to use.</p>
<h3>Someone shared a report with me</h3>
<p>If you were shared a report by email, sign in with that address and it's listed under <em>Shared with you</em>. You can only see that report, not the rest of the organisation.</p>
<p>If you were sent a share link, just open it. You may need a passcode, which the sender should give you separately. Links stop working when they expire, are revoked, or reach their view limit.</p>
<h3>How do I find out when a report changes?</h3>
<p>Press <strong>Follow</strong> on the report, or on its space to follow everything in it. You'll get an email when a new version goes live. Press <strong>Unfollow</strong> to stop.</p>
<h3>Part of a report doesn't work</h3>
<p>Reports run in a sandbox that stops them reading your session or sending data elsewhere. A report that relies on browser storage or loads code from another website can break in that sandbox. Tell the report's publisher; their upload will have shown a warning about it.</p>
<h3>What does PublicServe know about me, and can I delete it?</h3>
<p>Your account page has a link to download everything PublicServe holds about you, and a button to delete your account. Deleting removes your email, name, memberships and access. Records of what you did stay in the organisations' audit logs until their retention period ends, because those records exist to show who did what.</p>
<h3>Who can see that I opened a report?</h3>
<p>Each time you open a report, the organisation's audit log records your account, the time and your IP address. Org admins and auditors can read that log. If you opened it through a share link, the log records the link and your IP address instead of an account.</p>
