<h1>Administer</h1>
<p class="lead">Two kinds of admin. Platform admins run the instance and its organisations. Org admins run everything inside one organisation.</p>

<h2>Platform admins</h2>
<p>The first platform admin is the bootstrap address. Add others on the platform admin page. You can't remove yourself, and PublicServe refuses any removal or disabling that would leave no platform admin who can sign in.</p>
<h3>Create an organisation</h3>
<p>Give it a name, a URL slug and the email of its first admin. They get an invitation email and become an org admin when they first sign in. An org must always have at least one admin, so you can't remove the last one; invite a replacement first.</p>
<h3>What you can and can't see</h3>
<p>You see each organisation's name, status, member count and admins. You can't see its spaces, reports, ordinary members or audit log. If you need to read an org's reports, ask one of its admins to add you as a member. That addition is recorded in the org's own audit log, so the org can see it happened.</p>
<p>You can add further admins to an organisation, but not yourself or another platform admin, and not someone who's already a member (their admins change roles). When you add one, the existing admins get an email saying who did it.</p>
<h3>Delete an organisation</h3>
<p>Scheduling deletion gives a 14-day grace period. The organisation's admins are emailed and see a warning on its page, so they can export the audit log. You can cancel at any time before then. When the period ends, PublicServe removes the organisation's reports, its encryption key and its audit log, and keeps a record of the deletion in the platform audit log. Because the encryption key goes, backups of its report files become unreadable once every database backup from before the deletion has expired, since those still hold the key.</p>

<h3>Erase a person</h3>
<p>From <strong>Find a user</strong>, <strong>Erase</strong> removes someone's email, name, memberships, shares, sessions, authenticator, recovery codes and sign-in provider links. Each organisation they belonged to records the removal in its own audit log, and an erased account can't be re-enabled. Their past actions stay in organisations' audit logs until retention removes them, because those records exist to show what happened. People can also download their own data and delete their account from their account page.</p>

<h3>Reset someone's two-step sign-in</h3>
<p>If someone loses the phone with their authenticator app and has no recovery codes left, look them up under <strong>Find a user</strong> and choose <strong>Reset two-step sign-in</strong>. It removes their authenticator and recovery codes and signs them out. Confirm who's asking before you do it, since this is how an attacker would try to get past the second step.</p>

<h3>Suspend an organisation</h3>
<p>Suspending blocks its members from it and stops its tokens publishing. Nothing is deleted, and reactivating restores everything.</p>
<h3>Disable a person</h3>
<p>Look someone up by their exact email under <strong>Find a user</strong>. Disabling signs them out everywhere and blocks sign-in, while keeping their memberships for if you re-enable them. There's deliberately no list of every user on the instance.</p>
<h3>Background jobs and the platform audit log</h3>
<p>The platform admin page lists each background job's last run and result, with a button to run one now. The platform audit log records sign-ins, organisation changes and platform admin actions.</p>

<h2>Org admins</h2>
<h3>Members and roles</h3>
<table>
  <tr><th>Org role</th><th>Can</th></tr>
  <tr><td>admin</td><td>Everything in the org: members, spaces, tokens, settings, audit log, and every space's content</td></tr>
  <tr><td>member</td><td>See only the spaces they've been added to, with the role they have there</td></tr>
  <tr><td>auditor</td><td>Read and export the audit log. Can't see spaces or content</td></tr>
</table>
<p>Adding someone sends them an invitation email. They accept by signing in. Removing a member, or making them an auditor, takes them out of every space and ends any reports shared with them in the org, from their next request. Admins who are disabled don't count towards the org's last admin.</p>

<h3>Spaces</h3>
<p>Spaces are closed: only people you add, and org admins, know a space exists. Add org members to a space with one of three roles.</p>
<table>
  <tr><th>Space role</th><th>Read</th><th>Publish and promote</th><th>Rename, change slug, withdraw, archive</th><th>Manage members, share</th></tr>
  <tr><td>reader</td><td>✓</td><td></td><td></td><td></td></tr>
  <tr><td>publisher</td><td>✓</td><td>✓</td><td>rename only</td><td></td></tr>
  <tr><td>manager</td><td>✓</td><td>✓</td><td>✓</td><td>✓</td></tr>
</table>
<p>Org admins can also rename a space, delete one once it's empty, and move a report to another space. Before a move, PublicServe lists who will gain and lose access.</p>

<h3>API tokens</h3>
<p>Tokens let CI publish, or trigger a source sync, without a person signing in. Each one belongs to one space, expires within a year, and does only the one job it was made for. A stolen token can't read anything. The token is shown once, on the page where you create it. Revoke it from the same page; that takes effect on the next request.</p>

<h3>Settings: hosts report content may load from</h3>
<p>By default, reports can't load anything from other websites. That stops a report sending what it can see somewhere else, and stops a CDN learning who reads which report. If your reports load libraries from a CDN, list its origin here, one per line, such as <code>https://cdn.plot.ly</code>. Reports can also send requests to listed hosts, so keep the list short. Self-contained reports need nothing.</p>
<p>The same card has <strong>Reports may open new windows</strong>, off by default. Some reports open links in a new tab and need it. With it on, report code can also open any website and pass it whatever the report shows, so only turn it on if you trust everyone who publishes in the organisation. Turning it on is recorded as a high-severity change.</p>

<h3>Sign-in settings</h3>
<p>Under <strong>Settings → Sign-in</strong>:</p>
<ul>
  <li>Require org admins to use two-step sign-in with an authenticator app. Admins who haven't set it up are asked to the next time they use PublicServe, including you.</li>
  <li>Make sign-in links work only in the browser that asked for them. That stops a forwarded or intercepted link being used elsewhere, at the cost of people having to ask again if they request a link on a laptop and open the email on their phone.</li>
</ul>
<p>Anyone can turn on two-step sign-in for themselves from their account page, whatever the setting.</p>

<h3>Sharing</h3>
<p>Sharing gives access to a single report without adding someone to its space. Managers and org admins share from the report's versions panel. Publishers can't share, because granting access is a different act from publishing.</p>
<p>Two kinds:</p>
<ul>
  <li><strong>Share with a person.</strong> Name them by email, with an optional expiry. They sign in like anyone else and see the report under <em>Shared with you</em>. Archiving the report or revoking the share ends their access on their next request.</li>
  <li><strong>Share link.</strong> Anyone holding the link can read the report until it expires. Links can have a passcode (at least eight characters, sent separately), a view limit, and can be pinned to the current version. A view is one opening of the link, however many pages of the report the reader then moves through. A view is recorded against the link and the reader's IP address, not a person, so prefer sharing with a person when you need to know who read it.</li>
</ul>
<p>Both are off until you turn them on under <strong>Settings → Sharing</strong>:</p>
<table>
  <tr><th>Setting</th><th>Default</th></tr>
  <tr><td>Allow sharing with people outside the organisation</td><td>off. Org members can always be shared with</td></tr>
  <tr><td>Limit outside people to these email domains</td><td>any domain</td></tr>
  <tr><td>Allow share links</td><td>off</td></tr>
  <tr><td>Longest a share link can last</td><td>30 days, at most 365</td></tr>
  <tr><td>Require a passcode on every link</td><td>off</td></tr>
</table>
<p>Turning a setting off stops new shares but leaves existing ones working, so it doesn't break a review in progress. The settings page shows how many shares are live, with buttons to revoke every grant or every link at once.</p>

<h3>Sources: picking up reports automatically</h3>
<p>If a team's pipeline already writes rendered reports to an S3 bucket or Azure container, a source imports them without changing the pipeline. Find it under <strong>Sources</strong> on the organisation page.</p>
<ul>
  <li>Name the bucket or container, an optional folder inside it, and the space to import into.</li>
  <li>Choose a layout. Either each report has its own folder (a rendered site, or a single HTML file), or every report is an HTML file in one folder. The folder or file name becomes the report's address.</li>
  <li>Choose how often to check: only when asked, every hour, or every day. A pipeline can also trigger a sync with an API token of the <em>sync</em> type.</li>
  <li>Decide whether updates become current straight away, or arrive as drafts for someone to check and promote.</li>
</ul>
<p>Give the source keys that can only list and read that location. PublicServe tests them before saving, stores them encrypted, and never shows them again. Sources can't use the server's own cloud identity. Unchanged reports are skipped, so a sync that finds nothing new imports nothing. Each run's results, including anything that failed and why, are on the source's page. An item that failed isn't downloaded again until something in it changes. A run imports at most 200 changed items; any more wait for the next run.</p>
<p>A source only ever publishes to reports it created. Once an item has published, it keeps updating that report even if someone renames or moves it. If an item's slug would land on a report someone published by hand, or on one another item already uses, the item fails with a message saying so, and the existing report is left alone.</p>
<p>Imported reports are copies. PublicServe serves them itself, with the same access control and audit as any other report, and deleting a source leaves its reports in place.</p>

<h3>Seeing who can read a report</h3>
<p>Managers and org admins see a <strong>Who can read this right now</strong> table on each report's versions panel: org admins, space members with their role, people it's shared with and when that ends, and any live share links with how many views are left. It comes from the same rules PublicServe enforces, so it can't disagree with what actually happens.</p>

<h3>Keeping and removing old versions</h3>
<p>Under <strong>Space settings</strong>, an org admin can keep only the newest so many versions of each report, or only versions from the last so many days. A daily job withdraws the rest and records each one. The current version is always kept.</p>

<h3>The audit log</h3>
<p>Every sign-in to your org, membership change, publish, setting change and report view is recorded, chained to the event before it with an HMAC. Export it as JSON Lines from the audit page. Reading and exporting the log are recorded too.</p>
<p>Under <strong>Settings → Records</strong> you choose how long to keep it: at least 90 days, two years by default, or forever. Before a daily job removes older events, it adds a signed checkpoint, so the shortened log still verifies end to end. The same page turns the daily digest on or off. The digest is an email to org admins summarising the last day's activity with a fingerprint of the latest audit event. Kept in your mailboxes, those fingerprints make it hard to rewrite the log without anyone noticing.</p>
<p>The full list of events is in <a href="https://github.com/thomasteoh/publicserve/blob/main/docs/audit-events.md">audit-events.md</a>.</p>
