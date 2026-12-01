# Builds site/docs/*.html from the .frag bodies here: python3 docs/site-src/gen.py
import sys, os
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "..", "site", "docs")
PAGES = [("index.html","Overview"),("operator.html","Run it"),("admin.html","Administer"),("publisher.html","Publish")]
def page(fname, title, desc, body):
    nav = "\n".join(f'        <a href="{f}"{" class=\"here\"" if f==fname else ""}>{t}</a>' for f,t in PAGES)
    return f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · PublicServe docs</title>
<meta name="description" content="{desc}">
<meta name="referrer" content="no-referrer">
<link rel="icon" href="../img/mark.svg" type="image/svg+xml">
<link rel="stylesheet" href="../style.css">
</head>
<body>

<header class="nav">
  <div class="wrap">
    <a class="brand" href="../"><img src="../img/mark.svg" alt=""> PublicServe</a>
    <nav>
      <a href="../#how">How it works</a>
      <a href="../#features">Features</a>
      <a href="../security.html">Security</a>
      <a href="./">Docs</a>
      <a class="btn-sm" href="https://github.com/thomasteoh/publicserve">GitHub</a>
    </nav>
  </div>
</header>

<div class="docs">
  <aside>
    <nav>
      <strong>Docs</strong>
{nav}
      <strong>More</strong>
      <a href="../security.html">Security model</a>
      <a href="https://github.com/thomasteoh/publicserve/blob/main/docs/audit-events.md">Audit events</a>
      <a href="https://github.com/thomasteoh/publicserve/blob/main/PRD.md">Product requirements</a>
    </nav>
  </aside>
  <article>
{body}
  </article>
</div>

<footer>
  <div class="wrap">
    <a class="brand" href="../"><img src="../img/mark.svg" alt="" width="24" height="24"> PublicServe</a>
    <span>Open source under the MIT licence.</span>
    <div class="links">
      <a href="../security.html">Security</a>
      <a href="https://github.com/thomasteoh/publicserve">GitHub</a>
    </div>
  </div>
</footer>

</body>
</html>
'''
for fname, title, desc, bodyfile in [
    ("index.html","Overview","How PublicServe is organised and where to start, by role.","index"),
    ("operator.html","Run it","Deploy, configure, back up and upgrade a PublicServe instance.","operator"),
    ("admin.html","Administer","Platform and organisation administration in PublicServe.","admin"),
    ("publisher.html","Publish","Prepare reports and publish them from a browser or CI.","publisher"),
]:
    body = open(os.path.join(HERE, f"{bodyfile}.frag")).read()
    open(os.path.join(OUT, fname), "w").write(page(fname, title, desc, body))
print("ok")
