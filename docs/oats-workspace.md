# This repository in an OATS workspace

The aweb maintainers run their agents on [OATS](https://github.com/awebai/oats)
workspace model v2. This repository is a **member** of an OATS workspace that is
hosted in another repository. `oats-membership.yaml` at the root names that
host and completes the membership handshake. The workspace declaration
(members, pinned packages, teams, defaults and knowledge stores) and the
deployment runbooks live with the host, not here.

What this repository contributes to the workspace lives here:

| Path | What it is |
|---|---|
| `oats-package/` | The package `aweb.team`, a draft: the souls and the rules of a shared team, for a product of more than one person. An organisation's file names one full commit of it. `docs/team/README.md` says what the set is. |
| `knowledge/` | The aweb knowledge base (id `aweb-oss-knowledge`), owned by the id in `knowledge/okf-base.json`: one node for each soul that the maintainers had before this set. The nodes stay here to read. |

No soul of the package holds a `knowledge/` bundle: OATS refuses to spawn such a
soul.

## Public contributors

If you can read this repository but not the workspace host, OATS gives you the
standalone view (see
[The standalone case](https://github.com/awebai/oats/blob/main/docs/workspaces.md#the-standalone-case)
in the OATS documentation). It has the framework's own operational package.
The souls of `oats-package/` are not in that view: a package is opened only by a
file that names it. The workspace's defaults and pinned packages are not visible
there either. Name this
repository in your `oats-local.yaml` (`workspace:` or `standalone:`) and the
kernel falls back to that view.

Changes to the package or to the knowledge base are ordinary pull requests to this
repository, reviewed like any other change.
