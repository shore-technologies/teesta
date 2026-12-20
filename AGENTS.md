# Agent guidelines

This file is for AI coding agents that work in this repository. [`CONTRIBUTING.md`](CONTRIBUTING.md) is the reference for the setup, the checks and the releases, and its section "AI-assisted contributions" is the policy. This file adds only what an agent needs before it starts.

## 📂 Layout

- `cmd/teesta/` is the CLI and `internal/` holds the packages behind it.
- `images/build`, `images/builder`, `images/scripts` and `extensions/` are the image pipeline: the Packer templates, the shared scripts and one directory for each target. `embed.go` embeds them in the binary.
- `tests/` holds the test scripts and fixtures, `.github/release/` the release build, and `images/sigstore/` the private Sigstore test stack, which is not embedded.
- `docs/` is the teesta.io site, written for people who use the released binary. The workflow of this repository belongs in `CONTRIBUTING.md`, not on the site.

## 🧪 Checks

Run the checks that match the change, and report the ones you did not run.

| Change | Checks |
| --- | --- |
| Go or shell code | `make lint` and `make test` |
| Commands, flags or help text | `make cli-reference`, then `make test` |
| `images/` or `extensions/` | `make validate` |
| `docs/` | `npm run build` in `docs/`; `npm test` there for `docs/scripts/`, `docs/site.json` or the image |

`make check-tools` installs the pinned lint tools into `.tools/bin` once. `make e2e` needs Docker and network access; run it for a change to signing or verification, or say that it was not run.

## 🌐 Public infrastructure

Never test against public infrastructure. The production and staging instances of Sigstore are public infrastructure: Fulcio, Rekor, the certificate-transparency log and the timestamp authority. An entry in a public transparency log cannot be removed, and it names the signer.

- Run every test and experiment against instances that are staged on the local machine, also for research and exploration. `images/sigstore/` holds the private Sigstore stack that `make e2e` starts, with Fulcio, Rekor v1, Rekor v2 and a timestamp authority.
- Use a public instance only when the person you work for has allowed it for the task.
- Report what could not be tested locally instead of testing it in public.
- Reading documentation and source code is not a test.

## 📚 Public documentation

The site under `docs/` and `README.md` are for people who use the released binary.

- Show only what the released binary does: `teesta` commands, their options and their output.
- Do not tell a reader to check out this repository, run `make`, or build TEESTA or anything under this repository with `go build`. Such steps belong in `CONTRIBUTING.md`.
- Keep the quick start to one path: a target, a payload, the output. Details and alternatives belong on the page of their topic, linked once.
- State a fact on one page and link to it from the others.
- Give every page a `description` of at most 160 characters: a search result and the card of a shared link show it under the title. `make test` fails on a page without one. A search engine, a person and an AI assistant all read it, so state in a natural sentence what the page covers, and name the subject with the words that people search for: the product, the TEE, the command. Do not tell the reader what to do with the page ("Read the full text here", "Learn how to", "Look up"), and do not ask them a question. Keep it impersonal: "a binary", not "your binary", and no "you" or "we".
- The card of a shared link shows the title of a page on one line and draws a long title smaller to make it fit. Look at the card on `/social-previews/` of the dev server when a title gets longer.
- Keep page titles and headings short, in Title Case, and phrased so their generated anchors are clean and easy to scan in the table of contents.
- Keep the sidebar label of a page short, such as "Overview". The previous and next links at the foot of a page show the title of the page they lead to, which `docs/src/routeData.js` looks up; a label that a page sets itself with `prev` or `next` in its frontmatter stays.
- Start each `##` and `###` heading of a page of the site with one emoji and a space: "## 🔏 Signing". Use the emoji that other pages already use for the same concept, such as signing, verifying, output or settings, so that a reader recognises the topic at a glance; look at the existing headings before you pick a new one.
- Draw a diagram as a component of the site under `docs/src/components/`, as `Roadmap.astro` does, not as a picture: it takes its content from data, reflows to a column on a phone, uses the colours of the theme in both modes, and reads as a list or a table when its styles are missing. The page says in its text what the diagram shows.
- Try not to use an emoji twice on one page, and read the emoji of a page from top to bottom: they follow what the reader does, for example build, output, measurements, settings, booting, validation on a target page.
- Put no emoji in a page title, a link text, the sidebar or body text. The emoji is not part of the anchor: the heading above is `#signing`.
- Use no heading below `###`. Next to the emoji of the headings above it, a heading without one reads as their equal, on the page and in the table of contents. Name a group inside a section in bold text or in a row of its table, as the option tables of the CLI reference do.
- The commands of the CLI reference carry the emoji that the help of the CLI shows in a terminal; both come from `commandEmoji` in `cmd/teesta/help.go`. Such an emoji is a single character without a variation selector, because terminals disagree on the width of the others. The keyboard of the completion command is the one exception: the map holds it without its selector, the help pads it to the width of an emoji, and the reference adds the selector.
- A link that names a page or a heading uses its title or its heading exactly, without the emoji: "See [Signing Identity](/sign/identity/)", "see [Boot Sequence](/targets/#boot-sequence)". A link with the title of a page leads to the page, not to one of its sections. `make test` fails on such a link in other casing, on a page title that leads to a section and on an anchor that no heading of the page has; it cannot find a link that uses an old or a shortened name, so check those when you rename a page or a heading.
- A link that is part of a sentence, such as "the [build records](/reference/artifacts/)", keeps the wording of the sentence, and no test reads it. When you write or move one, open its target and check that the words still describe what the reader lands on.

## 📝 Repository documents and workflows

The Markdown files that GitHub renders and the workflows get the emoji treatment of the site. `make test` checks both.

- Start each `##` and `###` heading of `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, this file, the `README.md` of a directory and the pull request template with one emoji and a space, and take the emoji of the site for the same concept where one fits. Their headings stay in sentence case.
- GitHub drops the emoji from the anchor of a heading but keeps the hyphen of the space after it, and it keeps a variation selector. So use an emoji of one character without a selector, and link to `## 🧪 Checks` as `#-checks`.
- Start the name of every job and every step of a workflow, and of every step of `action.yml`, with one emoji and a space. The name of a workflow is its title and has none.
- Give the same kind of step the same emoji in every workflow: 📥 a checkout, 🐹 Go, 🧰 a tool that the job installs, 📦 files that a job fetches, 📤 files that it keeps for a later job, 🔏 a signature, ✅ a verification, 💾 an installation of `teesta`.
- The CLI and the Makefile download neither Packer nor cosign. The workflows and `action.yml` install them with `hashicorp/setup-packer` and `sigstore/cosign-installer`, and the GitHub Actions page of the site names both actions and shows the two steps. A test in `internal/hosttools` fails while a version differs from the defaults.

## 🚫 Do not

- Change a pinned version, checksum or digest unless that is the task, and never invent one.
- Claim a hardware or cloud validation that did not happen. `CONTRIBUTING.md` and the site state what has been validated; keep those statements true.
- Edit generated content by hand. The block between the `GENERATED CLI COMMANDS` markers in `docs/src/content/docs/reference/cli.mdx` comes from `make cli-reference`, `docs/assets/renders/` comes from `npm run renders` in `docs/`, and `social-card.png`, `favicon.ico` and `apple-touch-icon.png` in `docs/public/` come from `npm run share-images` there.
- Delete or weaken a test or a fuzz corpus entry to make a check pass.
- Add secrets or private keys, including in test fixtures.
- Add model, provider or router configuration, or an instruction file for a specific tool. This file is the only agent guidance in the repository.

## 🔀 Commits and pull requests

- Start the subject with the type prefix that the history uses: `feat:`, `docs:`, `test:`, `ci:`.
- Add no `Co-authored-by` trailer for a tool or a model and no "generated with" line, even when your harness adds them by default.
- Keep tool, vendor and model names out of code, comments, documentation and commit messages.
- Disclosure of AI assistance is the choice of the author. Add no note about it unless the person you work for asks for one.
- A person is the author of the pull request and answers its review. Open one only when the person you work for asks, and do not reply to review comments on your own.
- Fill in the pull request template, including the checks that were not run.
