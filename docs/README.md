# TEESTA documentation site

The source of [teesta.io](https://teesta.io). The site is built with [Astro](https://astro.build) and [Starlight](https://starlight.astro.build).

## 🚀 Run the site

Node.js and npm are required. Run the commands in this directory.

```sh
npm install
npm run dev
```

`npm run dev` serves the site locally and reloads it when a file changes.

## 🔨 Build the site

```sh
npm run build
npm run preview
```

`npm run build` writes the static site to `dist/`. The build fails when an internal link does not resolve. `npm run preview` serves the built site.

## 💾 The install script

`public/install.sh` is served as `https://teesta.io/install.sh`. It is the script that the setup action of the repository runs as well. `make install-test` in the repository root tests it against releases served from a local directory; set `TEESTA_INSTALLER` to test another copy of the script.

## 🐳 Build a preview or an image

Environment variables tell a build what it is. `src/data/build.mjs` reads them, and the release pipeline sets them; a build without them is the canary documentation for the root of `https://teesta.io`.

| Variable | Meaning |
| --- | --- |
| `TEESTA_DOCS_VERSION` | The version that the pages document: `canary`, or a release such as `0.1.0`. |
| `TEESTA_DOCS_RELEASED` | The day of that release, as `YYYY-MM-DD`. The day of the build without it. |
| `TEESTA_DOCS_BASE` | The path that the pages are served under: `/`, or `/v/<version>/`. |
| `TEESTA_DOCS_SITE` | The address the site is served at. |
| `TEESTA_DOCS_PREVIEW=1` | Makes the notice of the landing page say that the site is a preview, asks search engines not to index the site, and adds the page `/social-previews/`, see [Shared links and search](#-shared-links-and-search). |

```sh
TEESTA_DOCS_SITE=https://preview.example.net TEESTA_DOCS_PREVIEW=1 npm run build
```

`Dockerfile` builds the pages of one version and packs them into an nginx image that listens on port 8080. Its build arguments `VERSION`, `RELEASED`, `SITE` and `PREVIEW` set the variables. The image redirects a request for a host name that starts with `www.` to the same address without it. Docker with Buildx is required.

```sh
docker buildx build --build-arg SITE=https://preview.example.net --build-arg PREVIEW=1 --tag teesta-docs:preview --load .
docker run --rm --read-only --tmpfs /tmp --publish 8080:8080 teesta-docs:preview
```

## 🚦 Version status

The header of every page shows the version of the documentation that is read, beside the GitHub icon: a circle and the version. Nobody edits it: it follows `TEESTA_DOCS_VERSION`, which the release pipeline sets from the branch that it publishes.

| Documentation of | Header | Landing page |
| --- | --- | --- |
| `main`, the canary | A yellow circle and `canary`. | One line on yellow that stays under the header: "Unstable software: use at your own risk. See the roadmap." It is there for as long as the canary is read. |
| A release | A green circle and the version. | One line on green that announces the release, for 60 days from `TEESTA_DOCS_RELEASED`. After that the page shows no line, also without a new build. |

The pages of the documentation carry no line of their own. To look at the status of a release before one exists, name a version:

```sh
TEESTA_DOCS_VERSION=0.1.0 npm run dev
```

## 🧭 Versions

teesta.io serves the documentation of every version: the canary and each release. One version is the default and is read at the root of the site; every other version is read under `/v/<version>/`. The address of the default version under `/v/` leads to the root, so a page has one address.

| Address | With `canary` as the default | With `0.1.0` as the default |
| --- | --- | --- |
| `/sign/identity/` | The canary. | 0.1.0. |
| `/v/canary/sign/identity/` | A redirect to `/sign/identity/`. | The canary. |
| `/v/0.1.0/sign/identity/` | 0.1.0. | A redirect to `/sign/identity/`. |

The version status in the header opens the list of versions. An entry leads to the page that is read in that version, or to the start of that version when it has no such page. Search engines are asked to index the pages at the root only.

**The default version** is pinned in `site.json`:

```json
{
	"default": "canary",
	"hidden": []
}
```

`default` is `canary` or a release. `hidden` lists releases that the site does not carry. A change of the file on `main` changes the site with the next run of the pipeline.

**The pipeline.** `publish.yml` builds one image per version with `Dockerfile`: `ghcr.io/shore-technologies/teesta/docs:canary` on every push to `main`, and `docs:<version>` when a release is published, with the day of the release. `site.yml` then runs on `main`. It names the versions (the canary and every release tag, without the hidden ones), verifies the signature of each image with `teesta verify`, takes its pages, lays them out, checks what the result serves and pushes it as `ghcr.io/shore-technologies/teesta/site`. So a release shows up in the list without a change to `main`. Rolling the site image out to teesta.io is not part of this repository.

**By hand.** The same steps for two versions, on a local port:

```sh
TEESTA_DOCS_VERSION=canary npm run pages -- /tmp/pages/canary
TEESTA_DOCS_VERSION=0.1.0 npm run pages -- /tmp/pages/0.1.0
npm run site -- --default canary --out /tmp/layout /tmp/pages/canary /tmp/pages/0.1.0
docker buildx build --target site --build-context layout=/tmp/layout --tag teesta-site:local --load .
docker run --rm --read-only --tmpfs /tmp --publish 8080:8080 teesta-site:local
node scripts/check-site.mjs http://127.0.0.1:8080
```

| Script | What it does |
| --- | --- |
| `npm run pages -- OUT` | Builds the pages of one version twice: for `/` in `OUT`, where the links are validated, and for `/v/<version>/` in `OUT/v/<version>/`. It fails on an address in the second build that leaves the version. |
| `npm run site -- --default VERSION --out DIR PAGES...` | Lays the pages of one or more versions out as a site: `DIR/html` with `versions.json`, which the list in the header reads, and `DIR/redirects.conf` for nginx. |
| `scripts/versions.mjs` | Names the versions of the site from `site.json` and the release tags. |
| `scripts/check-site.mjs URL` | Asks a running site what a browser asks: every version where the list says, the redirect of the default version, the 404 page of each version. |
| `npm test` | Tests the layout, the list of versions and the check of the addresses. |

The pages link to each other from the root, as in `[Signing Identity](/sign/identity/)`. A build for `/v/<version>/` puts that path in front of every such link. A component that takes an address does the same with `withBase` from `src/data/build.mjs`.

## 🔗 Shared links and search

Every page carries the tags that a search engine and a sharing platform read: its title, its description, its address and a picture. Starlight writes the first three from the frontmatter of the page, `src/routeData.js` adds the picture, and the `head` option in `astro.config.mjs` adds the colour of the site and the icons. The landing page also states the site and the project as structured data, in the `head` of its frontmatter.

To review what a link to each page will show, open `/social-previews/` on the dev server. The page lists every page of the site with its picture, its title and its description, and marks a description that is missing or too long. A preview build has the page as well; the published site has none.

- **Description.** Give every page a `description` of at most 160 characters. It is the text under the title in a search result and in the card of a shared link, and it is drawn into the picture of the page. `make test` in the repository root fails on a page without one, or with a longer one.
- **Picture of a page.** The build draws one for every page of the documentation, at `/cards/<page>.png`: the title and the description of the page on the ground of `assets/social-page.svg`, in the font under `assets/fonts/`. `src/social/render.mjs` draws it. The build fails when the text does not fit, or has a character that the font does not hold.
- **Picture of the landing page.** `public/social-card.png`, which the 404 page shows too. Its source is `assets/social-card.svg`, which needs no font: the name is drawn in strokes and the tagline in outlines.
- **Icons.** `public/favicon.ico` and `public/apple-touch-icon.png` are the icon for a browser that takes no SVG icon and the icon of a home screen. Their source is `public/favicon.svg`.
- **Crawlers.** `src/pages/robots.txt.js` writes `robots.txt`, which names the sitemap that the build writes. A preview build names none.

All pictures are 1200 by 630. One command renders the three files under `public/`:

```sh
npm run share-images
```

Run it when the logo or `assets/social-card.svg` changes, and commit the results. Two runs on one machine give the same files. Set `SHARE_IMAGES_DIR` to write them to another directory.

A sharing platform reads the tags of the published site, and keeps what it read for some time, so a changed picture or description can take a while to show there.

## 🎬 Regenerate the terminal renders

The terminals on the landing page are recordings of the real `teesta` binary. One command regenerates all of them:

```sh
TEESTA_BIN=/path/to/teesta npm run renders
```

- Docker is required. The scenes run in the official [VHS](https://github.com/charmbracelet/vhs) container image, which `tapes/render.sh` pins by version and digest. The container runs without network access.
- `TEESTA_BIN` names the binary that the scenes run. It runs inside the container, so it must be a Linux binary for the architecture of the Docker daemon. Without `TEESTA_BIN`, the script builds `./cmd/teesta` from the repository root with Go.
- The results replace the files in `assets/renders/`. Commit them, so that the site builds without Docker. Set `RENDERS_DIR` to write them to another directory.
- `npm run renders -- intro list` renders the named scenes only.

Regenerate the renders when the output of the CLI changes.

### 🔁 What is reproducible

For the same binary, the PNG files are byte-identical from run to run. These are the static screenshots and `intro.png`, the poster of the animation.

The recordings `intro.mp4` and `intro.webm` are not byte-identical from run to run. VHS captures the animation in real time, so a step of the animation can land one frame earlier or later, and the length can differ by one frame. Runs on one machine gave 181 or 182 frames at 25 frames per second. Two runs with 182 frames each ended on the same picture: the last frame was pixel-identical in `intro.webm` and differed only by compression noise in `intro.mp4`.

To compare two runs, render into two directories and compare the files:

```sh
RENDERS_DIR=/tmp/renders-a TEESTA_BIN=/path/to/teesta npm run renders
RENDERS_DIR=/tmp/renders-b TEESTA_BIN=/path/to/teesta npm run renders
for f in /tmp/renders-a/*.png; do cmp "$f" "/tmp/renders-b/$(basename "$f")"; done
```

## 📂 Layout

| Path | Content |
| --- | --- |
| `src/content/docs/` | The pages. `index.mdx` is the landing page. |
| `src/components/` | The components of the landing page, `Roadmap.astro` (the two tracks of the roadmap page), the overrides of Starlight's `Hero`, `SiteTitle` and `Header` components, `VersionStatus.astro` (the version status in the header) and `StatusNotice.astro` (the line at the top of the landing page). |
| `src/data/roadmap.ts` | The stages of the roadmap, which `Roadmap.astro` draws. |
| `src/data/build.mjs`, `src/data/status.ts` | What a build is told through its environment, and the version status that follows from it; see [Version status](#-version-status). |
| `src/data/install.ts` | The install command of the landing page, the Quick Start and the Installation page. The pages of the canary name the canary in it, because the install script installs the latest release by default. |
| `src/integrations/base-links.mjs` | Puts the path of a version in front of the links of a page that is built for `/v/<version>/`. |
| `src/integrations/versions.mjs` | `/versions.json` of the dev server and of a build that is served on its own: the one version of the build. A site of several versions has the list that `scripts/site.mjs` writes. |
| `site.json`, `scripts/`, `Dockerfile`, `nginx.conf` | The versions of the site, its default version and its image; see [Versions](#-versions). `scripts/share-images.mjs` renders the pictures of `public/`. |
| `src/integrations/heading-anchors.mjs` | Gives a heading the anchor of its words, without the emoji in front of them: `## 🔏 Signing` is `#signing`. |
| `src/styles/custom.css` | The colours of the theme. |
| `src/routeData.js`, `src/social/` | The picture of a shared link: its tags, its address and how the build draws it for a page. |
| `src/pages/` | `robots.txt` and the pictures under `/cards/`. |
| `src/review/`, `src/integrations/social-previews.mjs` | The page `/social-previews/` of the dev server and of a preview build. |
| `assets/` | The logo, the banner, and `social-card.svg` and `social-page.svg`, the sources of the pictures of shared links. |
| `assets/fonts/` | The font of those pictures, with its licence and its origin. |
| `public/` | Files that are served as they are: the install script, the icons and `social-card.png`. |
| `scripts/share-images.mjs` | The script behind `npm run share-images`. |
| `assets/renders/` | The generated renders: `intro.mp4`, `intro.webm`, the poster `intro.png` and the first frame `intro-start.png` for the animated scene, and one PNG for each static scene. |
| `tapes/*.tape` | One VHS scene per file. |
| `tapes/lib/` | The terminal settings and the hidden setup that every scene loads. |
| `tapes/fixtures/` | The record files of a real build that the `record` scene reads. `tapes/fixtures/README.md` states where they come from. |
| `tapes/render.sh` | The script behind `npm run renders`. |
| `Dockerfile`, `nginx.conf` | The image that serves the built site. |

A scene must show what the binary prints. Do not type output into a tape, and leave a scene out if it cannot be recorded from the real binary.
