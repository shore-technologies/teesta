# TEESTA documentation site

The source of [teesta.io](https://teesta.io). The site is built with [Astro](https://astro.build) and [Starlight](https://starlight.astro.build).

## Run the site

Node.js and npm are required. Run the commands in this directory.

```sh
npm install
npm run dev
```

`npm run dev` serves the site locally and reloads it when a file changes.

## Build the site

```sh
npm run build
npm run preview
```

`npm run build` writes the static site to `dist/`. The build fails when an internal link does not resolve. `npm run preview` serves the built site.

## The install script

`public/install.sh` is served as `https://teesta.io/install.sh`. It is the script that the setup action of the repository runs as well. `make install-test` in the repository root tests it against releases served from a local directory; set `TEESTA_INSTALLER` to test another copy of the script.

## Build a preview or an image

Two environment variables change the build:

- `TEESTA_DOCS_SITE` is the address the site is served at. The default is `https://teesta.io`.
- `TEESTA_DOCS_PREVIEW=1` puts a work-in-progress banner on every page, asks search engines not to index the site, and adds the page `/social-previews/`, see [Shared links and search](#shared-links-and-search).

```sh
TEESTA_DOCS_SITE=https://preview.example.net TEESTA_DOCS_PREVIEW=1 npm run build
```

`Dockerfile` builds the site and packs it into an nginx image that listens on port 8080. Its build arguments `SITE` and `PREVIEW` set the two variables. The image redirects a request for a host name that starts with `www.` to the same address without it. Docker with Buildx is required.

```sh
docker buildx build --build-arg SITE=https://preview.example.net --build-arg PREVIEW=1 --tag teesta-docs:preview --load .
docker run --rm --read-only --tmpfs /tmp --publish 8080:8080 teesta-docs:preview
```

## Shared links and search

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

## Regenerate the terminal renders

The terminals on the landing page are recordings of the real `teesta` binary. One command regenerates all of them:

```sh
TEESTA_BIN=/path/to/teesta npm run renders
```

- Docker is required. The scenes run in the official [VHS](https://github.com/charmbracelet/vhs) container image, which `tapes/render.sh` pins by version and digest. The container runs without network access.
- `TEESTA_BIN` names the binary that the scenes run. It runs inside the container, so it must be a Linux binary for the architecture of the Docker daemon. Without `TEESTA_BIN`, the script builds `./cmd/teesta` from the repository root with Go.
- The results replace the files in `assets/renders/`. Commit them, so that the site builds without Docker. Set `RENDERS_DIR` to write them to another directory.
- `npm run renders -- intro list` renders the named scenes only.

Regenerate the renders when the output of the CLI changes.

### What is reproducible

For the same binary, the PNG files are byte-identical from run to run. These are the static screenshots and `intro.png`, the poster of the animation.

The recordings `intro.mp4` and `intro.webm` are not byte-identical from run to run. VHS captures the animation in real time, so a step of the animation can land one frame earlier or later, and the length can differ by one frame. Runs on one machine gave 181 or 182 frames at 25 frames per second. Two runs with 182 frames each ended on the same picture: the last frame was pixel-identical in `intro.webm` and differed only by compression noise in `intro.mp4`.

To compare two runs, render into two directories and compare the files:

```sh
RENDERS_DIR=/tmp/renders-a TEESTA_BIN=/path/to/teesta npm run renders
RENDERS_DIR=/tmp/renders-b TEESTA_BIN=/path/to/teesta npm run renders
for f in /tmp/renders-a/*.png; do cmp "$f" "/tmp/renders-b/$(basename "$f")"; done
```

## Layout

| Path | Content |
| --- | --- |
| `src/content/docs/` | The pages. `index.mdx` is the landing page. |
| `src/components/` | The components of the landing page, `Roadmap.astro` (the two tracks of the roadmap page), the overrides of Starlight's `Hero` and `SiteTitle` components, and the banner of a preview build. |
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
