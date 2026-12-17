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
| `src/components/` | The components of the landing page, and the overrides of Starlight's `Hero` and `SiteTitle` components. |
| `src/styles/custom.css` | The colours of the theme. |
| `assets/` | The logo and the banner. |
| `assets/renders/` | The generated renders: `intro.mp4`, `intro.webm` and `intro.png` for the animated scene, and one PNG for each static scene. |
| `tapes/*.tape` | One VHS scene per file. |
| `tapes/lib/` | The terminal settings and the hidden setup that every scene loads. |
| `tapes/fixtures/` | The record files of a real build that the `record` scene reads. `tapes/fixtures/README.md` states where they come from. |
| `tapes/render.sh` | The script behind `npm run renders`. |

A scene must show what the binary prints. Do not type output into a tape, and leave a scene out if it cannot be recorded from the real binary.
