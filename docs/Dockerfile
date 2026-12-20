# The documentation site as a static image: the built pages behind nginx.
#
# The pages of one version, as the release pipeline builds them for the
# version that it publishes:
#
#   docker buildx build --platform linux/amd64,linux/arm64 \
#     --build-arg VERSION=0.1.0 --build-arg RELEASED=2027-01-15 \
#     --tag <registry>/docs:0.1.0 --push docs
#
# The image serves that version at / and is what the site of several versions
# takes its pages from. The site itself, from a layout that scripts/site.mjs
# wrote:
#
#   docker buildx build --target site --build-context layout=<layout> \
#     --tag <registry>/site:<tag> --push docs
#
# The pages are built once, on the platform of the builder, and only copied
# into the image of each platform, so a multi-platform build needs no
# emulation. VERSION is the version that the pages document, "canary" or a
# release, and RELEASED the day of that release. SITE is the address the site
# is served at; PREVIEW=1 makes the notice of the landing page say that the
# site is a preview and asks search engines not to index it.

# Node.js 24.24.0
FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS pages
WORKDIR /site
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
ARG SITE=https://teesta.io
ARG PREVIEW=0
ARG VERSION=canary
ARG RELEASED=
# The pages for / and for /v/<version>/, laid out as a site of this one
# version.
RUN TEESTA_DOCS_SITE="$SITE" TEESTA_DOCS_PREVIEW="$PREVIEW" TEESTA_DOCS_VERSION="$VERSION" TEESTA_DOCS_RELEASED="$RELEASED" \
	node scripts/pages.mjs /pages \
	&& node scripts/site.mjs --default "${VERSION#v}" --out /layout /pages

FROM nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce AS server
COPY nginx.conf /etc/nginx/nginx.conf
# nginx runs as its unprivileged user and writes only below /tmp, so the
# container can run with a read-only root file system and a tmpfs on /tmp.
USER 101:101
EXPOSE 8080
ENTRYPOINT ["nginx", "-g", "daemon off;"]

# The site of several versions. The build context "layout" is a directory
# that scripts/site.mjs wrote.
FROM server AS site
COPY --from=layout html/ /usr/share/nginx/html/
COPY --from=layout redirects.conf /etc/nginx/teesta/redirects.conf

# The pages of one version.
FROM server
COPY --from=pages /layout/html/ /usr/share/nginx/html/
COPY --from=pages /layout/redirects.conf /etc/nginx/teesta/redirects.conf
