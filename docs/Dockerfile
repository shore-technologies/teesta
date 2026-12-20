# The documentation site as a static image: the built pages behind nginx.
#
#   docker buildx build --platform linux/amd64,linux/arm64 --tag <registry>/teesta-docs:<tag> --push docs
#
# The pages are built once, on the platform of the builder, and only copied
# into the image of each platform, so a multi-platform build needs no
# emulation. SITE is the address the site is served at; PREVIEW=1 adds the
# work-in-progress banner and asks search engines not to index the site.

# Node.js 24.24.0
FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS build
WORKDIR /site
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
ARG SITE=https://teesta.io
ARG PREVIEW=0
RUN TEESTA_DOCS_SITE="$SITE" TEESTA_DOCS_PREVIEW="$PREVIEW" npm run build

FROM nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
COPY nginx.conf /etc/nginx/nginx.conf
COPY --from=build /site/dist/ /usr/share/nginx/html/

# nginx runs as its unprivileged user and writes only below /tmp, so the
# container can run with a read-only root file system and a tmpfs on /tmp.
USER 101:101
EXPOSE 8080
ENTRYPOINT ["nginx", "-g", "daemon off;"]
