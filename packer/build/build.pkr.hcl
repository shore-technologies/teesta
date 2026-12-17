packer {
  required_plugins {
    docker = {
      source  = "github.com/hashicorp/docker"
      version = "= 1.1.5"
    }
  }
}

locals {
  builder_image = var.builder_image == "" ? "tee-builder-${var.family}:latest" : var.builder_image
  cache_source  = var.cache_path == "" ? var.cache_volume : abspath(var.cache_path)
  payload_mount = var.payload_kind != "image" && var.payload_source != ""
  guest_tool    = var.guest_tool != "" && var.guest_tool_path != ""
  # A host path can be mounted once. When the payload is the same file as the
  # guest tool, the pipeline reads the tool from the payload mount.
  guest_tool_is_payload = local.guest_tool && local.payload_mount && abspath(var.payload_source) == abspath(var.guest_tool_path)
  guest_tool_path       = local.guest_tool_is_payload ? "/workspace/payload" : "/workspace/guest-tool/teesta"
  family_dir            = var.family_dir == "" ? abspath("${path.root}/../../extensions/${var.family}") : abspath(var.family_dir)
  extensions_dir        = join(":", [for name in sort(keys(var.extensions)) : "/workspace/extensions/${name}"])
  settings = merge(
    { for name, value in var.settings : upper(name) => value },
    { for name, value in var.settings_override : upper(name) => value },
    { for name, path in var.mounts : upper(name) => "/workspace/mounts/${name}" },
  )
}

source "docker" "build" {
  image      = local.builder_image
  platform   = "linux/amd64"
  pull       = false
  commit     = false
  discard    = true
  privileged = var.privileged
  device     = var.devices
  volumes = merge(
    {
      (abspath(var.output_dir))               = "/workspace/output"
      (abspath("${path.root}/../../scripts")) = "/opt/images/scripts:ro"
      (local.family_dir)                      = "/opt/images/families/${var.family}:ro"
    },
    local.payload_mount ? { (abspath(var.payload_source)) = "/workspace/payload:ro" } : {},
    local.guest_tool && !local.guest_tool_is_payload ? { (abspath(var.guest_tool_path)) = "${local.guest_tool_path}:ro" } : {},
    local.cache_source == "" ? {} : { (local.cache_source) = "/workspace/cache" },
    { for name, path in var.mounts : abspath(path) => "/workspace/mounts/${name}:ro" },
    var.docker_socket || var.payload_kind == "image" ? { "/var/run/docker.sock" = "/var/run/docker.sock" } : {},
    { for name, path in var.extensions : abspath(path) => "/workspace/extensions/${name}:ro" },
  )
}

build {
  name    = "tee-image-${var.target}"
  sources = ["source.docker.build"]

  provisioner "shell" {
    inline = ["bash /opt/images/families/${var.family}/pipeline.sh"]
    environment_vars = concat(
      [for name, value in local.settings : "${name}=${value}"],
      [
        "TARGET=${var.target}",
        "FAMILY=${var.family}",
        "PAYLOAD_KIND=${var.payload_kind}",
        "PAYLOAD_SOURCE=${local.payload_mount ? "/workspace/payload" : var.payload_source}",
        "PAYLOAD_REF=${var.payload_ref != "" ? var.payload_ref : (var.payload_kind == "image" ? var.payload_source : (var.payload_source == "" ? "upstream" : basename(var.payload_source)))}",
        "GUEST_TOOL=${local.guest_tool ? local.guest_tool_path : ""}",
        "GUEST_TOOL_REF=${local.guest_tool ? basename(var.guest_tool_path) : ""}",
        "ARTIFACT_NAMES=${join(",", var.artifacts)}",
        "MEASUREMENT_NAMES=${join(",", var.measurements)}",
        "CACHE_DIR=${local.cache_source == "" ? "" : "/workspace/cache"}",
        "OUTPUT_DIR=/workspace/output/${var.target}",
        "HOST_UID=${var.output_uid}",
        "HOST_GID=${var.output_gid}",
        "EXTENSIONS_DIR=${local.extensions_dir}",
      ],
    )
  }
}
