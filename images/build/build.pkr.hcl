packer {
  # required_plugins and `packer init` exist from Packer 1.7 on.
  required_version = ">= 1.7.0, < 2.0.0"

  required_plugins {
    docker = {
      source  = "github.com/hashicorp/docker"
      version = "= 1.1.5"
    }
  }
}

locals {
  pipeline       = var.pipeline == "" ? var.target : var.pipeline
  builder_image  = var.builder_image == "" ? "tee-builder-${local.pipeline}:latest" : var.builder_image
  cache_source   = var.cache_path == "" ? var.cache_volume : abspath(var.cache_path)
  payload_mount  = var.payload_kind != "image" && var.payload_source != ""
  target_dir     = var.target_dir == "" ? abspath("${path.root}/../../extensions/${local.pipeline}") : abspath(var.target_dir)
  extensions_dir = join(":", [for name in sort(keys(var.extensions)) : "/workspace/extensions/${name}"])
  settings = merge(
    # The profiles of a build; the setting `profiles` selects others.
    { PROFILES = var.profile_selection == "all" ? var.profiles : "" },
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
      (abspath(var.output_dir))            = "/workspace/output"
      (abspath("${path.root}/../scripts")) = "/opt/images/scripts:ro"
      (local.target_dir)                   = "/opt/images/targets/${local.pipeline}:ro"
    },
    local.payload_mount ? { (abspath(var.payload_source)) = "/workspace/payload:ro" } : {},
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
    inline = ["bash /opt/images/targets/${local.pipeline}/pipeline.sh"]
    environment_vars = concat(
      [for name, value in local.settings : "${name}=${value}"],
      [
        "TARGET=${var.target}",
        "PIPELINE=${local.pipeline}",
        "PAYLOAD_KIND=${var.payload_kind}",
        "PAYLOAD_SOURCE=${local.payload_mount ? "/workspace/payload" : var.payload_source}",
        "PAYLOAD_REF=${var.payload_ref != "" ? var.payload_ref : (var.payload_kind == "image" ? var.payload_source : (var.payload_source == "" ? "upstream" : basename(var.payload_source)))}",
        "ARTIFACT_NAMES=${join(",", var.artifacts)}",
        "MEASUREMENT_NAMES=${join(",", var.measurements)}",
        "CACHE_DIR=${local.cache_source == "" ? "" : "/workspace/cache"}",
        "OUTPUT_DIR=/workspace/output/${var.target}",
        "HOST_UID=${var.output_uid}",
        "HOST_GID=${var.output_gid}",
        "EXTENSIONS_DIR=${local.extensions_dir}",
        "TEESTA_SCRIPTS_DIR=/opt/images/scripts",
        "BUILDER_IMAGE_REF=${var.builder_image_ref}",
        "BUILDER_IMAGE_DIGEST=${var.builder_image_digest}",
        "BUILDER_BASE_REF=${var.builder_base_ref}",
        "BUILDER_BASE_DIGEST=${var.builder_base_digest}",
      ],
    )
  }
}
